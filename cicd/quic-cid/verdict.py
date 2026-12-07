"""Fail closed when a QUIC-CID check is missing evidence or violates an assertion."""

import codecs
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
from subprocess import SubprocessError
import sys

OBJECTS = ("llb_xdp_main.o", "llb_ebpf_main.o", "llb_ebpf_emain.o")
ADMISSION_HOOKS = {
    "xdp": (OBJECTS[0], "XDP", "xdp_packet_func"),
    "ingress": (OBJECTS[1], "SCHED_CLS", "tc_packet_func_fast"),
    "egress": (OBJECTS[2], "SCHED_CLS", "tc_packet_func_fast"),
}
ATTACH_MESSAGE_TYPES = {"RTM_SETLINK": 19, "RTM_NEWTFILTER": 44}
REQUEST_FLAGS = {"NLM_F_REQUEST": 1, "NLM_F_ACK": 4, "NLM_F_ECHO": 8,
                 "NLM_F_REPLACE": 0x100, "NLM_F_EXCL": 0x200,
                 "NLM_F_CREATE": 0x400, "NLM_F_APPEND": 0x800}
TRACE_STRING = r'"((?:[^"\\]|\\.)*)"'
NETLINK_REQUEST_ACK = REQUEST_FLAGS["NLM_F_REQUEST"] | REQUEST_FLAGS["NLM_F_ACK"]
TCA_BPF_FD = 6
NLA_TYPE_MASK = 0x3fff
# A successful, capped ACK in the preserved amd64 trace contains a
# little-endian nlmsghdr, the error value, and the echoed request header.
RAW_ACK = struct.Struct("<IHHIIiIHHII")
COUNTERS = ("routed", "unroutable", "miss")
CLIENT = "198.18.251.2"
VIP = "198.18.251.1"
A, B = "198.18.252.2", "198.18.253.2"
# CR, SID, required plain-hash backend, required selector-7 backend, counter delta.
STEERING_PROBES = {
    "active": (3, B, A, B, (1, 0, 0)),
    "bad-cr": (4, B, A, A, (0, 1, 0)),
    "unknown-sid-a": (3, "198.18.254.2", A, A, (0, 0, 1)),
    "unknown-sid-b": (3, "198.18.254.2", B, B, (0, 0, 1)),
}
TARGET = 17666
UDP_PORT, HTTP3_PORT = 17444, 17445
HTTP3_BODY = b"qlb-v1-http3-123" * 1024 * 128
HTTP3_BYTES = len(HTTP3_BODY)
HTTP3_HASH = hashlib.sha256(HTTP3_BODY).hexdigest()


class EvidenceError(ValueError):
    pass


def require(condition, finding):
    if not condition:
        raise EvidenceError(finding)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compiler_evidence(directory, enabled):
    records = {}
    for obj in OBJECTS:
        path = directory / f"{obj}.argv"
        require(path.is_file(), f"{directory.name}: missing actual compiler command for {obj}")
        raw = path.read_bytes()
        require(raw.endswith(b"\0"), f"{obj}: incomplete compiler artifact")
        flavor, digest, compiler, *argv = raw[:-1].decode().split("\0")
        require(flavor == ("1" if enabled else "0") and re.fullmatch(r"[0-9a-f]{64}", digest),
                f"{obj}: compiler artifact has wrong flavor or missing object hash")
        require(re.fullmatch(r"clang(?:-\d+)?", Path(compiler).name) and "-c" in argv
                and [(key, value) for key, value in zip(argv, argv[1:]) if key == "-target"] == [("-target", "bpf")]
                and [Path(value).name for key, value in zip(argv, argv[1:]) if key == "-o"] == [obj],
                f"{obj}: compiler argv does not establish its BPF output")
        flags = []
        for index, arg in enumerate(argv):
            if not arg.startswith(("-D", "-U")):
                continue
            definition = arg[2:] or (argv[index + 1] if index + 1 < len(argv) else "")
            macro, sep, value = definition.partition("=")
            if macro == "HAVE_DP_QUIC_CID":
                flags.append((arg[1], value if sep else "1"))
        require(flags == ([("D", "1")] if enabled else []), f"{obj}: incorrect effective CID compiler flag")
        version_path = directory / f"{obj}.version"
        require(version_path.is_file(), f"{directory.name}: missing compiler version receipt for {obj}")
        version = version_path.read_text().splitlines()
        require(version[:2] == [f"compiler={compiler}", f"object_sha256={digest}"]
                and any(line.strip() for line in version[2:]),
                f"{obj}: incomplete or contradictory compiler version receipt")
        records[obj] = {"sha256": digest, "argv": [compiler, *argv]}
    return records


def check_btf(path, enabled, function):
    require(path.is_file(), f"missing raw BTF evidence: {path.name}")
    raw = path.read_text()
    require(len(re.findall(rf"^\[\d+\] FUNC '{function}' type_id=\d+ linkage=global$", raw, re.M)) == 1,
            f"{path.name}: missing or ambiguous BTF program declaration")
    sections = re.split(r"(?=^\[\d+\] )", raw, flags=re.M)
    maps = [section for section in sections if re.match(r"^\[\d+\] DATASEC '\.maps' ", section)]
    require(len(maps) == 1, f"{path.name}: missing or ambiguous BTF .maps section")
    header, *members = maps[0].splitlines()
    count = re.fullmatch(r"\[\d+\] DATASEC '\.maps' size=\d+ vlen=(\d+)", header)
    entries = [re.fullmatch(r"\s+type_id=(\d+) offset=\d+ size=[1-9]\d*(?: \(VAR '([^']+)'\))?", row)
               for row in members]
    require(count and len(members) == int(count[1]) and all(entries), f"{path.name}: malformed BTF .maps section")
    vars_by_id = {}
    for type_id, name in re.findall(r"^\[(\d+)\] VAR '([^']+)' ", raw, re.M):
        require(type_id not in vars_by_id, f"{path.name}: duplicate BTF variable ID")
        vars_by_id[type_id] = name
    member_ids = [entry[1] for entry in entries]
    require(len(set(member_ids)) == len(member_ids)
            and all(entry[1] in vars_by_id and entry[2] in (None, vars_by_id[entry[1]]) for entry in entries),
            f"{path.name}: unresolved or contradictory .maps reference")
    declarations = re.findall(r"^\[(\d+)\] VAR 'quic_cid_stats'(.*)$", raw, re.M)
    references = [entry[1] for entry in entries if entry[2] == "quic_cid_stats"]
    require(len(re.findall(r"^\s+type_id=.* \(VAR 'quic_cid_stats'\)$", raw, re.M)) == len(references),
            f"{path.name}: CID map reference outside .maps")
    if not enabled:
        require(not declarations and not references, f"{path.name}: unexpected CID map evidence in compile-off BTF")
        return
    require(len(declarations) == 1 and re.fullmatch(r" type_id=\d+, linkage=global", declarations[0][1]),
            f"{path.name}: missing or ambiguous CID map declaration")
    var_id = declarations[0][0]
    memberships = [entry for entry in entries if entry[1] == var_id]
    require(len(re.findall(rf"^\[{var_id}\] ", raw, re.M)) == 1
            and len(memberships) == 1 and memberships[0][2] in (None, "quic_cid_stats")
            and references in ([], [var_id]), f"{path.name}: contradictory CID map membership")


def datapath_load(line, kind, function):
    """Return the loaded FD only for the exact program type and kernel name."""
    match = re.fullmatch(r'bpf\(BPF_PROG_LOAD, \{prog_type=BPF_PROG_TYPE_(\w+), insn_cnt=(\d+), .*\}, \d+\)\s+= (\d+)', line)
    names = re.findall(r'\bprog_name="([^"]*)"', line)
    if match and match[1] == kind and int(match[2]) > 0 and names == [function[:15]]:
        return int(match[3])
    return None


def trace_bytes(escaped):
    """Decode a complete strace byte string and reject unsupported escapes."""
    if not re.fullmatch(r'''(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\(?:[abfnrtv"\\]|x[0-9a-fA-F]{2}|[0-3][0-7]{2}|[0-7]{1,2}(?![0-7])))*''',
                        escaped):
        return None
    return codecs.escape_decode(escaped.encode("ascii"))[0]


def raw_tc_fd(line):
    options = re.findall(r'\{nla_len=(\d+), nla_type=NLA_F_NESTED\|TCA_OPTIONS\}, '
                         + TRACE_STRING + r'(?=[,\]])', line)
    if len(options) != 1:
        return None
    length, escaped = options[0]
    data = trace_bytes(escaped)
    if data is None or len(data) + 4 != int(length):
        return None
    fds = []
    while data:
        if len(data) < 4:
            return None
        size, kind = struct.unpack_from("<HH", data)
        aligned = (size + 3) & ~3
        if size < 4 or aligned > len(data):
            return None
        if kind & NLA_TYPE_MASK == TCA_BPF_FD:
            if kind != TCA_BPF_FD or size != 8:
                return None
            fds.append(struct.unpack_from("<i", data, 4)[0])
        data = data[aligned:]
    return fds[0] if len(fds) == 1 and fds[0] >= 0 else None


def request_flags(text):
    flags = text.split("|")
    if len(set(flags)) != len(flags) or not all(flag in REQUEST_FLAGS for flag in flags):
        return None
    return sum(REQUEST_FLAGS[flag] for flag in flags)


def attach_request(line, ifindex):
    """Identify the hook, program FD and header expected in the ACK."""
    socket = re.match(r"send(?:to|msg)\((\d+),", line)
    headers = re.findall(r"\{nlmsg_len=(\d+), nlmsg_type=(RTM_SETLINK|RTM_NEWTFILTER), "
                         r"nlmsg_flags=([^,]+), nlmsg_seq=(\d+), nlmsg_pid=(\d+)\}", line)
    sent = re.search(r" = ([1-9]\d*)$", line)
    if not socket or len(headers) != 1 or not sent:
        return None
    length, message, flag_text, seq, pid = headers[0]
    flags = request_flags(flag_text)
    if flags is None or flags & NETLINK_REQUEST_ACK != NETLINK_REQUEST_ACK or sent[1] != length:
        return None
    if message == "RTM_SETLINK":
        hook, index_field, fd_field = "xdp", "ifi_index", "IFLA_XDP_FD"
    else:
        parents = re.findall(r"\btcm_parent=(.+?), tcm_info=", line)
        if len(parents) != 1:
            return None
        parent = parents[0]
        clsact = re.search(r"\bTC_H_(?:CLSACT|INGRESS)\b|\b0xffff0000U?\b", parent, re.I)
        if parent in ("0xfffffff2", "4294967282") or (
                clsact and re.search(r"\bTC_H_MIN_INGRESS\b|\b0xfff2U?\b", parent, re.I)):
            hook = "ingress"
        elif parent in ("0xfffffff3", "4294967283") or (
                clsact and re.search(r"\bTC_H_MIN_EGRESS\b|\b0xfff3U?\b", parent, re.I)):
            hook = "egress"
        else:
            return None
        index_field, fd_field = "tcm_ifindex", "TCA_BPF_FD"
    indices = re.findall(rf'\b{index_field}=(\d+|if_nametoindex\("llb0"\))(?=[,}}])', line)
    if indices not in ([str(ifindex)], ['if_nametoindex("llb0")']):
        return None
    fds = re.findall(rf'\bnla_type=(?:NLA_F_NESTED\|)?{fd_field}\}}, (\d+)\b', line)
    if message == "RTM_NEWTFILTER" and re.search(r'\bTCA_OPTIONS\}, "', line):
        fd = raw_tc_fd(line) if not fds else None
    else:
        fd = int(fds[0]) if len(fds) == 1 else None
    if fd is None:
        return None
    return hook, fd, (int(socket[1]), seq), (int(length), ATTACH_MESSAGE_TYPES[message], flags, int(seq), int(pid))


def attach_ack(line):
    socket = re.match(r"recvmsg\((\d+),", line)
    received = re.search(r", 0\)\s+= ([1-9]\d*)$", line)
    if not socket or not received or int(received[1]) < RAW_ACK.size:
        return None
    if 'iov_base="' in line:
        iovec = re.search(r'msg_iov=\[\{iov_base=' + TRACE_STRING
                          + r', iov_len=(\d+)\}\], msg_iovlen=1, [^}]*\bmsg_flags=0\}', line)
        if not iovec or int(received[1]) != RAW_ACK.size or int(iovec[2]) < RAW_ACK.size:
            return None
        data = trace_bytes(iovec[1])
        if data is None or len(data) != RAW_ACK.size:
            return None
        length, kind, _, seq, _, error, *request = RAW_ACK.unpack(data)
        if length != len(data) or kind != 2 or error != 0 or request[3] != seq:  # NLMSG_ERROR with error 0.
            return None
        return (int(socket[1]), str(seq)), tuple(request)

    if re.search(r"\bmsg_flags=[^,}]*\bMSG_(?:C)?TRUNC\b", line):
        return None
    decoded = re.findall(r"\{nlmsg_len=(\d+), nlmsg_type=NLMSG_ERROR\b[^}]*\bnlmsg_seq=(\d+)\b[^}]*\}, "
                         r"\{error=0, msg=\{([^{}]+)\}\}", line)
    if len(decoded) != 1:
        return None
    length, seq, body = decoded[0]
    if not RAW_ACK.size <= int(length) <= int(received[1]):
        return None
    # The echoed header describes the original request and has its own length.
    entries = re.findall(r"\b(nlmsg_\w+)=([^, }]+)", body)
    fields = dict(entries)
    if "nlmsg_len" not in fields or "..." in body or len(entries) != len(fields):
        return None
    parsers = (("nlmsg_len", int), ("nlmsg_type", ATTACH_MESSAGE_TYPES.get), ("nlmsg_flags", request_flags),
               ("nlmsg_seq", int), ("nlmsg_pid", int))
    try:
        request = tuple(parse(fields[key]) if key in fields else None for key, parse in parsers)
    except ValueError:
        return None
    if any(value is None and key in fields for (key, _), value in zip(parsers, request)):
        return None
    return (int(socket[1]), seq), request


def attach_info(line):
    result = re.fullmatch(
        r"bpf\(BPF_OBJ_GET_INFO_BY_FD, \{info=\{bpf_fd=(\d+), info_len=\d+(?: => \d+)?, "
        r"info=\{type=BPF_PROG_TYPE_(\w+), id=([1-9]\d*)(?:, .*)?\}\}\}, \d+\)\s+= 0", line)
    if result:
        fd, kind, prog_id = result.groups()
        return int(fd), kind, int(prog_id)
    return None


def attach_program_id(line):
    # The admission-only send observer queries BPF_OBJ_GET_INFO_BY_FD and
    # writes this receipt from the same thread before sending the request.
    record = re.fullmatch(
        r'write\(2, "QLB_ATTACH_ID (\d+) (\d+) (\d+) ([1-9]\d*)\\n", (\d+)\)\s+= (\d+)', line)
    if record:
        socket, seq, fd, prog_id, size, written = record.groups()
        expected = len(f"QLB_ATTACH_ID {socket} {seq} {fd} {prog_id}\n")
        if int(size) == int(written) == expected:
            return (int(socket), seq), int(fd), int(prog_id)
    return None


def check_loads(capture, egress):
    snapshot = capture / "attachments.json"
    require(snapshot.is_file(), f"{capture.name}: missing kernel hook readback")
    rows = json.loads(snapshot.read_text())
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)
            and all(isinstance(rows[0].get(key), list) and all(isinstance(row, dict) for row in rows[0][key])
                    for key in ("xdp", "tc")), f"{capture.name}: bad kernel hook readback")
    xdp, tc = rows[0]["xdp"], rows[0]["tc"]
    wanted = ("xdp", "ingress", "egress") if egress else ("xdp", "ingress")
    require(len(xdp) == 1 and len(tc) == len(wanted) - 1
            and {str(row.get("kind")) for row in tc} == {f"clsact/{hook}" for hook in wanted[1:]},
            f"{capture.name}: unexpected XDP/TC hooks")
    attachments = {"xdp": xdp[0], **{row["kind"].split("/")[1]: row for row in tc}}
    ifindex = xdp[0].get("ifindex")
    ids = [row.get("id") for row in attachments.values()]
    require(type(ifindex) is int and ifindex > 0 and all(row.get("devname") == "llb0"
            and row.get("ifindex") == ifindex for row in attachments.values())
            and all(type(value) is int and value > 0 for value in ids)
            and len(ids) == len(set(ids)), f"{capture.name}: invalid hook program or interface identity")
    proven = {hook: [] for hook in ADMISSION_HOOKS}
    for path in sorted(capture.glob("trace.*")):
        obj = None
        loaded = {}
        pending = {}
        identity = None
        previous = ""
        for line in path.read_text().splitlines():
            marker = attach_program_id(line)
            if marker:
                require(identity is None, f"{capture.name}: ambiguous attach program identity")
                key, fd, prog_id = marker
                info = attach_info(previous)
                require(info and (info[0], info[2]) == (fd, prog_id),
                        f"{capture.name}: missing or contradictory attach FD-to-program-ID query")
                source = loaded.get(fd)
                require(source, f"{capture.name}: no successful kernel load for attach program query")
                require(info[1] == ADMISSION_HOOKS[source][1],
                        f"{capture.name}: {source} attach program query has wrong type")
                identity = marker
            previous = line
            opened = re.match(r'open(?:at)?\(.*?"([^"]+\.o)"', line)
            if opened:
                obj = None
                if opened[1].startswith("/opt/loxilb/") and re.search(r" = \d+$", line):
                    obj = opened[1].removeprefix("/opt/loxilb/")
            closed = re.match(r"close\((\d+)\)\s+= 0$", line)
            if closed:
                fd = int(closed[1])
                loaded.pop(fd, None)
                pending = {key: value for key, value in pending.items() if key[0] != fd}
                if identity and fd in (identity[0][0], identity[1]):
                    identity = None
            if obj and line.startswith("bpf(BPF_PROG_LOAD,"):
                for hook, (expected_obj, kind, function) in ADMISSION_HOOKS.items():
                    if obj == expected_obj:
                        fd = datapath_load(line, kind, function)
                        if fd is not None:
                            loaded[fd] = hook
            request = attach_request(line, ifindex)
            if request:
                hook, fd, key, header = request
                require(key not in pending, f"{capture.name}: ambiguous netlink request")
                bound_id = identity[2] if identity and identity[:2] == (key, fd) else None
                pending[key] = (hook, fd, loaded.get(fd), bound_id, header)
            if line.startswith(("sendto(", "sendmsg(")):
                identity = None
            ack = attach_ack(line)
            if ack and ack[0] in pending:
                hook, fd, source, bound_id, header = pending.pop(ack[0])
                if all(observed is None or observed == expected for observed, expected in zip(ack[1], header)):
                    proven[hook].append((path.name, fd, source, bound_id, ack[0]))
    require(all(len(proven[hook]) == 1 and proven[hook][0][2] == hook for hook in wanted)
            and (egress or not proven["egress"]),
            f"{capture.name}: no successful kernel load attributed to each expected object and hook")
    result = {}
    for hook in wanted:
        trace, fd, _, bound_id, (socket, seq) = proven[hook][0]
        require(bound_id is not None, f"{capture.name}: {hook} missing attach FD-to-program-ID evidence")
        require(bound_id == attachments[hook]["id"], f"{capture.name}: {hook} attach and readback program IDs differ")
        result[hook] = {"trace": trace, "fd": fd, "id": bound_id, "socket": socket, "seq": int(seq),
                        "object": ADMISSION_HOOKS[hook][0], "ifindex": ifindex}
    return result


def admission(evidence):
    compiler = {flavor: compiler_evidence(evidence / f"{flavor}-compiler", enabled)
                for flavor, enabled in (("default", True), ("compile-off", False))}
    log = (evidence / "admission.log").read_text()
    require(log.splitlines().count("PARSER_OK") == 1, "C parser test did not finish")
    cases = re.findall(r"^CASE (\S+) (\S+) (\d+)$", log, re.M)
    names = [f"{flavor}_egress_{egress}" for flavor in ("default", "compile_off") for egress in ("on", "off")]
    require([case[0] for case in cases] == names, "missing, duplicate or out-of-order R1 admission case")
    result = {}
    for index, (name, before, after) in enumerate(cases):
        begin = log.index(f"OBJECT {name} ")
        end = log.index(f"CASE {name} ", begin)
        block = log[begin:end]
        require("--- PASS: TestQuicCIDAdmission " in block and "--- SKIP:" not in block,
                f"{name}: admission test did not pass")
        require(f"{name}: quic_cid_stats pin opened and read after startup" in block,
                f"{name}: no live stale/active pin read proof")
        active = index < 2
        expected = "rc=0 err=<nil>" if active else "datapath built without the selector"
        require(any(expected in line for line in block.splitlines() if "selector-7 admission" in line),
                f"{name}: missing expected selector admission result")
        if not active:
            require(before == after == cases[1][2], f"{name}: the original stale pin ID changed")
        # Accept the old record's identity for historical replay only. Its
        # optional marker count cannot substitute for the per-object BTF.
        objects = re.findall(rf"^OBJECT {name} (\S+) ([0-9a-f]{{64}})(?: \d+)?$", block, re.M)
        require([obj for obj, _ in objects] == list(OBJECTS), f"{name}: missing object identities")
        build = compiler["default" if active else "compile-off"]
        capture = evidence / "runtime" / name
        for obj, digest in objects:
            require(digest == build[obj]["sha256"], f"{name}: compiler artifact and admission object hash mismatch for {obj}")
            function = next(function for expected, _, function in ADMISSION_HOOKS.values() if expected == obj)
            check_btf(capture / f"{obj}.{digest}.btf", active, function)
        result[name] = dict(pin=int(after), objects=dict(objects), hooks=check_loads(capture, name.endswith("_on")))
    require(result[names[0]]["objects"] == result[names[1]]["objects"], "default object identity drift")
    require(result[names[2]]["objects"] == result[names[3]]["objects"], "compile-off object identity drift")
    require(all(result[names[0]]["objects"][obj] != result[names[2]]["objects"][obj] for obj in OBJECTS),
            "a compile-off object is identical to the default object")
    return {"parser": "PASS", "cases": result, "compiler_evidence": compiler}


def one(events, name):
    hits = [row for row in events if row["event"] == name]
    require(len(hits) == 1, f"expected one {name}, observed {len(hits)}")
    return hits[0]


def cid_bytes(value, sid):
    cid = bytes.fromhex(value)
    return len(cid) == 9 and cid[0] >> 5 == 3 and cid[1:5] == ipaddress.IPv4Address(sid).packed


def packets(events):
    require(len(events) >= 2 and events[0]["event"] == "ready" and events[-1]["event"] == "stopped"
            and events[-1].get("dropped") == 0, "packet observer coverage missing or dropped packets")
    require(all(row["event"] == "packet" for row in events[1:-1]), "malformed packet observations")
    return events[1:-1]


def steering_exchange(arm, expected_selector, expected_backend=None):
    require(arm["selector"] == expected_selector and arm["ct_fresh"] is True,
            "selector or fresh conntrack evidence missing")
    request = bytes.fromhex(arm["payload"])
    backend = arm["client_reply"]["backend"]
    expected = backend.encode() + b"|" + request
    peer = arm["client_reply"]["peer"]
    require(backend in (A, B) and peer == [VIP, UDP_PORT]
            and bytes.fromhex(arm["client_reply"]["payload"]) == expected, "complete VIP reply missing")
    require(expected_backend is None or backend == expected_backend, f"wrong answering backend: {backend}")
    receipts = [(where, row) for where, logs in arm["backends"].items() for row in logs
                if row["event"] == "receipt" and row["payload"] == arm["payload"]]
    require(set(arm["backends"]) == {A, B} and len(receipts) == 1
            and receipts[0][0] == backend, "expected one matching receipt on the selected backend only")
    front = packets(arm["wire"]["front"])
    require(any((row["src"], row["sport"], row["dst"], row["dport"], row["sha256"])
                == (CLIENT, arm["source_port"], VIP, UDP_PORT, sha(request)) for row in front)
            and any((row["src"], row["sport"], row["dst"], row["dport"], row["sha256"])
                    == (VIP, UDP_PORT, CLIENT, arm["source_port"], sha(expected)) for row in front),
            "missing matching request or reply at the LB front")
    for where in (A, B):
        seen = packets(arm["wire"][where])
        ingress = [row for row in seen if row["dst"] == where and row["dport"] == TARGET
                   and row["sha256"] == sha(request)]
        require(len(ingress) == int(where == backend), f"missing or unexpected wire delivery at {where}")
    return backend


def steering(pairs):
    require(set(pairs) == set(STEERING_PROBES), "missing steering or fallback comparison")
    require(pairs["unknown-sid-a"]["hash"]["source_port"] != pairs["unknown-sid-b"]["hash"]["source_port"],
            "unknown-SID controls must use distinct source tuples")
    output = {}
    for case, (want_cr, want_sid, hash_backend, cid_backend, expected_delta) in STEERING_PROBES.items():
        plain, cid = pairs[case]["hash"], pairs[case]["cid"]
        require(all(plain[field] == cid[field] for field in ("slots", "payload", "source_port")),
                f"{case}: tuple, packet or ordered slots changed")
        payload = bytes.fromhex(cid["payload"])
        require(len(payload) >= 10 and payload[0] & 0xc0 == 0x40, f"{case}: missing short-header probe")
        sid = str(ipaddress.IPv4Address(payload[2:6]))
        require((payload[1] >> 5, sid) == (want_cr, want_sid), f"{case}: probe CR or SID does not match the case")
        control = steering_exchange(plain, 1, hash_backend)
        selected = steering_exchange(cid, 7, cid_backend)
        before, after = cid["before"], cid["after"]
        require(before.keys() == after.keys() == set(COUNTERS), f"{case}: missing per-rule counter evidence")
        delta = tuple(after[name] - before[name] for name in COUNTERS)
        require(delta == expected_delta, f"{case}: unexpected CID counter delta {delta}")
        output[case] = dict(control=control, selected=selected, delta=delta)
    return output


def rebinding(data):
    events = data["client"]
    dial = one(events, "dial")
    one(events, "connection-start")
    handshake = one(events, "handshake")
    head, switch, result = (one(events, name) for name in ("headers", "switching", "result"))
    connection = dial["connection"]
    require(dial["sdk"] == "v0.53.0" and handshake["alpn"] == "h3"
            and all(row["connection"] == connection for row in (handshake, head, switch, result)),
            "HTTP/3 connection identity changed")
    require(not any(row["event"] in ("redial", "replacement-handshake") for row in events),
            "replacement connection observed")
    old, new = switch["old"], switch["new"]
    old_ip, old_port = old.rsplit(":", 1)
    new_ip, new_port = new.rsplit(":", 1)
    require(old_ip == new_ip == CLIENT and old_port != new_port and result["old"] == head["old"] == old
            and result["new"] == new and 0 < switch["before"] == result["before"] < HTTP3_BYTES
            and result["after"] == HTTP3_BYTES - result["before"], "source-port-only switch during response unproved")
    backend = head["backend"]
    require(head["status"] == result["status"] == 200 and result["protocol"] == "HTTP/3.0"
            and result["backend"] == backend and result["bytes"] == HTTP3_BYTES
            and result["sha256"] == HTTP3_HASH, "incomplete or mismatched HTTP/3 response")
    require(set(data["servers"]) == {A, B} and backend in (A, B), "missing independent server logs")
    for address, rows in data["servers"].items():
        ready = one(rows, "ready")
        require(ready["sdk"] == "v0.53.0" and ready["cr"] == 3 and ready["length"] == 9
                and ready["sid"] == ipaddress.IPv4Address(address).packed.hex(), "wrong server SDK or CID generator")
        emitted = {row["cid"] for row in rows if row["event"] == "issued-cid"}
        announcements = [row for row in rows if row["event"] in ("server-initial-cid", "server-new-cid")]
        require(all(cid_bytes(cid, address) for cid in emitted)
                and all(row["cid"] in emitted and row["backend"] == address for row in announcements),
                "server issued a CID without its expected CR/SID")
        request = [row for row in rows if row.get("path") == "/" + connection]
        if address == backend:
            start, end = one(request, "start"), one(request, "complete")
            original_issued = [row for row in announcements if row["connection"] == start["connection"]]
            require(start["backend"] == end["backend"] == backend and start["connection"] == end["connection"]
                    and bool(start["connection"]) and end["bytes"] == HTTP3_BYTES
                    and len({row["cid"] for row in original_issued if row["event"] == "server-initial-cid"}) == 1
                    and any(row["event"] == "server-new-cid" for row in original_issued),
                    "original backend completion or connection-scoped CID evidence missing")
        else:
            require(not request, "matching request also observed on the other backend")
    sent = one(events, "socket-write-new")
    order = [events.index(row) for row in (dial, handshake, head, switch, sent, result)]
    require(order == sorted(order) and any(
        row["event"] == "socket-read-new" and row["local"] == new
        for row in events[events.index(switch)+1:events.index(result)]),
        "missing ordered rebinding observations during the original response")
    require(sent["local"] == new and cid_bytes(sent["cid"], backend),
            "new socket send with expected CID missing")
    for label in ("client", "front"):
        first = next((row for row in packets(data["wire"][label])
                      if (row["src"], row["sport"], row["dst"], row["dport"])
                      == (CLIENT, int(new_port), VIP, HTTP3_PORT) and row.get("cid")), None)
        require(first is not None and first["sha256"] == sent["sha256"] and first["cid"] == sent["cid"],
                f"missing or mismatched first new-tuple short-header packet at {label}")
    require(any(row["dst"] == backend and row["dport"] == TARGET
                and row["sha256"] == sent["sha256"] and row.get("cid") == sent["cid"]
                for row in packets(data["wire"][backend])), "new-port packet did not reach original backend")
    require(any(row["cid"] == sent["cid"] and row["time_ns"] <= sent["time_ns"] for row in original_issued),
            "full rebinding CID was not issued by the original backend on the tested connection before this send")
    other = B if backend == A else A
    require(not any(row["sha256"] == sent["sha256"] for row in packets(data["wire"][other])),
            "new-tuple packet reached other backend")
    return {"backend": backend, "old": old, "new": new, "bytes": HTTP3_BYTES, "sha256": HTTP3_HASH,
            "client_sdk": "quic-go v0.53.0", "server_sdk": "quic-go v0.53.0", "cr": 3, "sid": backend, "rebinding_cid": sent["cid"]}


def report(path, verify):
    try:
        result = {"verdict": "PASS", "evidence": verify()}
    except (ValueError, KeyError, TypeError, OSError, SubprocessError) as exc:
        result = {"verdict": "NOT PASS", "finding": str(exc)}
    path.write_text(json.dumps(result, indent=2) + "\n")
    print(result["verdict"], result.get("finding", "all required evidence present"))
    return int(result["verdict"] != "PASS")


if __name__ == "__main__":
    check, directory = sys.argv[1:]
    evidence = Path(directory)
    if check != "admission":
        raise SystemExit("expected admission check")
    raise SystemExit(report(evidence / "verdict.json", lambda: admission(evidence)))
