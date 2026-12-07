"""Synthetic offline receipts. No container, namespace, socket or traffic is started."""
from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import socket
import struct
import tempfile
import unittest

from verdict import (A, B, CLIENT, COUNTERS, HTTP3_BYTES, HTTP3_HASH, HTTP3_PORT, OBJECTS,
                     TARGET, UDP_PORT, VIP, EvidenceError, admission, rebinding, sha, steering)
from wire import udp


def observation(*rows):
    return [{"event": "ready"}, *rows, {"event": "stopped", "dropped": 0}]


def packet(src, sport, dst, dport, digest):
    return dict(event="packet", src=src, sport=sport, dst=dst, dport=dport, sha256=digest)


def make_arm(payload, backend, selector, delta, source=44001):
    request = payload.hex()
    reply = backend.encode() + b"|" + payload
    per_ip = {ip: [{"event": "receipt", "payload": request}] if backend == ip else [] for ip in (A, B)}
    wire = {"front": observation(packet(CLIENT, source, VIP, UDP_PORT, sha(payload)),
                                 packet(VIP, UDP_PORT, CLIENT, source, sha(reply)))}
    wire.update({ip: observation(packet(VIP, source, ip, TARGET, sha(payload))) if ip == backend else observation()
                 for ip in (A, B)})
    return dict(selector=selector, ct_fresh=True, payload=request, source_port=source,
                slots=[(ip, False, VIP, TARGET, 1, 0) for ip in (A, B)], backends=per_ip,
                client_reply={"backend": backend, "peer": [VIP, UDP_PORT], "payload": reply.hex()},
                before=dict.fromkeys(COUNTERS, 0), after=dict(zip(COUNTERS, delta)), wire=wire)


def synthetic_steering():
    pairs = {}
    for label, cr, sid, control, out, delta, source in (
            ("active", 3, B, A, B, (1, 0, 0), 44001),
            ("bad-cr", 4, B, A, A, (0, 1, 0), 44001),
            ("unknown-sid-a", 3, "198.18.254.2", A, A, (0, 0, 1), 44001),
            ("unknown-sid-b", 3, "198.18.254.2", B, B, (0, 0, 1), 44002)):
        payload = bytes([0x41, cr << 5 | 8]) + socket.inet_aton(sid) + b"\x01\x02\x03\x04nonce"
        pairs[label] = {"hash": make_arm(payload, control, 1, (0, 0, 0), source),
                        "cid": make_arm(payload, out, 7, delta, source)}
    return pairs


def synthetic_http3():
    token, old, new = "s2", f"{CLIENT}:44001", f"{CLIENT}:44002"
    prefix = "60" + ipaddress.IPv4Address(B).packed.hex() + "000000"
    initial, replacement = prefix + "01", prefix + "02"
    client = [
        dict(event="dial", sdk="v0.53.0", connection=token),
        dict(event="connection-start"),
        dict(event="handshake", connection=token, alpn="h3"),
        dict(event="headers", connection=token, backend=B, status=200, old=old),
        dict(event="switching", connection=token, old=old, new=new, before=100),
        dict(event="socket-write-new", local=new, time_ns=200),
        dict(event="socket-read-new", local=new),
        dict(event="result", connection=token, old=old, new=new, backend=B, status=200,
             protocol="HTTP/3.0", before=100, after=HTTP3_BYTES - 100, bytes=HTTP3_BYTES, sha256=HTTP3_HASH),
    ]
    servers = {ip: [dict(event="ready", sdk="v0.53.0", cr=3, length=9, sid=socket.inet_aton(ip).hex())]
               for ip in (A, B)}
    servers[B] += [dict(event="issued-cid", cid=initial),
                   dict(event="server-initial-cid", cid=initial, connection=1, backend=B, time_ns=100),
                   dict(event="issued-cid", cid=replacement),
                   dict(event="server-new-cid", cid=replacement, connection=1, backend=B, time_ns=110),
                   dict(event="start", path="/s2", backend=B, connection=1),
                   dict(event="complete", path="/s2", backend=B, connection=1, bytes=HTTP3_BYTES)]
    observed = packet(CLIENT, 44002, VIP, HTTP3_PORT, "")
    data = dict(client=client, servers=servers,
                wire={"client": observation(observed), "front": observation(deepcopy(observed)),
                      B: observation(packet(VIP, 44002, B, TARGET, "")), A: observation()})
    set_rebinding_cid(data, replacement)
    return data


def set_rebinding_cid(data, cid):
    digest = sha(bytes.fromhex("41" + cid) + b"synthetic body")
    sent = next(row for row in data["client"] if row["event"] == "socket-write-new")
    sent.update(cid=cid, sha256=digest)
    for label in ("client", "front", B):
        data["wire"][label][1].update(cid=cid, sha256=digest)


def synthetic_btf(active, function):
    lines = ["[1] INT 'int' size=4 bits_offset=0 nr_bits=32 encoding=SIGNED",
             "[2] VAR 'other_map' type_id=1, linkage=global",
             f"[3] FUNC '{function}' type_id=1 linkage=global"]
    if active:
        lines.append("[4] VAR 'quic_cid_stats' type_id=1, linkage=global")
    lines += [f"[5] DATASEC '.maps' size=0 vlen={2 if active else 1}",
              "\ttype_id=2 offset=0 size=4 (VAR 'other_map')"]
    if active:
        lines.append("\ttype_id=4 offset=0 size=4 (VAR 'quic_cid_stats')")
    return "\n".join(lines) + "\n"


def synthetic_attachment(hook, obj, fd, prog_id):
    """A constructed same-thread object open, load, attach and route ACK."""
    if hook == "xdp":
        kind, name = "XDP", "xdp_packet_func"
        message = 'RTM_SETLINK, nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK, nlmsg_seq=100, nlmsg_pid=0}, '
        message += f'{{ifi_index=if_nametoindex("llb0")}}, [{{{{nla_len=8, nla_type=IFLA_XDP_FD}}, {fd}}}]]'
    else:
        kind, name = "SCHED_CLS", "tc_packet_func_"
        parent = "0xfffffff2" if hook == "ingress" else "0xfffffff3"
        message = 'RTM_NEWTFILTER, nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK, nlmsg_seq=100, nlmsg_pid=0}, '
        message += f'{{tcm_ifindex=if_nametoindex("llb0"), tcm_parent={parent}, tcm_info=0}}, '
        message += f'[{{{{nla_len=8, nla_type=TCA_BPF_FD}}, {fd}}}]]'
    marker = f"QLB_ATTACH_ID 5 100 {fd} {prog_id}"
    count = len(marker) + 1
    return [
        f'openat(AT_FDCWD, "/opt/loxilb/{obj}", O_RDONLY) = 7',
        f'bpf(BPF_PROG_LOAD, {{prog_type=BPF_PROG_TYPE_{kind}, insn_cnt=44, prog_name="{name}"}}, 148) = {fd}',
        f'bpf(BPF_OBJ_GET_INFO_BY_FD, {{info={{bpf_fd={fd}, info_len=216, '
        f'info={{type=BPF_PROG_TYPE_{kind}, id={prog_id}}}}}}}, 128) = 0',
        f'write(2, "{marker}\\n", {count}) = {count}',
        f'sendto(5, [{{nlmsg_len=64, nlmsg_type={message}, 64, 0, NULL, 0) = 64',
        'recvmsg(5, {msg_iov=[{iov_base=[{nlmsg_len=36, nlmsg_type=NLMSG_ERROR, nlmsg_seq=100, nlmsg_pid=1},'
        ' {error=0, msg={nlmsg_len=64}}], iov_len=36}]}, 0) = 36',
        'close(5) = 0',
    ]


def synthetic_admission(evidence, *, missing=False, no_compile_proof=False, wrong_pin=False):
    for flavor, active in (("default", True), ("compile-off", False)):
        artifacts = evidence / f"{flavor}-compiler"
        artifacts.mkdir()
        for obj in OBJECTS:
            flag = ["-DHAVE_DP_QUIC_CID=1"] if active else []
            variant = "default" if active else "compile_off"
            record = ["1" if active else "0", sha((obj + variant).encode()), "/usr/bin/clang",
                      "-target", "bpf", *flag, "-c", "-o", obj, obj[:-2] + ".c"]
            (artifacts / f"{obj}.argv").write_bytes("\0".join([*record, ""]).encode())
            _, digest, compiler, *_ = record
            (artifacts / f"{obj}.version").write_text(
                f"compiler={compiler}\nobject_sha256={digest}\nsynthetic clang version\n")
    log = ["PARSER_OK"]
    for flavor in ("default", "compile_off"):
        active = flavor == "default"
        for egress in ("on", "off"):
            name = f"{flavor}_egress_{egress}"
            if missing and name == "compile_off_egress_off":
                continue
            capture = evidence / "runtime" / name
            capture.mkdir(parents=True)
            xdp, tc, trace = [], [], []
            for number, (obj, hook) in enumerate(zip(OBJECTS, ("xdp", "ingress", "egress")), 10):
                digest = sha((obj + flavor).encode())
                log.append(f"OBJECT {name} {obj} {digest}")
                function = "xdp_packet_func" if hook == "xdp" else "tc_packet_func_fast"
                (capture / f"{obj}.{digest}.btf").write_text(synthetic_btf(active, function))
                if hook == "egress" and egress == "off":
                    continue
                attached = {"id": number + 4000, "ifindex": 2, "devname": "llb0"}
                if hook == "xdp":
                    xdp.append(attached)
                else:
                    tc.append(dict(attached, kind=f"clsact/{hook}"))
                if not (no_compile_proof and not active and hook == "xdp"):
                    trace.extend(synthetic_attachment(hook, obj, number, attached["id"]))
            (capture / "attachments.json").write_text(json.dumps([{"xdp": xdp, "tc": tc}]))
            (capture / "trace.1000").write_text("\n".join(trace) + "\n")
            log += [f"{name}: quic_cid_stats pin opened and read after startup",
                    f"selector-7 admission {'rc=0 err=<nil>' if active else 'rc=1 err=datapath built without the selector'}",
                    "--- PASS: TestQuicCIDAdmission (1.00s)"]
            log.append(f"CASE {name} {'-' if active else '11'} {12 if wrong_pin and not active else 11}")
    (evidence / "admission.log").write_text("\n".join(log))


class SyntheticVerdicts(unittest.TestCase):
    def test_all_three_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp)
            synthetic_admission(evidence)
            self.assertEqual(len(admission(evidence)["cases"]), 4)
        self.assertEqual(steering(synthetic_steering())["active"]["selected"], B)
        self.assertEqual(rebinding(synthetic_http3())["sha256"], HTTP3_HASH)

    def test_admission_negative(self):
        for options, message in (
                ({"missing": True}, "missing, duplicate"), ({"no_compile_proof": True}, "no successful kernel load"),
                ({"wrong_pin": True}, "stale pin ID changed")):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as tmp:
                evidence = Path(tmp)
                synthetic_admission(evidence, **options)
                with self.assertRaisesRegex(EvidenceError, message):
                    admission(evidence)

    def test_admission_missing_compiler_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp)
            synthetic_admission(evidence)
            (evidence / "compile-off-compiler" / f"{OBJECTS[0]}.argv").unlink()
            with self.assertRaisesRegex(EvidenceError, "missing actual compiler command"):
                admission(evidence)

    def test_wrong_backend(self):
        evidence = synthetic_steering()
        good = evidence["active"]["cid"]
        evidence["active"]["cid"] = make_arm(bytes.fromhex(good["payload"]), A, 7, (1, 0, 0))
        with self.assertRaisesRegex(EvidenceError, "wrong answering backend"):
            steering(evidence)

    def test_fallback_rejects_fixed_backends_even_with_correct_counters(self):
        for label, fixed, delta in (("bad-cr", B, (0, 1, 0)),
                                    ("unknown-sid-a", B, (0, 0, 1)),
                                    ("unknown-sid-b", A, (0, 0, 1))):
            with self.subTest(label=label, fixed=fixed):
                data = synthetic_steering()
                good = data[label]["cid"]
                data[label]["cid"] = make_arm(bytes.fromhex(good["payload"]), fixed, 7, delta, good["source_port"])
                with self.assertRaisesRegex(EvidenceError, "wrong answering backend"):
                    steering(data)

    def test_bad_cr_needs_a_hash_control_even_if_b_matches_on_both_arms(self):
        data = synthetic_steering()
        payload = bytes.fromhex(data["bad-cr"]["hash"]["payload"])
        data["bad-cr"] = {"hash": make_arm(payload, B, 1, (0, 0, 0)), "cid": make_arm(payload, B, 7, (0, 1, 0))}
        with self.assertRaisesRegex(EvidenceError, "wrong answering backend"):
            steering(data)

    def test_unknown_sid_requires_both_controls_on_distinct_tuples(self):
        data = synthetic_steering()
        del data["unknown-sid-b"]
        with self.assertRaisesRegex(EvidenceError, "missing steering or fallback"):
            steering(data)
        data = synthetic_steering()
        data["unknown-sid-b"]["hash"]["source_port"] = data["unknown-sid-a"]["hash"]["source_port"]
        with self.assertRaisesRegex(EvidenceError, "distinct source tuples"):
            steering(data)

    def test_missing_wire_and_counters(self):
        data = synthetic_steering()
        data["active"]["cid"]["wire"][B] = observation()
        with self.assertRaisesRegex(EvidenceError, "wire delivery"):
            steering(data)
        data = synthetic_steering()
        del data["unknown-sid-a"]["cid"]["after"]["miss"]
        with self.assertRaisesRegex(EvidenceError, "counter evidence"):
            steering(data)

    def test_stale_ct_and_changed_slots(self):
        data = synthetic_steering()
        data["active"]["cid"]["ct_fresh"] = False
        with self.assertRaisesRegex(EvidenceError, "fresh conntrack"):
            steering(data)
        data = synthetic_steering()
        data["bad-cr"]["cid"]["slots"].reverse()
        with self.assertRaisesRegex(EvidenceError, "ordered slots changed"):
            steering(data)

    def test_redial_and_replacement_handshake(self):
        for event in ("dial", "handshake", "connection-start", "replacement-handshake"):
            with self.subTest(event=event):
                data = synthetic_http3()
                data["client"].insert(-1, {"event": event})
                with self.assertRaisesRegex(EvidenceError, "expected one|replacement connection"):
                    rebinding(data)

    def test_incomplete_http3_response(self):
        data = synthetic_http3()
        data["client"][-1]["sha256"] = sha(b"partial")
        with self.assertRaisesRegex(EvidenceError, "incomplete or mismatched"):
            rebinding(data)

    def test_missing_new_tuple_bad_replacement_cid_and_wrong_connection(self):
        data = synthetic_http3()
        data["wire"]["front"] = observation()
        with self.assertRaisesRegex(EvidenceError, "first new-tuple short-header packet"):
            rebinding(data)
        data = synthetic_http3()
        replacement = next(row for row in data["servers"][B] if row["event"] == "server-new-cid")
        replacement["cid"] = "00" + replacement["cid"][2:]
        with self.assertRaisesRegex(EvidenceError, "expected CR/SID"):
            rebinding(data)
        data = synthetic_http3()
        data["servers"][B][-1]["connection"] = 2
        with self.assertRaisesRegex(EvidenceError, "original backend"):
            rebinding(data)

    def test_ipv4_udp_wire_decode(self):
        payload = b"wire-sample"
        ethernet = bytes(12) + bytes.fromhex("0800")
        ipv4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0,
                           socket.inet_aton(CLIENT), socket.inet_aton(VIP))
        frame = ethernet + ipv4 + struct.pack("!HHHH", 44002, HTTP3_PORT, 8 + len(payload), 0) + payload
        self.assertEqual(udp(frame), dict(src=CLIENT, sport=44002, dst=VIP, dport=HTTP3_PORT, sha256=sha(payload)))
        self.assertIsNone(udp(frame[:-1]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
