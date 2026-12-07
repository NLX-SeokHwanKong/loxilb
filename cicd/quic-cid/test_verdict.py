"""Synthetic offline receipts. No container, namespace, socket or traffic is started."""
from copy import deepcopy
import ipaddress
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


def make_arm(payload, backend, selector, delta):
    request = payload.hex()
    reply = backend.encode() + b"|" + payload
    per_ip = {ip: [{"event": "receipt", "payload": request}] if backend == ip else [] for ip in (A, B)}
    wire = {"front": observation(packet(CLIENT, 44001, VIP, UDP_PORT, sha(payload)),
                                 packet(VIP, UDP_PORT, CLIENT, 44001, sha(reply)))}
    wire.update({ip: observation(packet(VIP, 44001, ip, TARGET, sha(payload))) if ip == backend else observation()
                 for ip in (A, B)})
    return dict(selector=selector, ct_fresh=True, payload=request, source_port=44001,
                slots=[(ip, False, VIP, TARGET, 1, 0) for ip in (A, B)], backends=per_ip,
                client_reply={"backend": backend, "peer": [VIP, UDP_PORT], "payload": reply.hex()},
                before=dict.fromkeys(COUNTERS, 0), after=dict(zip(COUNTERS, delta)), wire=wire)


def synthetic_steering():
    pairs = {}
    for label, cr, sid, out, delta in (
            ("active", 3, B, B, (1, 0, 0)),
            ("bad-cr", 4, B, A, (0, 1, 0)),
            ("unknown-sid", 3, "198.18.254.2", A, (0, 0, 1))):
        payload = bytes([0x41, cr << 5 | 8]) + socket.inet_aton(sid) + b"\x01\x02\x03\x04nonce"
        pairs[label] = {"hash": make_arm(payload, A, 1, (0, 0, 0)), "cid": make_arm(payload, out, 7, delta)}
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
    log = ["PARSER_OK"]
    for flavor in ("default", "compile_off"):
        active = flavor == "default"
        for egress in ("on", "off"):
            name = f"{flavor}_egress_{egress}"
            if missing and name == "compile_off_egress_off":
                continue
            for obj in OBJECTS:
                log.append(f"OBJECT {name} {obj} {sha((obj+flavor).encode())} {int(active)}")
            log += [f"{name}: quic_cid_stats pin opened and read after startup",
                    f"selector-7 admission {'rc=0 err=<nil>' if active else 'rc=1 err=datapath built without the selector'}",
                    "--- PASS: TestQuicCIDAdmission (1.00s)"]
            for obj in OBJECTS:
                if no_compile_proof and not active and obj == OBJECTS[0]:
                    continue
                log += [f'LOAD {name} {obj} openat(AT_FDCWD, "/opt/loxilb/{obj}", O_RDONLY) = 7',
                        f"LOAD {name} {obj} bpf(BPF_PROG_LOAD, ...) = 8"]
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

    def test_missing_wire_and_counters(self):
        data = synthetic_steering()
        data["active"]["cid"]["wire"][B] = observation()
        with self.assertRaisesRegex(EvidenceError, "wire delivery"):
            steering(data)
        data = synthetic_steering()
        del data["unknown-sid"]["cid"]["after"]["miss"]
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
