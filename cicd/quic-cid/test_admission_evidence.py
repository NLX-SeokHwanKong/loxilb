"""Constructed offline admission evidence. No datapath is built or loaded."""

import json
from pathlib import Path
import tempfile
import unittest

from test_verdict import synthetic_admission
from verdict import EvidenceError, admission, check_btf, check_loads

PROBE = ('bpf(BPF_PROG_LOAD, {prog_type=BPF_PROG_TYPE_SOCKET_FILTER, '
         'insn_cnt=2, prog_name=""}, 148) = 10')


class AdmissionEvidence(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.evidence = Path(self.temporary.name)
        synthetic_admission(self.evidence)
        self.on = self.evidence / "runtime" / "default_egress_on"
        self.off = self.evidence / "runtime" / "compile_off_egress_off"
        self.trace = self.on / "trace.1000"

    def test_declaration_with_reference_and_egress_profiles_pass(self):
        original = self.trace.read_text()
        header, load, rest = original.split("\n", 2)
        self.trace.write_text("\n".join((header, PROBE, load, rest)))
        result = admission(self.evidence)
        self.assertEqual(set(result["cases"]["default_egress_on"]["hooks"]), {"xdp", "ingress", "egress"})
        self.assertEqual(set(result["cases"]["compile_off_egress_off"]["hooks"]), {"xdp", "ingress"})

    def test_missing_or_wrong_hash_raw_btf_stops_admission(self):
        original = next(self.on.glob("llb_xdp_main.o.*.btf"))
        original.rename(self.on / f'llb_xdp_main.o.{"0" * 64}.btf')
        with self.assertRaisesRegex(EvidenceError, "missing raw BTF"):
            admission(self.evidence)

    def test_missing_duplicate_and_contradictory_cid_map_evidence(self):
        btf = next(self.on.glob("llb_xdp_main.o.*.btf"))
        raw = btf.read_text()
        for label, change in (
                ("reference only", raw.replace("[4] VAR 'quic_cid_stats' type_id=1, linkage=global\n", "")),
                ("duplicate declaration", raw + "[6] VAR 'quic_cid_stats' type_id=1, linkage=global\n"),
                ("duplicate type ID", raw + "[4] INT 'int' size=4 bits_offset=0 nr_bits=32 encoding=SIGNED\n"),
                ("wrong reference ID", raw.replace("type_id=4 offset=", "type_id=8 offset=")),
                ("wrong section", raw.replace("DATASEC '.maps'", "DATASEC '.data'")),
                ("truncated members", raw.replace("vlen=2", "vlen=3"))):
            with self.subTest(label=label):
                btf.write_text(change)
                with self.assertRaises(EvidenceError):
                    check_btf(btf, True, "xdp_packet_func")

    def test_compile_off_rejects_declaration_or_orphan_reference(self):
        btf = next(self.off.glob("llb_xdp_main.o.*.btf"))
        raw = btf.read_text()
        for addition in (
                "[6] VAR 'quic_cid_stats' type_id=1, linkage=global\n",
                "[6] DATASEC '.data' size=0 vlen=1\n\ttype_id=42 offset=0 size=4 (VAR 'quic_cid_stats')\n"):
            with self.subTest(addition=addition):
                btf.write_text(raw + addition)
                with self.assertRaisesRegex(EvidenceError, "unexpected CID map evidence|CID map reference outside"):
                    check_btf(btf, False, "xdp_packet_func")

    def test_wrong_load_or_attach_cannot_satisfy_same_hook(self):
        raw = self.trace.read_text()
        for label, change in (
                ("successful socket filter", raw.replace(raw.splitlines()[1], PROBE, 1)),
                ("same type wrong name", raw.replace('prog_name="xdp_packet_func"', 'prog_name="other_xdp"', 1)),
                ("same type and name wrong object", raw.replace("/opt/loxilb/llb_xdp_main.o", "/tmp/llb_xdp_main.o", 1)),
                ("different object opened before load", raw.replace("\nbpf(", '\nopenat(AT_FDCWD, "/tmp/other.o", O_RDONLY) = 21\nbpf(', 1)),
                ("runtime TC hooks swapped", raw.replace("0xfffffff2", "SWAP").replace("0xfffffff3", "0xfffffff2")
                 .replace("SWAP", "0xfffffff3")),
                ("wrong FD", raw.replace("IFLA_XDP_FD}, 10", "IFLA_XDP_FD}, 99", 1)),
                ("closed FD", raw.replace("\nsendto", "\nclose(10) = 0\nsendto", 1)),
                ("missing ACK", raw.replace("error=0,", "error=-EINVAL,", 1)),
                ("different interface", raw.replace('ifi_index=if_nametoindex("llb0")', "ifi_index=5", 1))):
            with self.subTest(label=label), self.assertRaisesRegex(EvidenceError, "no successful kernel load"):
                self.assertNotEqual(change, raw)
                self.trace.write_text(change)
                check_loads(self.on, True)

    def test_snapshot_cannot_replace_attribution(self):
        self.trace.unlink()
        with self.assertRaisesRegex(EvidenceError, "no successful kernel load"):
            check_loads(self.on, True)

    def test_ingress_and_egress_cannot_share_a_program_id(self):
        path = self.on / "attachments.json"
        rows = json.loads(path.read_text())
        rows[0]["tc"][1]["id"] = rows[0]["tc"][0]["id"]
        path.write_text(json.dumps(rows))
        with self.assertRaisesRegex(EvidenceError, "invalid hook program or interface identity"):
            check_loads(self.on, True)

    def test_egress_off_rejects_unexpected_kernel_hook(self):
        path = self.off / "attachments.json"
        rows = json.loads(path.read_text())
        rows[0]["tc"].append(dict(rows[0]["tc"][0], kind="clsact/egress", id=99))
        path.write_text(json.dumps(rows))
        with self.assertRaisesRegex(EvidenceError, "unexpected XDP/TC hooks"):
            check_loads(self.off, False)

    def test_valid_control_joins_distinct_fds_and_kernel_ids(self):
        hooks = admission(self.evidence)["cases"][self.on.name]["hooks"]
        self.assertEqual({k: (v["fd"], v["id"]) for k, v in hooks.items()},
                         {"xdp": (10, 4010), "ingress": (11, 4011), "egress": (12, 4012)})

    def test_swapped_tc_ids_rejected_without_trace_changes(self):
        readback = self.on / "attachments.json"
        rows = json.loads(readback.read_text())
        original = self.trace.read_bytes()
        ingress, egress = rows[0]["tc"]
        ingress["id"], egress["id"] = egress["id"], ingress["id"]
        readback.write_text(json.dumps(rows))
        with self.assertRaisesRegex(EvidenceError, "ingress attach and readback program IDs differ"):
            admission(self.evidence)
        self.assertEqual(self.trace.read_bytes(), original)

    def test_unrelated_unique_positive_id_rejected_for_each_hook(self):
        readback = self.on / "attachments.json"
        original = readback.read_text()
        for family, index, hook in (("xdp", 0, "xdp"), ("tc", 0, "ingress"), ("tc", 1, "egress")):
            with self.subTest(hook=hook):
                rows = json.loads(original)
                rows[0][family][index]["id"] = 9090
                readback.write_text(json.dumps(rows))
                with self.assertRaisesRegex(EvidenceError, f"{hook} attach and readback program IDs differ"):
                    admission(self.evidence)

    def test_missing_or_unbound_identity_evidence_rejected(self):
        original = self.trace.read_text()
        receipt = next(row for row in original.splitlines() if "QLB_ATTACH_ID 5 100 10 " in row)
        for changed, finding in (
                ("", "xdp missing attach FD-to-program-ID evidence"),
                (receipt.replace("5 100 10", "5 101 10"), "xdp missing attach FD-to-program-ID evidence"),
                (receipt.replace("5 100 10", "5 100 11"), "contradictory attach FD-to-program-ID query"),
                (receipt[:-2] + "1", "xdp missing attach FD-to-program-ID evidence")):
            with self.subTest(receipt=changed):
                self.trace.write_text(original.replace(receipt, changed, 1))
                with self.assertRaisesRegex(EvidenceError, finding):
                    admission(self.evidence)

    def test_attach_marker_requires_matching_successful_same_thread_query(self):
        raw = self.trace.read_text()
        query = next(row for row in raw.splitlines() if row.startswith("bpf(BPF_OBJ_GET_INFO_BY_FD,"))
        for label, changed, finding in (
                ("missing query", "", "missing or contradictory"),
                ("wrong FD", query.replace("bpf_fd=10", "bpf_fd=20"), "missing or contradictory"),
                ("wrong ID", query.replace("id=4010", "id=9010"), "missing or contradictory"),
                ("failed query", query.replace(" = 0", " = -1 EINVAL (Invalid argument)"), "missing or contradictory"),
                ("wrong type", query.replace("BPF_PROG_TYPE_XDP", "BPF_PROG_TYPE_SCHED_CLS"), "wrong type")):
            with self.subTest(label=label):
                self.assertNotEqual(query, changed)
                self.trace.write_text(raw.replace(query + "\n", changed + "\n" if changed else "", 1))
                with self.assertRaisesRegex(EvidenceError, finding):
                    admission(self.evidence)
        (self.on / "trace.1001").write_text(query + "\n")
        self.trace.write_text(raw.replace(query + "\n", "", 1))
        with self.assertRaisesRegex(EvidenceError, "missing or contradictory"):
            admission(self.evidence)


if __name__ == "__main__":
    unittest.main(verbosity=2)
