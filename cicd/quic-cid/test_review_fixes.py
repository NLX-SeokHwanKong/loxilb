"""Offline regressions for the three local-review findings."""

import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import unittest

from admission_dockerfile import check_build_stage, generate, instructions
from test_verdict import set_rebinding_cid, synthetic_admission, synthetic_http3
from verdict import A, B, OBJECTS, EvidenceError, admission, cid_bytes, rebinding, sha
from wire import udp

HARNESS = Path(__file__).resolve().parent
ROOT = HARNESS.parents[1]


class ReviewFixes(unittest.TestCase):
    def test_complete_pinned_recipe_and_previous_broken_boundary(self):
        pinned = subprocess.check_output(["git", "show", "HEAD:Dockerfile"], cwd=ROOT, text=True)
        self.assertEqual((ROOT / "Dockerfile").read_text(), pinned)
        broken = pinned.replace("# Install loxilb\n", "# Install loxilb\nENV QUIC_CID=0\n")
        broken = broken.replace(
            'else make VERSION="$VERSION" ;fi && ',
            'else make VERSION="$VERSION" ;fi && '
            'go test -c -o /opt/loxilb/loxinet-quic.test ./pkg/loxinet && '
            'make -C loxilb-ebpf/common quic-cid-test && '
            'cp loxilb-ebpf/common/test_llb_quic_cid /opt/loxilb/test_llb_quic_cid && ',
        ).replace("libllvm14 ca-certificates &&", "libllvm14 ca-certificates strace &&")
        with self.assertRaisesRegex(ValueError, "invalid instruction cd"):
            list(instructions(broken))
        for flavor in (0, 1):
            with self.subTest(flavor=flavor):
                generated = generate(pinned, flavor)
                check_build_stage(generated, flavor)
                self.assertIn(("ENV", f"QUIC_CID={flavor}"), list(instructions(generated)))
                self.assertEqual("go test -c -o /opt/loxilb/loxinet-quic.test" in generated, flavor == 0)
        self.assertEqual((ROOT / "Dockerfile").read_text(), pinned)

    def test_compile_off_must_be_in_build_stage_before_compilation(self):
        recipe = generate((ROOT / "Dockerfile").read_text(), 0)
        flag = "ENV QUIC_CID=0\n"
        for after in ("FROM ubuntu:22.04\n", "# Optional files, only apply when files exist\n"):
            with self.subTest(after=after):
                misplaced = recipe.replace(flag, "").replace(after, after + flag)
                with self.assertRaisesRegex(ValueError, "before the product compilation"):
                    check_build_stage(misplaced, 0)

    def test_real_wrapper_path_with_a_synthetic_compiler_preserves_argv_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            compiler = root / "clang"
            compiler.write_text('#!/bin/sh\n'
                                'if [ "$1" = "--version" ]; then echo "synthetic clang version"; exit 0; fi\n'
                                '[ "$1" = "-target" ] || exit 9\nprintf "synthetic object" > "$6"\n')
            compiler.chmod(0o755)
            output = root / OBJECTS[0]
            directory = root / "receipts"
            argv = ["-target", "bpf", "-DHAVE_DP_QUIC_CID=1", "-c", "-o", str(output), "test source.c"]
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "QUIC_CID": "1",
                   "QUIC_CID_EVIDENCE": str(directory), "QUIC_CID_REAL_CLANG": str(compiler)}
            subprocess.run(["bash", HARNESS / "capture-compiler.sh", *argv], env=env, check=True)
            receipt = (directory / f"{output.name}.argv").read_bytes().split(b"\0")
            self.assertEqual([arg.decode() for arg in receipt],
                             ["1", sha(b"synthetic object"), str(compiler), *argv, ""])
            self.assertEqual((directory / f"{output.name}.version").read_text(),
                             f"compiler={compiler}\nobject_sha256={sha(b'synthetic object')}\nsynthetic clang version\n")
            compiler.write_text("#!/bin/sh\nexit 9\n")
            failed = root / OBJECTS[1]
            argv[5] = str(failed)
            result = subprocess.run(["bash", HARNESS / "capture-compiler.sh", *argv], env=env)
            self.assertEqual(result.returncode, 9)
            self.assertFalse((directory / f"{failed.name}.argv").exists())
            self.assertFalse((directory / f"{failed.name}.version").exists())

    def test_clipped_console_with_complete_matching_compiler_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp)
            synthetic_admission(evidence)
            for flavor in ("default", "compile-off"):
                (evidence / f"{flavor}-build.log").write_text("BuildKit output clipped\n")
            verdict = admission(evidence)
            self.assertEqual(set(verdict["compiler_evidence"]), {"default", "compile-off"})
            self.assertEqual(len(verdict["cases"]), 4)

    def test_missing_artifact_wrong_flag_and_hash_mismatch_fail_closed(self):
        for flaw, reason in (("missing", "missing actual compiler command"),
                             ("flag", "incorrect effective CID compiler flag"),
                             ("hash", "compiler artifact and admission object hash mismatch")):
            for flavor in ("default", "compile-off"):
                for obj in OBJECTS:
                    with self.subTest(flaw=flaw, flavor=flavor, obj=obj), tempfile.TemporaryDirectory() as tmp:
                        evidence = Path(tmp)
                        synthetic_admission(evidence)
                        receipt = evidence / f"{flavor}-compiler" / f"{obj}.argv"
                        if flaw == "missing":
                            receipt.unlink()
                        elif flaw == "flag":
                            data = receipt.read_bytes()
                            if flavor == "default":
                                data = data.replace(b"-DHAVE_DP_QUIC_CID=1\0", b"-DHAVE_DP_QUIC_CID=0\0")
                            else:
                                data = data.replace(b"-c\0", b"-D\0HAVE_DP_QUIC_CID=1\0-c\0")
                            receipt.write_bytes(data)
                        else:
                            flag, digest, args = receipt.read_bytes().split(b"\0", 2)
                            receipt.write_bytes(b"\0".join((flag, b"0" * len(digest), args)))
                        with self.assertRaisesRegex(EvidenceError, reason):
                            admission(evidence)

    def test_exact_initial_and_replacement_cids_pass(self):
        for event in ("server-initial-cid", "server-new-cid"):
            with self.subTest(event=event):
                data = synthetic_http3()
                cid = next(row["cid"] for row in data["servers"][B] if row["event"] == event)
                set_rebinding_cid(data, cid)
                self.assertEqual(rebinding(data)["rebinding_cid"], cid)

    def test_unissued_final_byte_rejected_even_with_cr_sid_and_packet_correlation(self):
        data = synthetic_http3()
        issued = next(row["cid"] for row in data["servers"][B] if row["event"] == "server-new-cid")
        unissued = issued[:-2] + "03"
        self.assertTrue(cid_bytes(unissued, B))
        self.assertEqual(bytes.fromhex(issued)[:-1], bytes.fromhex(unissued)[:-1])
        set_rebinding_cid(data, unissued)
        with self.assertRaisesRegex(EvidenceError, "full rebinding CID was not issued"):
            rebinding(data)

    def test_cid_issued_on_a_different_connection_or_after_send_is_rejected(self):
        for field, value in (("connection", 2), ("time_ns", 201), ("backend", A)):
            with self.subTest(field=field):
                data = synthetic_http3()
                replacement = next(row for row in data["servers"][B] if row["event"] == "server-new-cid")
                replacement[field] = value
                if field == "connection":
                    # Keep a valid replacement on the original connection, but
                    # the CID used by the new-port packet belongs to the other one.
                    cid = replacement["cid"][:-2] + "04"
                    data["servers"][B].extend([dict(event="issued-cid", cid=cid),
                                               dict(replacement, cid=cid, connection=1)])
                with self.assertRaisesRegex(EvidenceError, "full rebinding CID was not issued|expected CR/SID"):
                    rebinding(data)

    def test_first_observed_short_header_must_match_not_just_any_later_packet(self):
        data = synthetic_http3()
        later = data["wire"]["front"][1]
        data["wire"]["front"].insert(1, dict(later, cid=later["cid"][:-2] + "03", sha256=sha(b"earlier")))
        with self.assertRaisesRegex(EvidenceError, "first new-tuple short-header packet"):
            rebinding(data)

    def test_wire_decoder_reports_complete_short_header_cid(self):
        cid = "60" + socket.inet_aton(B).hex() + "01020304"
        payload = bytes.fromhex("41" + cid) + b"encrypted body"
        ethernet = bytes(12) + bytes.fromhex("0800")
        ipv4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0,
                           socket.inet_aton(A), socket.inet_aton(B))
        frame = ethernet + ipv4 + struct.pack("!HHHH", 44002, 17445, 8 + len(payload), 0) + payload
        observed = udp(frame, observe_cid=True)
        self.assertEqual((observed["cid"], observed["sha256"]), (cid, sha(payload)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
