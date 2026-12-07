"""Offline tests for the strace formats captured in Linux run 47769443292."""

import json
from pathlib import Path
import re
import struct
import tempfile
import unittest

from test_verdict import synthetic_admission
from verdict import EvidenceError, admission, attach_ack, attach_request, check_loads

# Copied from default_egress_on/trace.35, shortened only outside the nested
# TCA_OPTIONS value for the request. The ACK retains strace's octal escapes.
TC_OPTIONS = (
    r'\x08\x00\x06\x00\xa4\x00\x00\x00\x1a\x00\x07\x00'
    r'\x74\x63\x5f\x70\x61\x63\x6b\x65\x74\x5f\x66\x75\x6e\x63\x5f\x3a\x5b\x31'
    r'\x30\x38\x5d\x00\x00\x00\x08\x00\x08\x00\x01\x00\x00\x00'
)
TC_REQUEST = (
    'sendto(172, [{nlmsg_len=92, nlmsg_type=RTM_NEWTFILTER, '
    'nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|NLM_F_ECHO|NLM_F_REPLACE|NLM_F_CREATE, '
    'nlmsg_seq=1796628113, nlmsg_pid=0}, '
    '{tcm_ifindex=if_nametoindex("llb0"), tcm_parent=4294967282, tcm_info=66304}, '
    f'[[{{nla_len=48, nla_type=NLA_F_NESTED|TCA_OPTIONS}}, "{TC_OPTIONS}"]]], 92, 0, NULL, 0) = 92'
)
ACK_BYTES = r'$\0\0\0\2\0\0\1\221^\26k\37\0\0\0\0\0\0\0\\\0\0\0,\0\r\5\221^\26k\0\0\0\0'


def raw_recv(escaped, socket=172, flags="0", size=36):
    return (f'recvmsg({socket}, {{msg_name=NULL, msg_namelen=0, '
            f'msg_iov=[{{iov_base="{escaped}", iov_len=4096}}], msg_iovlen=1, '
            f'msg_controllen=0, msg_flags=0}}, {flags}) = {size}')


def encoded(data):
    return "".join(f"\\x{byte:02x}" for byte in data)


def synthetic_ack(socket=5, seq=100, error=0, header=(92, 44, 0x50d, 100, 0)):
    return raw_recv(encoded(struct.pack("<IHHIIiIHHII", 36, 2, 0x100, seq, 31, error, *header)), socket)


class NetlinkFormats(unittest.TestCase):
    def test_saved_linux_request_and_raw_ack(self):
        request = attach_request(TC_REQUEST, 2)
        self.assertEqual(request[:3], ("ingress", 164, (172, "1796628113")))
        self.assertEqual(attach_ack(raw_recv(ACK_BYTES)), request[2:])

    def test_truncated_or_malformed_nested_options_are_rejected(self):
        fd = r'\x08\x00\x06\x00\xa4\x00\x00\x00'
        for request in (
                TC_REQUEST.replace(TC_OPTIONS, TC_OPTIONS[:-4]),
                TC_REQUEST.replace(TC_OPTIONS[:4], r"\xGG", 1),
                TC_REQUEST.replace(TC_OPTIONS[:4], r"\x03", 1),
                TC_REQUEST.replace(TC_OPTIONS[:4], r"\xfe", 1),
                TC_REQUEST.replace(r'\x06\x00', r'\x06\x40', 1),
                TC_REQUEST.replace("nla_len=48", "nla_len=56").replace(TC_OPTIONS, TC_OPTIONS + fd),
        ):
            with self.subTest(request=request):
                self.assertIsNone(attach_request(request, 2))

    def test_truncated_or_malformed_raw_ack_is_rejected(self):
        for message in (
                raw_recv(ACK_BYTES[:-2]),
                raw_recv(ACK_BYTES.replace(r"\2", r"\q", 1)),
                raw_recv(ACK_BYTES.replace("$", "%", 1)),
                raw_recv(ACK_BYTES, size=35),
                raw_recv(ACK_BYTES, flags="MSG_PEEK|MSG_TRUNC"),
                raw_recv(ACK_BYTES).replace("msg_flags=0", "msg_flags=MSG_TRUNC"),
                raw_recv(ACK_BYTES).replace("msg_iovlen=1", "msg_iovlen=2"),
                raw_recv(ACK_BYTES).replace('", iov_len', '"..., iov_len'),
        ):
            with self.subTest(message=message):
                self.assertIsNone(attach_ack(message))

    def test_unsuccessful_ack_and_inconsistent_raw_sequences_are_rejected(self):
        self.assertIsNone(attach_ack(synthetic_ack(error=-22)))
        self.assertIsNone(attach_ack(synthetic_ack(seq=101)))

    def with_capture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        synthetic_admission(root)
        capture = root / "runtime" / "default_egress_on"
        trace = capture / "trace.1000"
        return capture, trace, trace.read_text().splitlines()

    def replace_ingress(self, trace, rows, fd=11, ack=None):
        """Replace just the synthetic ingress request and ACK with Linux forms."""
        index = next(i for i, row in enumerate(rows) if "RTM_NEWTFILTER" in row)
        options = TC_OPTIONS.replace(r"\xa4\x00\x00\x00", encoded(struct.pack("<i", fd)), 1)
        request = TC_REQUEST.replace("172,", "5,", 1).replace("1796628113", "100").replace(TC_OPTIONS, options)
        trace.write_text("\n".join(rows[:index] + [request, ack or synthetic_ack()] + rows[index + 2:]) + "\n")

    def test_linux_formats_join_load_receipt_ack_and_final_id(self):
        capture, trace, rows = self.with_capture()
        self.replace_ingress(trace, rows)
        hook = check_loads(capture, True)["ingress"]
        self.assertEqual((hook["fd"], hook["id"], hook["socket"], hook["seq"], hook["ifindex"]),
                         (11, 4011, 5, 100, 2))

    def test_mismatched_ack_socket_or_echoed_request_is_rejected(self):
        capture, trace, rows = self.with_capture()
        for ack in (
                synthetic_ack(socket=6),
                synthetic_ack(seq=101, header=(92, 44, 0x50d, 101, 0)),
                synthetic_ack(header=(52, 19, 0x5, 100, 0)),
                synthetic_ack(header=(96, 44, 0x50d, 100, 0)),
                synthetic_ack(header=(92, 44, 0x505, 100, 0)),
                synthetic_ack(header=(92, 44, 0x50d, 100, 1)),
        ):
            with self.subTest(ack=ack):
                self.replace_ingress(trace, rows, ack=ack)
                with self.assertRaisesRegex(EvidenceError, "no successful kernel load"):
                    check_loads(capture, True)

    def test_wrong_fd_or_final_kernel_id_is_rejected(self):
        capture, trace, rows = self.with_capture()
        self.replace_ingress(trace, rows, fd=12)
        with self.assertRaisesRegex(EvidenceError, "no successful kernel load"):
            check_loads(capture, True)
        self.replace_ingress(trace, rows)
        readback = capture / "attachments.json"
        data = json.loads(readback.read_text())
        data[0]["tc"][0]["id"] = 9999
        readback.write_text(json.dumps(data))
        with self.assertRaisesRegex(EvidenceError, "ingress attach and readback program IDs differ"):
            check_loads(capture, True)

    def test_decoded_ack_retains_compatibility_and_rejects_conflicting_echo(self):
        capture, trace, rows = self.with_capture()
        self.assertEqual(check_loads(capture, True)["ingress"]["id"], 4011)
        index = next(i for i, row in enumerate(rows) if "RTM_NEWTFILTER" in row)
        rows[index + 1] = re.sub(r"msg=\{nlmsg_len=64\}",
                                 "msg={nlmsg_len=64, nlmsg_type=RTM_SETLINK, nlmsg_seq=100}", rows[index + 1])
        trace.write_text("\n".join(rows) + "\n")
        with self.assertRaisesRegex(EvidenceError, "no successful kernel load"):
            check_loads(capture, True)

    def assert_decoded_ingress_ack_rejected(self, old, new):
        capture, trace, rows = self.with_capture()
        evidence = capture.parents[1]
        ack = next(i for i, row in enumerate(rows) if "RTM_NEWTFILTER" in row) + 1
        rows[ack] = rows[ack].replace("iov_len=36}]},", "iov_len=36}], msg_flags=0},", 1)
        self.assertIn("msg_flags=0", rows[ack])
        trace.write_text("\n".join(rows) + "\n")
        self.assertEqual(admission(evidence)["cases"][capture.name]["hooks"]["ingress"]["id"], 4011)
        self.assertIn(old, rows[ack])
        rows[ack] = rows[ack].replace(old, new, 1)
        self.assertTrue(rows[ack].endswith("= 36"))
        self.assertIn("msg={nlmsg_len=64}", rows[ack])
        trace.write_text("\n".join(rows) + "\n")
        with self.assertRaisesRegex(EvidenceError, "no successful kernel load"):
            admission(evidence)

    def test_decoded_ack_with_returned_truncation_flag_is_rejected(self):
        self.assert_decoded_ingress_ack_rejected("msg_flags=0", "msg_flags=MSG_TRUNC")

    def test_decoded_ack_with_outer_length_exceeding_receive_is_rejected(self):
        self.assert_decoded_ingress_ack_rejected("nlmsg_len=36", "nlmsg_len=52")


if __name__ == "__main__":
    unittest.main(verbosity=2)
