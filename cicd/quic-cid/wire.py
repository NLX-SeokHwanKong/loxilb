"""Fixture-only packet witness, adapted from the reviewed 4.4d UDP observer."""
import hashlib
import json
from pathlib import Path
import socket
import struct
import sys
import time

from verdict import HTTP3_PORT


def udp(frame, *, observe_cid=False):
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return None
    ihl = (frame[14] & 15) * 4
    length, fragment = struct.unpack_from("!H2xH", frame, 16)
    if frame[14] >> 4 != 4 or ihl < 20 or frame[23] != 17 or fragment & 0x3fff:
        return None
    if length < ihl + 8 or len(frame) < 14 + length:
        return None
    sport, dport, size = struct.unpack_from("!HHH", frame, 14 + ihl)
    if not 8 <= size <= length - ihl:
        return None
    payload = frame[22 + ihl:14 + ihl + size]
    packet = dict(src=socket.inet_ntoa(frame[26:30]), sport=sport, dst=socket.inet_ntoa(frame[30:34]),
                  dport=dport, sha256=hashlib.sha256(payload).hexdigest())
    if observe_cid and len(payload) >= 10 and payload[0] & 0xc0 == 0x40:
        packet["cid"] = payload[1:10].hex()
    return packet


def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)


def observe(interface, stop, port):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
        sock.bind((interface, 0))
        sock.settimeout(.1)
        emit("ready", interface=interface)
        deadline = time.monotonic() + 30
        drain = None
        matches = 0
        while time.monotonic() < deadline and matches < 20000:
            if stop.exists() and drain is None:
                drain = time.monotonic() + .2
            if drain is not None and time.monotonic() >= drain:
                break
            try:
                frame = sock.recv(65536)
            except TimeoutError:
                continue
            packet = udp(frame, observe_cid=(port == HTTP3_PORT))
            if packet and {packet["sport"], packet["dport"]} & {port, 17666}:
                emit("packet", **packet)
                matches += 1
        _, dropped = struct.unpack("=II", sock.getsockopt(263, 6, 8))  # PACKET_STATISTICS
        emit("stopped" if drain is not None and time.monotonic() < deadline and matches < 20000 else "limit",
             dropped=dropped)


def echo(address, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((address, port))
        emit("ready")
        while True:
            payload, peer = sock.recvfrom(2048)
            emit("receipt", payload=payload.hex(), peer=peer)
            sock.sendto(address.encode() + b"|" + payload, peer)


def exchange(client, source, vip, port, payload):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((client, source))
        sock.settimeout(3)
        sock.connect((vip, port))
        sock.send(payload)
        reply, peer = sock.recvfrom(2048)
        print(json.dumps({"backend": reply.split(b"|", 1)[0].decode(), "peer": peer, "payload": reply.hex()}))


if __name__ == "__main__":
    role, *args = sys.argv[1:]
    if role == "observe":
        observe(args[0], Path(args[1]), int(args[2]))
    elif role == "echo":
        echo(args[0], int(args[1]))
    elif role == "exchange":
        exchange(args[0], int(args[1]), args[2], int(args[3]), bytes.fromhex(args[4]))
    else:
        raise SystemExit("expected observe, echo or exchange")
