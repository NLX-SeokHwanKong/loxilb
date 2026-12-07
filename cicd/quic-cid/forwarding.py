"""Run stock product-image traffic checks on disposable Linux namespaces."""

from contextlib import ExitStack, contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from uuid import uuid4

from verdict import (A, B, CLIENT, COUNTERS, HTTP3_PORT, STEERING_PROBES, TARGET, UDP_PORT, VIP,
                     EvidenceError, rebinding, report, require, steering, steering_exchange)

HERE = Path(__file__).resolve().parent
TOOL = ("python3", "-B", HERE / "wire.py")
API = "http://127.0.0.1:11111/netlox/v1"
PINS = "/opt/loxilb/dp/bpf"


def run(*args, timeout=12):
    result = subprocess.run([str(arg) for arg in args], capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise EvidenceError(f"{result.args} exited {result.returncode}: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def net(pid):
    return ("sudo", "-n", "nsenter", "-t", str(pid), "-n")


def save(path, data):
    path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2) + "\n")


def json_lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def await_value(check, timeout, label):
    end = time.monotonic() + timeout
    error = "condition not observed"
    while time.monotonic() < end:
        try:
            value = check()
            if value:
                return value
        except (EvidenceError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            error = str(exc)
        time.sleep(.1)
    raise EvidenceError(f"{label}: {error}")


@contextmanager
def process(path, *args):
    with path.open("w") as stdout, path.with_suffix(".stderr").open("w") as stderr:
        proc = subprocess.Popen([str(arg) for arg in args], stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                # nsenter and the fixture helper run under sudo in this process group.
                run("sudo", "-n", "kill", "-TERM", "--", f"-{proc.pid}")
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    run("sudo", "-n", "kill", "-KILL", "--", f"-{proc.pid}")
                    proc.wait(timeout=4)


def ipv4(words):
    return socket.inet_ntoa(words[0].to_bytes(4, "little"))


def slots_of(raw, port):
    matches = []
    for row in raw:
        key = row["formatted"]["key"]
        if key["v6"] or key["l4proto"] != 17 or socket.ntohs(key["dport"]) != port or ipv4(key["daddr"]) != VIP:
            continue
        value = row["formatted"]["value"]
        slots = [(ipv4(s["nat_xip"]), bool(s["inactive"]), ipv4(s["nat_rip"]),
                  socket.ntohs(s["nat_xport"]), s["wprio"], s["nat_flags"])
                 for s in value["nxfrms"][:value["nxfrm"]]]
        require(len(slots) == 2 and value["nxfrm"] == 2 and value["ca"]["act_type"] == 2,
                "unexpected FullNAT action or slot count")
        require({s[0] for s in slots} == {A, B} and all(s[1:5] == (False, VIP, TARGET, 1) for s in slots),
                "expected two active FullNAT endpoints")
        matches.append((value["sel_type"], slots))
    require(len(matches) == 1, "expected one effective NAT rule")
    return matches[0]


def check_fresh(raw, source, port, slots):
    keys = {(CLIENT, source, VIP, port)}
    keys.update((backend, target, nat_source, source)
                for backend, inactive, nat_source, target, _, _ in slots if not inactive)
    for row in raw:
        key = row["formatted"]["key"]
        if key["v6"] or key["l4proto"] != 17:
            continue
        address = (ipv4(key["saddr"]), socket.ntohs(key["sport"]), ipv4(key["daddr"]), socket.ntohs(key["dport"]))
        require(address not in keys, f"test forward or FullNAT reply tuple is already in private CT: {address}")


class Fixture:
    def __init__(self, stack, image, out):
        self.stack, self.image, self.out = stack, image, out
        self.prefix = "quic-cid-" + uuid4().hex[:10]
        self.ids = set()
        stack.callback(self.check_removed_programs)
        self.pids = {key: self.container(role, "--network", "none", "--entrypoint", "/bin/sleep", command=("240",))[1]
                     for key, role in (("front", "lbnet"), ("client", "client"), (A, "a"), (B, "b"))}
        self.links = {"client": ("qcidfront", "qcidclient", VIP, CLIENT),
                      A: ("qcida", "qcidpeer", "198.18.252.1", A),
                      B: ("qcidb", "qcidpeer", "198.18.253.1", B)}
        host_net = os.stat("/proc/self/ns/net").st_ino
        namespaces = {key: int(run("sudo", "-n", "stat", "-Lc", "%i", f"/proc/{pid}/ns/net"))
                      for key, pid in self.pids.items()}
        require(len(set(namespaces.values())) == 4 and host_net not in namespaces.values(),
                "fixture network namespaces are not distinct and private")
        save(out / "namespaces.json", namespaces)
        front = self.pids["front"]
        for key, (inside, peer, laddr, raddr) in self.links.items():
            other = self.pids[key]
            run("sudo", "-n", "ip", "link", "add", inside, "netns", front,
                "type", "veth", "peer", "name", peer, "netns", other)
            for pid, dev, address in ((front, inside, laddr), (other, peer, raddr)):
                run(*net(pid), "ip", "link", "set", "lo", "up")
                run(*net(pid), "ip", "addr", "add", address + "/30", "dev", dev)
                run(*net(pid), "ip", "link", "set", dev, "up")
            receipts = []
            for pid, dev, remote, remote_dev, address in (
                    (front, inside, other, peer, raddr), (other, peer, front, inside, laddr)):
                mac = json.loads(run(*net(remote), "ip", "-j", "link", "show", "dev", remote_dev))[0]["address"]
                run(*net(pid), "ip", "neigh", "replace", address, "lladdr", mac, "nud", "permanent", "dev", dev)
                rows = json.loads(run(*net(pid), "ip", "-j", "neigh", "show", "to", address, "dev", dev))
                require(len(rows) == 1 and rows[0]["lladdr"] == mac and "PERMANENT" in rows[0]["state"],
                        "fixture neighbor identity missing")
                receipts.append(rows[0])
            save(out / f"{inside}-neighbors.json", receipts)
            if key != "client":
                run(*net(other), "ip", "route", "replace", VIP + "/32", "via", laddr, "dev", peer)
                routes = json.loads(run(*net(other), "ip", "-j", "route", "get", VIP, "from", raddr))
                require(len(routes) == 1 and routes[0]["dst"] == VIP and routes[0]["gateway"] == laddr
                        and routes[0]["dev"] == peer, "fixture FullNAT return path missing")
                save(out / f"{inside}-route.json", routes)
        self.lb, pid = self.container("lb", "--network", f"container:{self.prefix}-lbnet",
                                      "--privileged", "--cgroupns", "private",
                                      command=("--egr-hooks", "--prometheus", "--whitelist",
                                               "^(qcidfront|qcida|qcidb)$"))
        stack.callback(self.save_lb_logs)
        require(int(run("sudo", "-n", "stat", "-Lc", "%i", f"/proc/{pid}/ns/net")) == namespaces["front"],
                "unexpected LB network namespace")
        kernel = run("uname", "-r").strip()
        save(out / "identity.json", {"image": image, "pid": pid, "kernel": kernel,
            "exe_sha256": run("sudo", "-n", "sha256sum", f"/proc/{pid}/exe").split()[0]})
        await_value(lambda: self.request("/config/loadbalancer/all"), 35, "LB API readiness")
        mountinfo = run("sudo", "-n", "cat", f"/proc/{pid}/mountinfo")
        save(out / "mountinfo.txt", mountinfo)
        require(any(line.split()[4] == "/opt/loxilb/dp" and line.partition(" - ")[2].startswith("bpf ")
                    and not any(f.startswith(("shared:", "master:")) for f in line.split(" - ")[0].split()[6:])
                    for line in mountinfo.splitlines()), "exact private fixture bpffs missing")
        for inside, _, _, _ in self.links.values():
            def attach():
                raw = run(*net(front), "tc", "filter", "show", "dev", inside, "ingress")
                self.ids.update(int(i) for i in re.findall(r"\bid (\d+)", raw))
                save(out / f"{inside}-tc.txt", raw)
                return set(int(i) for i in re.findall(r"\bid (\d+)", raw))
            for prog_id in await_value(attach, 20, f"{inside} TC attachment"):
                obj = json.loads(run("docker", "exec", self.lb, "bpftool", "-j", "prog", "show", "id", prog_id))
                require(obj["id"] == prog_id and obj["type"] == "sched_cls", "kernel TC program evidence missing")
                save(out / f"program-{prog_id}.json", obj)

    def container(self, role, *options, command):
        name = f"{self.prefix}-{role}"
        run("docker", "create", "--pull=never", "--name", name, "--label", f"quic-cid.fixture={self.prefix}",
            *options, self.image, *command)
        self.stack.callback(run, "docker", "rm", "-f", name)
        run("docker", "start", name)
        row = json.loads(run("docker", "inspect", name))[0]
        require(row["Image"] == self.image and row["State"]["Running"], "wrong running fixture image")
        return name, row["State"]["Pid"]

    def save_lb_logs(self):
        save(self.out / "lb.log", run("docker", "logs", self.lb))

    def check_removed_programs(self):
        def absent():
            output = run("docker", "run", "--rm", "--pull=never", "--network", "none", "--privileged",
                         "--entrypoint", "bpftool", self.image, "-j", "prog", "show")
            current = {prog["id"] for prog in json.loads(output)}
            containers = run("docker", "ps", "-aq", "--filter", f"label=quic-cid.fixture={self.prefix}")
            return not self.ids & current and not containers.strip()
        await_value(absent, 12, "fixture container and program removal")
        save(self.out / "restoration.json", {"fixture": self.prefix, "programs_absent": sorted(self.ids)})

    def request(self, path, *args):
        return run(*net(self.pids["front"]), "curl", "-fsS", "--max-time", "3", *args, API + path)

    def read_map(self, pin):
        raw = json.loads(run("docker", "exec", self.lb, "bpftool", "-j", "map", "dump", "pinned", f"{PINS}/{pin}"))
        require(isinstance(raw, list), f"unusable bpftool readback: {pin}")
        return raw

    def program(self, port, selector):
        args = dict(externalIP=VIP, port=port, protocol="udp", mode=2, sel=selector)
        if selector == 7:
            args["quicLb"] = {"sidLen": 4, "cr": 3}
        payload = dict(serviceArguments=args,
                       endpoints=[dict(endpointIP=ip, targetPort=TARGET, weight=1) for ip in (A, B)])
        save(self.out / "rule-request.json", payload)
        reply = self.request("/config/loadbalancer", "-H", "Content-Type: application/json",
                             "--data-binary", json.dumps(payload))
        save(self.out / "rule-response.json", reply)
        require(json.loads(reply)["result"] == "Success", "fixture rule rejected")

        def readback():
            rest = json.loads(self.request("/config/loadbalancer/all"))
            raw = self.read_map("nat_map")
            save(self.out / "rest.json", rest)
            save(self.out / "nat.json", raw)
            rule, = [r for r in rest["lbAttr"] if all(r["serviceArguments"].get(k) == args[k] for k in args)]
            require({(r["endpointIP"], r["targetPort"], r["state"]) for r in rule["endpoints"]}
                    == {(ip, TARGET, "active") for ip in (A, B)}, "wrong REST membership")
            observed, slots = slots_of(raw, port)
            require(observed == selector, "NAT selector disagrees")
            return slots

        return await_value(readback, 10, "qualified REST and NAT")

    def statistics(self, phase):
        raw = self.request("/metrics")
        save(self.out / f"{phase}-metrics.txt", raw)
        hits = re.findall(r'^loxilb_quic_cid_(routed|unroutable|miss)_total\{rule="([^"]+)"\} (\d+)$', raw, re.M)
        qualified = [(counter, int(value)) for counter, label, value in hits if label == f"{VIP}:{UDP_PORT}/udp"]
        counters = dict(qualified)
        require(len(qualified) == 3 and counters.keys() == set(COUNTERS), "per-rule CID counters missing")
        return counters

    def servers(self, *command):
        paths = {ip: self.out / f"server-{ip}.jsonl" for ip in (A, B)}
        for ip, path in paths.items():
            argv = (*TOOL, "echo", ip, TARGET) if not command else (command[0], "server", ip, command[1])
            proc = self.stack.enter_context(process(path, *net(self.pids[ip]), *argv))
            await_value(lambda: proc.poll() is None and '"event":"ready"' in path.read_text().replace(" ", ""),
                        5, "backend readiness")
        return paths

    @contextmanager
    def observe(self, prefix, port):
        with ExitStack() as stack:
            stop = self.out / f"{prefix}-capture.stop"
            paths, procs = {}, []
            devices = {"front": "qcidfront", "client": "qcidclient", A: "qcidpeer", B: "qcidpeer"}
            for key, device in devices.items():
                path = paths[key] = self.out / f"{prefix}-wire-{key}.jsonl"
                proc = stack.enter_context(process(path, *net(self.pids[key]), *TOOL, "observe", device, stop, port))
                procs.append(proc)
                await_value(lambda: proc.poll() is None and '"event": "ready"' in path.read_text(), 4, "wire readiness")
            try:
                yield paths
            finally:
                stop.touch()
                require(all(proc.wait(timeout=4) == 0 for proc in procs), "packet observer exited with error")


def udp_arm(out, image, selector, payload, source_ports, expected_backend=None):
    out.mkdir()
    with ExitStack() as stack:
        fixture = Fixture(stack, image, out)
        slots = fixture.program(UDP_PORT, selector)
        servers = fixture.servers()
        for source in source_ports:
            offsets = {ip: len(json_lines(path)) for ip, path in servers.items()}
            raw = fixture.read_map("ct_map")
            save(out / f"{source}-pre-ct.json", raw)
            check_fresh(raw, source, UDP_PORT, slots)
            before = fixture.statistics(f"{source}-before") if selector == 7 else {}
            with fixture.observe(str(source), UDP_PORT) as wire:
                raw_reply = run(*net(fixture.pids["client"]), *TOOL, "exchange",
                                CLIENT, source, VIP, UDP_PORT, payload.hex(), timeout=5)
                save(out / f"{source}-client.json", raw_reply)
            after = fixture.statistics(f"{source}-after") if selector == 7 else {}
            arm = dict(selector=selector, slots=slots, ct_fresh=True, payload=payload.hex(), source_port=source,
                       client_reply=json.loads(raw_reply), before=before, after=after,
                       wire={key: json_lines(path) for key, path in wire.items()},
                       backends={ip: json_lines(path)[offsets[ip]:] for ip, path in servers.items()})
            # Retain attempts separately. Qualification retries only with a distinct source tuple.
            save(out / f"{source}-exchange.json", arm)
            pick = steering_exchange(arm, selector)
            if expected_backend is None or pick == expected_backend:
                return arm
        raise EvidenceError(f"{out.name}: insufficient evidence, bounded hash calibration "
                            f"did not select {expected_backend}")


def run_steering(out, image):
    pairs = {}
    for case, (cr, sid, hash_backend, _, _) in STEERING_PROBES.items():
        payload = (bytes([0x41, cr << 5 | 8]) + ipaddress.IPv4Address(sid).packed +
                   b"\x01\x02\x03\x04" + case.encode())
        excluded = {pairs["unknown-sid-a"]["hash"]["source_port"]} if case == "unknown-sid-b" else set()
        ports = (port for port in range(44001, 44017) if port not in excluded)
        plain = udp_arm(out / f"{case}-hash", image, 1, payload, ports, hash_backend)
        cid = udp_arm(out / f"{case}-cid", image, 7, payload, (plain["source_port"],))
        pairs[case] = {"hash": plain, "cid": cid}
    save(out / "pairs.json", pairs)
    return steering(pairs)


def run_rebinding(out, image, binary):
    token = "quic-cid-s2"
    release = out / "release"
    with ExitStack() as stack:
        fixture = Fixture(stack, image, out)
        fixture.program(HTTP3_PORT, 7)
        servers = fixture.servers(binary, release)
        with fixture.observe("s2", HTTP3_PORT) as wire:
            path = out / "client.jsonl"
            with process(path, *net(fixture.pids["client"]), binary, "client", f"{VIP}:{HTTP3_PORT}",
                         CLIENT, token, release) as proc:
                require(proc.wait(timeout=23) == 0, "HTTP/3 client did not complete")
        data = dict(client=json_lines(path), servers={ip: json_lines(file) for ip, file in servers.items()},
                    wire={key: json_lines(file) for key, file in wire.items()})
        save(out / "exchange.json", data)
    return rebinding(data)


if __name__ == "__main__":
    check, image, directory, binary = sys.argv[1:]
    out = Path(directory).resolve()
    if check not in ("steering", "rebinding"):
        raise SystemExit("expected steering or rebinding")
    verify = (lambda: run_steering(out, image)) if check == "steering" else (lambda: run_rebinding(out, image, binary))
    raise SystemExit(report(out / "verdict.json", verify))
