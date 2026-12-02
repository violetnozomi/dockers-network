"""Linux TCP 状态、代际和停采边界。在本次新建的 namespace 内产生全部实验流量。"""
import argparse
from contextlib import ExitStack
import errno
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid

import lab

STATE = "sock/inet_sock_set_state"
RETRANS = "tcp/tcp_retransmit_skb"


def endpoint(role, local, remote, port, count):
    af = socket.AF_INET6 if ":" in local else socket.AF_INET
    if role == "reuse-server":
        with socket.socket(af) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((local, port))
            listener.listen(count)
            print("listening", flush=True)
            for _ in range(count):
                conn, _ = listener.accept()
                with conn:
                    assert conn.recv(1) == b"X"
                    conn.sendall(b"K")
        return
    for i in range(count):
        with socket.socket(af) as conn:
            conn.settimeout(2 if role == "deadline" else 8)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            conn.bind((local, port + 1000))
            if role == "refused":
                result = conn.connect_ex((remote, port))
                assert result == errno.ECONNREFUSED, result
                print(result, flush=True)
                return
            if role == "deadline":
                try:
                    conn.connect((remote, port))
                except TimeoutError:
                    print("application_deadline", flush=True)
                    return
                raise AssertionError("isolated link deadline did not expire")
            conn.connect((remote, port))
            if i == 0:
                print("connected", flush=True)
                assert sys.stdin.readline().strip() == "send"
            # 主动端拥有这个实验 socket。立即关闭使同一四元组能在第二轮重用。
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.sendall(b"X")
            assert conn.recv(1) == b"K"


def spawned(stack, cmd, **opts):
    p = subprocess.Popen(cmd, **opts)
    stack.callback(lab.stop_child, p)
    return p


def endpoint_process(stack, ns, role, addr, port, count=1):
    return spawned(stack, ["ip", "netns", "exec", ns, sys.executable, str(Path(__file__).resolve()),
                           "endpoint", role, addr[0], addr[1], str(port), str(count)],
                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def start(stack, binary, temp, label, *flags):
    events, log = temp / (label + ".jsonl"), temp / (label + ".log")
    proc = spawned(stack, [str(binary), "--lifecycle", *flags],
                   stdout=stack.enter_context(events.open("w")),
                   stderr=stack.enter_context(log.open("w")))
    deadline = time.monotonic() + 15
    while "ready" not in log.read_text().splitlines():
        if proc.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError("collector startup: " + log.read_text())
        time.sleep(.03)
    return proc, events, log


def paused(stack, ns, addr, port):
    server = lab.peer(stack, ns[1], "server", addr[1], addr[0], port)
    lab.expect(server, "listening")
    client = lab.peer(stack, ns[0], "client", addr[0], addr[1], port)
    lab.expect(client, "connected")
    return server, client


def finish(pair):
    server, client = pair
    _, _ = client.communicate("send\n", timeout=25)
    if client.returncode or server.wait(timeout=10):
        raise RuntimeError("TCP transfer failed")


def netem(ns, enable):
    cmd = ["ip", "netns", "exec", ns, "tc", "qdisc",
           "add" if enable else "del", "dev", "lab0", "root"]
    lab.run(*(cmd + (["netem", "loss", "100%"] if enable else [])))


def inode(ns):
    return (Path("/run/netns") / ns).stat().st_ino


def target_rows(path, inodes):
    with path.open() as f:
        return [row for line in f if line.endswith("\n")
                if (row := json.loads(line)).get("netns_inode") in inodes]


def cpu_seconds(proc):
    fields = Path(f"/proc/{proc.pid}/stat").read_text().split()
    return (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK")


def check_connections(rows, ns, port, count=1, retrans_phase=None):
    active = [r for r in rows if r["netns_inode"] == inode(ns[0]) and r["dst_port"] == port]
    passive = [r for r in rows if r["netns_inode"] == inode(ns[1]) and
               r["src_port"] == port and r["dst_port"] != 0]
    ids = {r["connection_id"] for r in active if r.get("observation") == "open_started"}
    assert len(ids) == count, (port, "active generations", ids)
    passive_ids = {r["connection_id"] for r in passive if r.get("observation") == "established"}
    assert len(passive_ids) == count and not (ids & passive_ids), (port, passive_ids)
    for cid in ids:
        events = [r for r in active if r.get("connection_id") == cid]
        a, = [r for r in events if r.get("observation") == "open_started"]
        b, = [r for r in events if r.get("observation") == "established"]
        assert b["observed_connect_ns"] == b["boot_timestamp_ns"] - a["boot_timestamp_ns"]
        assert any(r.get("observation") == "closed" for r in events), (port, cid, events)
        assert all(r["open_role"] == "active" for r in events)
        if retrans_phase:
            assert any(lab.valid_retrans(r, retrans_phase) for r in events), (port, cid)
    for cid in passive_ids:
        events = [r for r in passive if r.get("connection_id") == cid]
        assert all(r["open_role"] == "passive" and "observed_connect_ns" not in r for r in events)
        assert any(r.get("observation") == "closed" for r in events)
    return sorted(ids)


def pressure_and_timeout(binary, temp, ns, addr, base, inodes):
    # 三条连接共六个 socket；两项容量会淘汰仍在使用的早期代际。
    with ExitStack() as stack:
        proc, events, log = start(stack, binary, temp, "pressure", "--connection-capacity", "2")
        pairs = [paused(stack, ns, addr, base+i) for i in range(3)]
        for pair in pairs:
            finish(pair)
        stats = lab.shutdown(proc, log, signal.SIGTERM)["stats"]
        rows = target_rows(events, inodes)
        ids = {r.get("connection_id") for r in rows if r.get("observation") == "open_started"}
        cold = [r for r in rows if r.get("new_state") == "CLOSE" and r["dst_port"] and
                r.get("observation") == "history_unknown" and "connection_id" not in r]
        assert len(ids) == 3 and cold and stats["tracker"]["capacity"] == 2, (ids, cold, stats)
    with ExitStack() as stack:
        proc, events, log = start(stack, binary, temp, "ttl", "--connection-ttl", "300ms")
        pair = paused(stack, ns, addr, base+3)
        time.sleep(.7)
        finish(pair)
        ttl = lab.shutdown(proc, log, signal.SIGTERM)["stats"]
        expired_rows = target_rows(events, inodes)
        assert ttl["tracker"]["expired_on_access"] > 0
        assert any(r.get("new_state") == "CLOSE" and r["dst_port"] and
                   r["connection_id_source"] == "unknown" for r in expired_rows)
    return {"capacity": stats["tracker"], "close_after_eviction_without_id": len(cold),
            "timeout": ttl["tracker"]}, rows + expired_rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, help="new directory for report, trace formats and target JSONL")
    args = parser.parse_args()
    if args.output_dir and args.output_dir.exists():
        parser.error("--output-dir must name a new directory")
    binary = args.collector.resolve()
    seed = uuid.uuid4().int
    subnet = ipaddress.IPv4Address("198.18.0.0") + 4 * (seed % 32768)
    v4 = (str(subnet + 1), str(subnet + 2))
    prefix = f"2001:db8:{seed >> 64 & 65535:x}:{seed >> 80 & 65535:x}"
    v6 = (prefix + ":9abc:def0:1111:2345", prefix + ":abcd:ef01:2222:6789")
    base = 18000 + seed % 16000
    report = {"kernel": os.uname().release, "arch": os.uname().machine, "ipv4": v4,
              "ipv6": v6, "base_port": base, "payload_bytes": lab.PAYLOAD}
    tracefs = next(p for p in (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing"))
                   if (p/"events"/STATE/"format").is_file())
    formats = "\n".join((tracefs/"events"/source/"format").read_text() for source in (STATE, RETRANS))
    with tempfile.TemporaryDirectory() as scratch, ExitStack() as stack:
        temp = Path(scratch)
        left = lab.topology(stack, v4, v6)
        right = lab.topology(stack, v4, v6)
        inodes = {inode(n) for n in left+right}
        report["client_server_netns"] = [[inode(n) for n in pair] for pair in (left, right)]
        preexisting = paused(stack, left, v4, base)
        proc, events, log = start(stack, binary, temp, "main")
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        cpu0, wall0 = cpu_seconds(proc), time.monotonic()
        finish(preexisting)
        trials = [("ipv4_normal", v4, 1, None), ("ipv6_normal", v6, 2, None),
                  ("ipv4_syn_retransmit", v4, 3, "handshake"),
                  ("ipv6_data_retransmit", v6, 4, "established")]
        for _, addr, off, phase in trials:
            lab.transfer(left, addr, base+off, phase, events)
        refused = endpoint_process(stack, left[0], "refused", v6, base+5)
        refused_output, _ = refused.communicate(timeout=12)
        assert refused.returncode == 0
        report["refused_client_errno"] = int(refused_output)
        netem(left[0], True)
        deadline = endpoint_process(stack, left[0], "deadline", v4, base+6)
        try:
            outcome, _ = deadline.communicate(timeout=12)
            assert deadline.returncode == 0 and outcome.strip() == "application_deadline"
        finally:
            netem(left[0], False)
        report["timeout_control"] = outcome.strip()

        twins = []
        for ns in (left, right):
            listener = endpoint_process(stack, ns[1], "reuse-server", v4[::-1], base+7, 2)
            lab.expect(listener, "listening")
            c = endpoint_process(stack, ns[0], "reuse-client", v4, base+7, 2)
            lab.expect(c, "connected")
            twins.append((listener, c))
        for listener, c in twins:
            _, _ = c.communicate("send\n", timeout=15)
            assert c.returncode == 0 and listener.wait(timeout=5) == 0

        # 在 ESTABLISHED 与 SYN_SENT 状态各保留一个主动 socket，停采之后才关闭它们。
        hold = paused(stack, left, v4, base+8)
        netem(left[0], True)
        blocked = lab.peer(stack, left[0], "client", v4[0], v4[1], base+9)
        limit = time.monotonic() + 10
        while not any(r.get("observation") == "open_started" for r in lab.matches(events, v4, base+9)):
            if time.monotonic() > limit: raise RuntimeError("pending SYN not observed")
            time.sleep(.04)
        report["collector_cpu_seconds"] = cpu_seconds(proc) - cpu0
        report["observation_seconds"] = time.monotonic() - wall0
        status = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
        report["collector_peak_rss_kib"] = int(next(x for x in status if x.startswith("VmHWM:")).split()[1])
        report["shutdown"] = lab.shutdown(proc, log, signal.SIGTERM)
        lab.stop_child(blocked)
        netem(left[0], False)
        finish(hold)
        stats = report["shutdown"]["stats"]
        rows = target_rows(events, inodes)
        assert stats["tracker"]["resident_at_stop"] >= 3 and stats["tracker"]["handshakes_pending_at_stop"] >= 1
        assert all(r["boot_id"] == boot_id and r["node"] == (os.environ.get("NODE_NAME") or socket.gethostname()) for r in rows)
        counts = ("queue_drops", "decode_errors", "output_events", "output_errors")
        assert all(s["flush_completed"] and s["read_samples"] == sum(s[k] for k in counts)
                   for s in stats["by_source"].values())
        report["cases"] = {}
        for name, addr, off, phase in trials:
            ids = check_connections(rows, left, base+off, retrans_phase=phase)
            assert any(r["src_ip"] == addr[0] and r["dst_ip"] == addr[1] and r.get("connection_id") in ids for r in rows)
            report["cases"][name] = ids
        for off in (5, 6):
            observed = [r for r in rows if r["dst_port"] == base+off and r.get("observation") == "closed_before_established"]
            assert len(observed) == 1 and observed[0]["old_state"] == "SYN_SENT"
        old = [r for r in rows if r["dst_port"] == base and r.get("new_state") == "CLOSE"]
        assert old and all(r["connection_id_source"] == "unknown" for r in old)
        twin_ids = [check_connections(rows, ns, base+7, 2) for ns in (left, right)]
        assert len({cid for ids in twin_ids for cid in ids}) == 4
        report["same_tuple_generations"] = twin_ids
        report["preexisting_closes_without_id"] = len(old)
        report["tracker_bounds"], more = pressure_and_timeout(binary, temp, left, v4, base+11, inodes)
        rows.extend(more)
    summary = json.dumps(report, indent=2)
    if args.output_dir:
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        (args.output_dir/"report.json").write_text(summary+"\n")
        (args.output_dir/"target-events.jsonl").write_text("".join(json.dumps(r, separators=(",", ":"))+"\n" for r in rows))
        (args.output_dir/"tracepoints.txt").write_text(formats)
    print(summary)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "endpoint":
        role, local, remote, port, count = sys.argv[2:]
        endpoint(role, local, remote, int(port), int(count))
    else:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        main()
