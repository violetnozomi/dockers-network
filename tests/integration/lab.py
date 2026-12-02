"""只在两个新建的 netns 中配置设备与 qdisc。报告只保存精确匹配的实验连接。"""
import argparse
from contextlib import ExitStack
import json
import ipaddress
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import uuid

PEER = str(Path(__file__).with_name("traffic.py").resolve())
PAYLOAD = 2 * 1024 * 1024


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


def topology(stack, v4, v6):
    suffix = uuid.uuid4().hex[:10]
    client, server = "snc-" + suffix, "sns-" + suffix
    for ns in (client, server):
        run("ip", "netns", "add", ns)
        stack.callback(run, "ip", "netns", "del", ns)
    # 两端从创建起就在实验命名空间内。不同运行可复用接口名和测试地址。
    run("ip", "-n", client, "link", "add", "lab0", "type", "veth",
        "peer", "name", "lab1", "netns", server)
    macs = ("02:00:00:ac:00:01", "02:00:00:ac:00:02")
    for i, ns in enumerate((client, server)):
        dev = f"lab{i}"
        run("ip", "-n", ns, "link", "set", "lo", "up")
        run("ip", "-n", ns, "link", "set", dev, "address", macs[i], "up")
        run("ip", "-n", ns, "addr", "add", v4[i] + "/30", "dev", dev)
        run("ip", "-n", ns, "-6", "addr", "add", v6[i] + "/64", "dev", dev, "nodad")
        # 避免把 ARP / IPv6 邻居发现失败混入 SYN 实验。
        for addresses in (v4, v6):
            run("ip", "-n", ns, "neigh", "replace", addresses[1-i], "lladdr",
                macs[1-i], "nud", "permanent", "dev", dev)
    return client, server


def stop_child(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def peer(stack, ns, role, local, remote, port):
    proc = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, PEER, role,
                             local, remote, str(port), str(PAYLOAD)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    stack.callback(stop_child, proc)
    return proc


def expect(proc, word):
    if not select.select([proc.stdout], [], [], 15)[0] or proc.stdout.readline().strip() != word:
        raise RuntimeError(f"peer did not report {word}")


def matches(events, addresses, port):
    if events is None:
        return []
    with events.open() as f:
        rows = (json.loads(line) for line in f if line.endswith("\n"))
        return [e for e in rows if (e["src_ip"], e["dst_ip"]) == addresses and
                (e["src_port"], e["dst_port"]) == (port+1000, port)]


def valid_retrans(e, phase):
    family = "IPv6" if ":" in e["src_ip"] else "IPv4"
    if (e["source"] != "tcp/tcp_retransmit_skb" or e["event_type"] != "tcp_retransmit"
            or e["protocol"] != "TCP" or e["address_family"] != family or e["phase"] != phase):
        return False
    flags = set(e["tcp_flags"])
    if phase == "handshake":
        return e["tcp_state"] == "SYN_SENT" and "SYN" in flags and not flags & {"ACK", "FIN", "RST"}
    return e["tcp_state"] == "ESTABLISHED" and "ACK" in flags and not flags & {"SYN", "FIN", "RST"}


def transfer(namespaces, addresses, port, phase=None, events=None):
    client, server = namespaces
    src, dst = addresses
    with ExitStack() as stack:
        listener = peer(stack, server, "server", dst, src, port)
        expect(listener, "listening")

        def netem(op):
            args = ["ip", "netns", "exec", client, "tc", "qdisc", op, "dev", "lab0", "root"]
            run(*(args + (["netem", "loss", "100%"] if op == "add" else [])))

        if phase == "handshake":
            netem("add")
        sender = peer(stack, client, "client", src, dst, port)
        if phase != "handshake":
            expect(sender, "connected")
        if phase == "established":
            netem("add")
        if phase != "handshake":
            sender.stdin.write("send\n")
            sender.stdin.flush()
        if phase:
            deadline = time.monotonic() + 12
            while not any(valid_retrans(e, phase) for e in matches(events, addresses, port)):
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"missing {phase} event for {src}:{port+1000} -> {dst}:{port}")
                time.sleep(.05)
            netem("del")
        if phase == "handshake":
            expect(sender, "connected")
            sender.stdin.write("send\n")
            sender.stdin.flush()
        remaining, _ = sender.communicate(timeout=25)
        if sender.returncode or listener.wait(timeout=10):
            raise RuntimeError("TCP transfer failed")
    return float(remaining.strip())


def start_collector(stack, binary, temp, label):
    events, log = temp / (label+".jsonl"), temp / (label+".log")
    proc = subprocess.Popen([binary], stdout=stack.enter_context(events.open("w")),
                            stderr=stack.enter_context(log.open("w")))
    stack.callback(stop_child, proc)
    deadline = time.monotonic() + 12
    while "ready" not in log.read_text().splitlines():
        if proc.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("collector startup: " + log.read_text())
        time.sleep(.025)
    return proc, events, log


def shutdown(proc, log, sig):
    start = time.monotonic()
    proc.send_signal(sig)
    if proc.wait(timeout=10):
        raise RuntimeError(log.read_text())
    stats = next(json.loads(s[6:]) for s in log.read_text().splitlines() if s.startswith("stats "))
    if stats["read_samples"] != sum(stats[k] for k in ("queue_drops", "decode_errors", "output_events", "output_errors")):
        raise RuntimeError(f"inconsistent counters: {stats}")
    return {"signal": sig.name, "seconds": time.monotonic()-start, "stats": stats}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, help="write report.json and target-events.jsonl in a new directory")
    args = parser.parse_args()
    binary = args.collector.resolve()
    if args.output_dir and args.output_dir.exists():
        parser.error("--output-dir must name a new directory")
    run_id = uuid.uuid4().int
    subnet = ipaddress.IPv4Address("198.18.0.0") + 4 * (run_id % 32768)
    v4 = (str(subnet + 1), str(subnet + 2))
    prefix = f"2001:db8:{(run_id >> 64) & 65535:x}:{(run_id >> 80) & 65535:x}"
    v6 = tuple(str(ipaddress.IPv6Address(prefix + suffix)) for suffix in
               (":9abc:def0:1111:2345", ":abcd:ef01:2222:6789"))
    port_base = 20000 + ((run_id >> 32) % 20000)
    report = {"kernel": os.uname().release, "arch": os.uname().machine, "payload_bytes": PAYLOAD}
    with tempfile.TemporaryDirectory() as scratch, ExitStack() as stack:
        ns = topology(stack, v4, v6)
        report["baseline_seconds"] = transfer(ns, v4, port_base)
        proc, events, log = start_collector(stack, binary, Path(scratch), "cases")
        def cpu_seconds():
            fields = Path(f"/proc/{proc.pid}/stat").read_text().split()
            return (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK")
        cpu_start, start = cpu_seconds(), time.monotonic()
        cases = [("A", v4, port_base+1, None), ("B", v4, port_base+2, "handshake"),
                 ("C", v4, port_base+3, "established"), ("D", v6, port_base+4, "handshake")]
        report["cases"] = {}
        for name, addr, port, phase in cases:
            seconds = transfer(ns, addr, port, phase, events)
            report["cases"][name] = {"transfer_seconds": seconds, "client": addr[0], "server": addr[1],
                                     "client_port": port+1000, "server_port": port}
        report["cpu_seconds_observed"] = cpu_seconds() - cpu_start
        report["observation_seconds"] = time.monotonic()-start
        status = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
        report["peak_rss_kib"] = int(next(x for x in status if x.startswith("VmHWM:")).split()[1])
        report["shutdown"] = shutdown(proc, log, signal.SIGTERM)
        target = []
        for name, addr, port, phase in cases:
            rows = matches(events, addr, port)
            if phase and not any(valid_retrans(e, phase) for e in rows):
                raise RuntimeError(f"{name}: no verified retransmission")
            target.extend(rows)
            report["cases"][name]["client_to_server_events"] = len(rows)
            if phase:
                report["cases"][name]["matching_phase_events"] = sum(valid_retrans(e, phase) for e in rows)
        idle, _, idle_log = start_collector(stack, binary, Path(scratch), "idle")
        time.sleep(.2)
        report["idle_shutdown"] = shutdown(idle, idle_log, signal.SIGINT)
    result = json.dumps(report, indent=2)
    if args.output_dir:
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        (args.output_dir/"target-events.jsonl").write_text("".join(json.dumps(e)+"\n" for e in target))
        (args.output_dir/"report.json").write_text(result+"\n")
    print(result)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
