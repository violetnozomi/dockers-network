"""在新建 netns 比较短传输或限时并发连接，比较开启/关闭采集；每次保留单独的样本和计数。"""

import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from lab import PAYLOAD, expect, shutdown, stop_child, topology, transfer


def sustained(ns, dst, port, seconds, workers):
    peer = str(Path(__file__).with_name("sustained_traffic.py"))
    args = [dst, str(port), str(seconds), str(workers)]
    with ExitStack() as stack:
        server = subprocess.Popen(["ip", "netns", "exec", ns[1], sys.executable, peer, "server", *args],
                                  stdout=subprocess.PIPE, text=True)
        stack.callback(stop_child, server)
        expect(server, "listening")
        raw = subprocess.check_output(["ip", "netns", "exec", ns[0], sys.executable, peer, "client", *args],
                                      text=True, timeout=seconds + 25)
        return json.loads(raw)


def benchmark(binary, rounds, seconds=0, workers=4):
    tag = uuid.uuid4().int
    subnet = ipaddress.IPv4Address("198.18.0.0") + 4 * (tag % 32768)
    v4 = tuple(str(subnet + i) for i in (1, 2))
    v6 = tuple(f"2001:db8:{(tag >> 48) & 65535:x}::{i}" for i in (1, 2))
    report = {
        "kernel": os.uname().release,
        "machine": os.uname().machine,
        "workload": ({"seconds": seconds, "workers": workers, "bytes_per_connection": 256 * 1024}
                     if seconds else {"payload_bytes": PAYLOAD}),
        "trials": [],
    }
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        ns = topology(stack, v4, v6)
        for i in range(rounds):
            # 交替顺序以免始终把第一轮热身开销计给同一组。
            pair = {}
            for enabled in (False, True) if i % 2 == 0 else (True, False):
                port = 21000 + (tag >> 40) % 14000 + i * 2 + int(enabled)
                with ExitStack() as sample:
                    if enabled:
                        log = Path(temp) / f"log-{i}"
                        proc = subprocess.Popen(
                            [str(binary), "--lifecycle"],
                            stdout=subprocess.DEVNULL,
                            stderr=sample.enter_context(log.open("w")),
                        )
                        sample.callback(stop_child, proc)
                        deadline = time.monotonic() + 10
                        while "ready" not in log.read_text().splitlines():
                            if proc.poll() is not None or time.monotonic() > deadline:
                                raise RuntimeError(log.read_text())
                            time.sleep(0.02)

                        def cpu():
                            fields = Path(f"/proc/{proc.pid}/stat").read_text().split()
                            return (int(fields[13]) + int(fields[14])) / os.sysconf(
                                "SC_CLK_TCK"
                            )

                        begin = cpu()
                    started = time.monotonic()
                    if seconds:
                        metrics = sustained(ns, v4[1], port, seconds, workers)
                    else:
                        elapsed = transfer(ns, v4, port)
                        metrics = {"transfer_seconds": elapsed, "payload_MiB_s": PAYLOAD / 2**20 / elapsed}
                    metrics["session_wall_seconds"] = time.monotonic() - started
                    if enabled:
                        metrics["collector_cpu_seconds"] = cpu() - begin
                        status = (
                            Path(f"/proc/{proc.pid}/status").read_text().splitlines()
                        )
                        metrics["peak_rss_kib"] = int(
                            next(s for s in status if s.startswith("VmHWM:")).split()[1]
                        )
                        metrics["shutdown"] = shutdown(proc, log, signal.SIGTERM)
                    pair["with_collector" if enabled else "without_collector"] = metrics
            report["trials"].append(pair)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--collector", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--seconds", type=int, default=0, help="0 for the short transfer, otherwise 10..300 per trial")
    p.add_argument("--connections", type=int, default=4, help="concurrent workers for sustained transfer")
    args = p.parse_args()
    if (args.seconds and not 10 <= args.seconds <= 300) or not 2 <= args.connections <= 32:
        p.error("sustained trials require 10..300 seconds and 2..32 concurrent workers")
    if not 2 <= args.rounds <= 20 or args.output.exists():
        p.error("use 2..20 trials and a new output path")
    result = benchmark(args.collector.resolve(), args.rounds, args.seconds, args.connections)
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
