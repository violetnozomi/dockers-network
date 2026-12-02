"""仅测新建 netns 的 2 MiB 回路，比较开启/关闭采集；每次保留单独的样本和计数。"""

import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import uuid

from lab import PAYLOAD, shutdown, stop_child, topology, transfer


def benchmark(binary, rounds):
    tag = uuid.uuid4().int
    subnet = ipaddress.IPv4Address("198.18.0.0") + 4 * (tag % 32768)
    v4 = tuple(str(subnet + i) for i in (1, 2))
    v6 = tuple(f"2001:db8:{(tag >> 48) & 65535:x}::{i}" for i in (1, 2))
    report = {
        "kernel": os.uname().release,
        "machine": os.uname().machine,
        "payload_bytes": PAYLOAD,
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
                    elapsed = transfer(ns, v4, port)
                    metrics = {
                        "transfer_seconds": elapsed,
                        "payload_MiB_s": PAYLOAD / (1024 * 1024) / elapsed,
                        "session_wall_seconds": time.monotonic() - started,
                    }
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
    args = p.parse_args()
    if not 2 <= args.rounds <= 20 or args.output.exists():
        p.error("use 2..20 trials and a new output path")
    result = benchmark(args.collector.resolve(), args.rounds)
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
