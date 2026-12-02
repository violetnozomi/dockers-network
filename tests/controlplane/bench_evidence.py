"""Measure loopback HTTP ingestion and replay against a fresh SQLite WAL service per trial."""

import argparse
import concurrent.futures
import http.client
import json
import multiprocessing
import platform
import resource
import sqlite3
import sys
import tempfile
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from controlplane.server import make_server
from controlplane.store import EvidenceStore


def stats():
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return usage.ru_utime + usage.ru_stime, usage.ru_maxrss


def service(path, channel):
    server = make_server(EvidenceStore(path), "127.0.0.1", 0)
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    with server:
        worker.start()
        try:
            channel.send(server.server_address[1])
            while channel.recv() == "sample":
                channel.send(stats())
        finally:
            server.shutdown()
            worker.join()
            channel.close()


def batch(port, events, workers, replay):
    def post(event):
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
            conn.request("POST", "/v1/events", body=event, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            result = json.loads(resp.read())
            if (resp.status, result.get("status")) != ((200, "duplicate") if replay else (201, "stored")):
                raise RuntimeError((resp.status, result))

    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(post, events))
    return time.perf_counter() - started


def trial(path, workers, count):
    parent, child = multiprocessing.Pipe()
    process = multiprocessing.Process(target=service, args=(path, child))
    process.start()
    child.close()
    try:
        if not parent.poll(10):
            raise RuntimeError("service startup timeout")
        port = parent.recv()
        stamp = datetime.now(timezone.utc).isoformat()
        events = [
            json.dumps(
                {
                    "event_type": "task_probe",
                    "source": "benchmark/synthetic",
                    "node": "bench",
                    "run_id": "bench-run",
                    "pod_uid": "bench-pod",
                    "timestamp": stamp,
                    "outcome": "success",
                    "event_id": str(i),
                },
                separators=(",", ":"),
            ).encode()
            for i in range(count)
        ]
        report = {}
        parent.send("sample")
        cpu, _ = parent.recv()
        for name, replay in (("insert", False), ("replay", True)):
            elapsed = batch(port, events, workers, replay)
            parent.send("sample")
            next_cpu, rss = parent.recv()
            report[name] = {
                "seconds": round(elapsed, 4),
                "requests_per_second": round(count / elapsed, 1),
                "server_cpu_seconds": round(next_cpu - cpu, 4),
                "server_peak_rss_kib": rss,
            }
            cpu = next_cpu
        with closing(sqlite3.connect(path)) as db:
            report["persisted_events"] = db.execute("SELECT count(*) FROM events").fetchone()[0]
        if report["persisted_events"] != count:
            raise RuntimeError("stored count differs after replay")
        return report
    finally:
        if process.is_alive():
            parent.send("stop")
        parent.close()
        process.join(10)
        if process.is_alive():
            process.terminate()
            process.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=200)
    parser.add_argument("--writers", type=int, default=4)
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args()
    if not (1 <= args.events <= 10_000 and 1 <= args.writers <= 16 and 1 <= args.trials <= 10):
        parser.error("expected 1..10000 events, 1..16 writers and 1..10 trials")
    data = {
        "started": datetime.now(timezone.utc).isoformat(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "writers": args.writers,
        "events_per_phase": args.events,
        "transport": "loopback HTTP/1.0",
        "trials": [],
    }
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(args.trials):
            data["trials"].append(trial(Path(tmp) / f"trial-{i}.db", args.writers, args.events))
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
