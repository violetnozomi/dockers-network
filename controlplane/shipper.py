"""把采集器的逐行事件投递到证据服务。重试同一个事件时沿用原来的 ID。"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from urllib.parse import urlsplit

from .client import Client, RequestError


def envelope(item):
    if "event_id" not in item:
        raw = json.dumps(
            item,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        item = dict(item, event_id=hashlib.sha256(raw).hexdigest())
    return item


def lines(stream):
    """单条损坏或过长的记录不会让后续样本错位。"""
    maximum = 64 * 1024
    while line := stream.readline(maximum + 1):
        if len(line) > maximum:
            while line and not line.endswith(b"\n"):
                line = stream.readline(maximum + 1)
            yield None
        else:
            yield line


class Sender:
    def __init__(self, client, capacity, attempts, drain):
        self.client = client
        self.pending = queue.Queue(capacity)
        self.attempts = attempts
        self.drain = drain
        self.done = threading.Event()
        self.deadline = float("inf")
        self.incoming = Counter()
        self.outgoing = Counter()

    def offer(self, event):
        self.incoming["selected"] += 1
        try:
            self.pending.put_nowait(envelope(event))
        except queue.Full:
            self.incoming["queue_drops"] += 1

    def deliver(self, event):
        for attempt in range(self.attempts):
            if time.monotonic() >= self.deadline:
                break
            try:
                self.client.request("POST", "/v1/events", event)
                return True
            except RequestError as exc:
                if exc.status not in (408, 429) and exc.status < 500:
                    self.outgoing["rejected"] += 1
                    return False
            except (OSError, ValueError, http.client.HTTPException):
                pass
            if attempt + 1 < self.attempts:
                self.outgoing["retries"] += 1
                time.sleep(
                    max(0, min(0.15 * 2**attempt, 1, self.deadline - time.monotonic()))
                )
        return False

    def run(self, heartbeat=None):
        next_report = time.monotonic()
        while not self.done.is_set() or not self.pending.empty():
            if heartbeat and not self.done.is_set() and time.monotonic() >= next_report:
                self.outgoing[
                    "quality_heartbeats"
                    if self.deliver(heartbeat())
                    else "quality_unconfirmed"
                ] += 1
                next_report = time.monotonic() + 15
            try:
                event = self.pending.get(timeout=0.1)
            except queue.Empty:
                continue
            self.outgoing["acknowledged" if self.deliver(event) else "unconfirmed"] += 1

    def finish(self):
        self.deadline = time.monotonic() + self.drain
        self.done.set()


def read_stats(stream, stats):
    for line in lines(stream):
        if not line:
            continue
        if line.startswith((b"stats ", b'{"stats":')):
            try:
                value = (
                    json.loads(line[6:])
                    if line.startswith(b"stats ")
                    else json.loads(line)["stats"]
                )
                if isinstance(value, dict):
                    stats.update(value)
            except ValueError:
                pass
        sys.stderr.buffer.write(line)
        sys.stderr.buffer.flush()


def ports(spec):
    if not spec:
        return set()
    result = {int(port) for port in spec.split(",")}
    if not all(0 < port <= 65535 for port in result):
        raise ValueError("invalid TCP port filter")
    return result


def live_ports(spec, evidence_port):
    selected = ports(spec)
    if not selected or evidence_port in selected:
        raise ValueError("configure application ports and reserve the evidence transport port")
    return selected


def matches_ports(event, selected, excluded):
    endpoints = {event.get("src_port"), event.get("dst_port")}
    # 先排除上报端口；上报连接的临时源端口也可能恰好在应用白名单里。
    return excluded not in endpoints and (not selected or bool(selected & endpoints))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capacity", type=int, default=500)
    parser.add_argument("--attempts", type=int, default=3)
    parser.add_argument("--drain-seconds", type=int, default=10)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not (
        1 <= args.capacity <= 10000
        and 1 <= args.attempts <= 5
        and 1 <= args.drain_seconds <= 120
    ):
        parser.error("invalid delivery bounds")
    try:
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        spec = os.getenv("SANDBOX_NET_PORTS", "")
        target = urlsplit(os.environ["SANDBOX_NET_URL"])
        transport_port = target.port or (443 if target.scheme == "https" else 80)
        selected_ports = live_ports(spec, transport_port) if command else ports(spec)
        client = Client(
            os.environ["SANDBOX_NET_URL"],
            os.getenv("SANDBOX_NET_TOKEN", ""),
            os.getenv("SANDBOX_NET_CA"),
        )
    except (ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
    sender = Sender(client, args.capacity, args.attempts, args.drain_seconds)
    stats = {}
    node = os.getenv("NODE_NAME") or socket.gethostname()
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()

    def quality(status):
        totals = {**sender.incoming.copy(), **sender.outgoing.copy()}
        return {
            "event_type": "collector_quality",
            "source": "node/shipper",
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "node": node,
            "boot_id": boot_id,
            "boot_timestamp_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME),
            "stats": {
                "status": status,
                "collector": stats.copy() if status == "final" else None,
                "transport": totals,
                "ports": sorted(selected_ports),
            },
        }

    child = None
    reader = sys.stdin.buffer
    if command:
        child = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

        def stop(signum, _frame):
            if child.poll() is None:
                child.send_signal(signum)

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        log_reader = threading.Thread(target=read_stats, args=(child.stderr, stats))
        log_reader.start()
        reader = child.stdout
    worker = threading.Thread(
        target=sender.run, args=((lambda: quality("running")) if command else None,)
    )
    worker.start()
    try:
        for raw in lines(reader):
            try:
                item = json.loads(raw) if raw else None
                if not isinstance(item, dict) or not isinstance(
                    item.get("event_type"), str
                ):
                    raise ValueError("invalid event")
                if not matches_ports(item, selected_ports, transport_port if command else -1):
                    sender.incoming["filtered"] += 1
                    continue
                sender.offer(item)
            except (UnicodeError, ValueError, TypeError):
                sender.incoming["invalid"] += 1
    finally:
        sender.finish()
        worker.join()
    rc = 0
    if child:
        rc = child.wait()
        log_reader.join()
        child.stdout.close()
        child.stderr.close()
    final = quality("final")
    totals = final["stats"]["transport"]
    # 最终质量记录本身的投递结果只能在本地确认，避免把确认消息无限上报。
    sender.deadline = time.monotonic() + args.drain_seconds
    quality_acked = sender.deliver(final)
    client.close()
    print(
        "shipper",
        json.dumps(dict(totals, quality_acknowledged=quality_acked)),
        file=sys.stderr,
    )
    return int(
        bool(
            rc
            or not quality_acked
            or totals.get("unconfirmed")
            or totals.get("queue_drops")
            or totals.get("invalid")
        )
    )


if __name__ == "__main__":
    sys.exit(main())
