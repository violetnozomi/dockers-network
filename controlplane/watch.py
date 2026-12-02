"""One namespace, one Kubernetes List/Watch cursor, and a durable delivery checkpoint."""

import argparse
import datetime as dt
import http.client
import json
import logging
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.parse

from .client import Client, RequestError


SOURCE = "kubernetes/watch"
WATCH_SECONDS = 12
PAGE_SIZE = 100
MAX_PODS = 4096


def utc():
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def snapshot(pod, action, observed_at):
    meta, spec, status = pod["metadata"], pod.get("spec", {}), pod.get("status", {})
    ips = [item["ip"] for item in status.get("podIPs", []) if item.get("ip")]
    if not ips and status.get("podIP"):
        ips.append(status["podIP"])
    containers = []
    for field in (
        "initContainerStatuses",
        "containerStatuses",
        "ephemeralContainerStatuses",
    ):
        containers.extend(
            c["containerID"] for c in status.get(field, []) if c.get("containerID")
        )
    return {
        "uid": meta["uid"],
        "namespace": meta["namespace"],
        "name": meta["name"],
        "node": spec.get("nodeName", ""),
        "ips": sorted(set(ips)),
        "container_ids": sorted(set(containers)),
        "host_network": spec.get("hostNetwork", False),
        "run_id": meta.get("labels", {}).get("sandbox-net/run-id", ""),
        "resource_version": meta["resourceVersion"],
        "observed_at": observed_at,
        "action": action,
    }


class Kube:
    """kubectl supplies client-go authentication, TLS and transport, also inside the cluster."""

    def __init__(self, namespace):
        self.path = (
            "/api/v1/namespaces/" + urllib.parse.quote(namespace, safe="") + "/pods"
        )

    def command(self, query):
        return [
            "kubectl",
            "--request-timeout=20s",
            "get",
            "--raw",
            self.path + "?" + urllib.parse.urlencode(query),
        ]

    def page(self, cursor):
        query = {"limit": PAGE_SIZE}
        if cursor:
            query["continue"] = cursor
        result = subprocess.run(
            self.command(query), capture_output=True, timeout=25, check=False
        )
        if result.returncode:
            raise RuntimeError(
                "Pod LIST: " + result.stderr.decode(errors="replace")[-600:]
            )
        return json.loads(result.stdout)

    def stream(self, version):
        query = {
            "watch": "true",
            "resourceVersion": version,
            "allowWatchBookmarks": "true",
            "timeoutSeconds": WATCH_SECONDS,
        }
        with (
            tempfile.TemporaryFile() as errors,
            subprocess.Popen(
                self.command(query), stdout=subprocess.PIPE, stderr=errors
            ) as proc,
        ):
            try:
                for line in proc.stdout:
                    event = json.loads(line)
                    if event["type"] == "ERROR":
                        error = event["object"]
                        raise RuntimeError(
                            f"Pod WATCH {error.get('code')}: {error.get('reason')}"
                        )
                    yield event
                if proc.wait():
                    errors.seek(0)
                    raise RuntimeError(
                        "Pod WATCH: " + errors.read(600).decode(errors="replace")
                    )
            finally:
                if proc.poll() is None:
                    proc.kill()


class Inventory:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS active(uid TEXT PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS heartbeat(id INTEGER PRIMARY KEY CHECK(id=1), at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS gap(id INTEGER PRIMARY KEY CHECK(id=1), at TEXT NOT NULL, reason TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sending_ready(id INTEGER PRIMARY KEY CHECK(id=1), at TEXT NOT NULL);
        """)

    def discard_expired(self, before):
        row = self.db.execute("SELECT body FROM pending WHERE id=1").fetchone()
        if (
            row
            and dt.datetime.fromisoformat(
                json.loads(row[0])["observed_at"].replace("Z", "+00:00")
            )
            < before
        ):
            logging.warning(
                "discarding pending Pod snapshot outside evidence retention"
            )
            with self.db:
                self.db.execute("DELETE FROM pending WHERE id=1")

    def flush(self, send):
        row = self.db.execute("SELECT body FROM pending WHERE id=1").fetchone()
        if row:
            send("pods", json.loads(row[0]))
            with self.db:
                self.db.execute("DELETE FROM pending WHERE id=1")

    def store(self, obj, send):
        # 先在同一事务保存 UID 与待发快照。重启可重传同一请求，包括原观测时间。
        data = json.dumps(obj, separators=(",", ":"))
        with self.db:
            self.db.execute("INSERT INTO pending VALUES(1, ?)", (data,))
            if obj["action"] == "DELETED":
                self.db.execute("DELETE FROM active WHERE uid=?", (obj["uid"],))
            else:
                self.db.execute(
                    "INSERT OR REPLACE INTO active VALUES(?, ?)", (obj["uid"], data)
                )
        self.flush(send)

    def last_update(self):
        row = self.db.execute("SELECT at FROM heartbeat WHERE id=1").fetchone()
        return row[0] if row else None

    def record_update(self, observed_at):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO heartbeat VALUES(1, ?)", (observed_at,)
            )
            self.db.execute("DELETE FROM gap")
            self.db.execute("DELETE FROM sending_ready")


class PodWatch:
    def __init__(self, namespace, kube, inv, send, now=utc, retention_days=7):
        self.namespace, self.kube, self.inv, self.send = namespace, kube, inv, send
        self.now = now
        self.version = None
        self.last_heartbeat = 0.0
        self.retention = dt.timedelta(days=retention_days)

    def coverage(self, status, at, reason):
        self.send(
            "coverage",
            {
                "source": SOURCE,
                "namespace": self.namespace,
                "status": status,
                "observed_at": at,
                "reason": reason[:200],
            },
        )

    def mark_gap(self, reason):
        now = dt.datetime.fromisoformat(self.now().replace("Z", "+00:00"))
        cutoff = now - self.retention
        gap = self.inv.db.execute("SELECT at,reason FROM gap WHERE id=1").fetchone()
        if (
            gap is None
            or dt.datetime.fromisoformat(gap[0].replace("Z", "+00:00")) <= cutoff
        ):
            last = self.inv.last_update()
            previous = (
                dt.datetime.fromisoformat(last.replace("Z", "+00:00")) if last else None
            )
            # 从上次确认后 1µs 标为不确定；超过服务保留期的记录会被服务拒绝。
            since = (
                previous + dt.timedelta(microseconds=1)
                if previous and cutoff < previous < now
                else now
            )
            gap = (
                since.isoformat(timespec="microseconds").replace("+00:00", "Z"),
                " ".join(reason.split())[:200],
            )
            with self.inv.db:
                self.inv.db.execute("INSERT OR REPLACE INTO gap VALUES(1, ?, ?)", gap)
        self.version = None
        self.coverage("gap", *gap)
        unacked = self.inv.db.execute("SELECT at FROM sending_ready").fetchone()
        if unacked:
            # ready 可能已被服务提交，但 HTTP 确认或本地提交前进程退出；在该时刻之后再封一次缺口。
            after = dt.datetime.fromisoformat(
                unacked[0].replace("Z", "+00:00")
            ) + dt.timedelta(microseconds=1)
            if after > cutoff and after > dt.datetime.fromisoformat(
                gap[0].replace("Z", "+00:00")
            ):
                self.coverage(
                    "gap",
                    after.isoformat(timespec="microseconds").replace("+00:00", "Z"),
                    "interrupted ready acknowledgement",
                )
            with self.inv.db:
                self.inv.db.execute("DELETE FROM sending_ready")
        self.inv.discard_expired(cutoff)

    def ready(self, reason):
        at = self.now()
        with self.inv.db:
            self.inv.db.execute(
                "INSERT OR REPLACE INTO sending_ready VALUES(1, ?)", (at,)
            )
        self.coverage("ready", at, reason)
        self.inv.record_update(at)
        self.last_heartbeat = time.monotonic()

    def relist(self):
        self.inv.flush(self.send)
        cursor, version, current = "", None, {}
        while True:
            page = self.kube.page(cursor)
            page_version = page["metadata"]["resourceVersion"]
            if not page_version or version is not None and page_version != version:
                raise RuntimeError("inconsistent paginated LIST resourceVersion")
            version = page_version
            for pod in page["items"]:
                current[pod["metadata"]["uid"]] = snapshot(pod, "SYNC", self.now())
            if len(current) > MAX_PODS:
                raise RuntimeError("namespace exceeds watcher inventory limit")
            cursor = page["metadata"].get("continue", "")
            if not cursor:
                break
        # 整套分页已来自同一 RV，才能关闭断开时消失的 UID。删除时间是发现时间。
        for uid, body in self.inv.db.execute("SELECT uid,body FROM active").fetchall():
            if uid not in current:
                deleted = dict(
                    json.loads(body),
                    action="DELETED",
                    resource_version=version,
                    observed_at=self.now(),
                )
                self.inv.store(deleted, self.send)
        for obj in current.values():
            self.inv.store(obj, self.send)
        self.ready("complete consistent Pod LIST")
        self.version = version

    def watch_once(self):
        since = time.monotonic()
        for event in self.kube.stream(self.version):
            obj, action = event["object"], event["type"]
            if action in ("ADDED", "MODIFIED", "DELETED"):
                self.inv.store(snapshot(obj, action, self.now()), self.send)
            elif action != "BOOKMARK":
                raise RuntimeError("unknown Pod WATCH event: " + str(action))
            self.version = obj["metadata"]["resourceVersion"]
            if time.monotonic() - self.last_heartbeat >= WATCH_SECONDS:
                self.ready("Pod WATCH active")
        if time.monotonic() - since < WATCH_SECONDS - 1:
            raise RuntimeError("Pod WATCH ended before server timeout")
        self.ready("Pod WATCH timeout; resume from acknowledged resourceVersion")

    def run(self, stop):
        delay, reason = 1, "watcher start / inventory recovery"
        while not stop.is_set():
            try:
                if self.version is None:
                    self.mark_gap(reason)
                    self.relist()
                self.watch_once()
                delay = 1
            except (
                OSError,
                http.client.HTTPException,
                RequestError,
                RuntimeError,
                ValueError,
                KeyError,
                subprocess.SubprocessError,
            ) as error:
                self.version = None
                reason = type(error).__name__ + ": " + str(error)[:240]
                logging.warning("%s; retry in %ss", reason, delay)
                try:
                    self.mark_gap(reason)
                except (OSError, http.client.HTTPException, RequestError) as offline:
                    logging.warning(
                        "coverage delivery pending: %s", type(offline).__name__
                    )
                stop.wait(delay)
                delay = min(delay * 2, 15)
        self.mark_gap("watcher shutdown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--namespace",
        default=os.environ.get("WATCH_NAMESPACE"),
        required="WATCH_NAMESPACE" not in os.environ,
    )
    parser.add_argument("--checkpoint", default="/data/watch.sqlite")
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--retention-days", type=int, default=7)
    args = parser.parse_args()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    client = Client(
        os.environ["SANDBOX_NET_URL"],
        os.environ["SANDBOX_NET_TOKEN"],
        os.environ["SANDBOX_NET_CA"],
    )

    def send(path, data):
        if path == "coverage" and args.ready_file and data["status"] == "gap":
            args.ready_file.unlink(missing_ok=True)
        client.request("POST", "/v1/" + path, data)
        if path == "coverage" and args.ready_file and data["status"] == "ready":
            args.ready_file.touch()

    try:
        PodWatch(
            args.namespace,
            Kube(args.namespace),
            Inventory(args.checkpoint),
            send,
            retention_days=args.retention_days,
        ).run(stop)
    finally:
        client.close()


if __name__ == "__main__":
    main()
