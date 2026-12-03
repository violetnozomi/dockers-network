"""Single-instance SQLite evidence store. Public times use RFC 3339; intervals are half open."""

import ipaddress
import json
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone

NS = 1_000_000_000
DAY = 86400 * NS
FOREVER = 2**63 - 1
MAX_BODY = 24 * 1024
MAX_RESPONSE = 960 * 1024
MAX_LIMIT = 200
RUN_ID = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?")
TIMESTAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class InputError(ValueError):
    pass


class Conflict(InputError):
    pass


class UnknownTask(LookupError):
    pass


def instant(value):
    match = TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise InputError("expected RFC 3339 timestamp with explicit timezone")
    seconds, fraction, zone = match.groups()
    try:
        stamp = datetime.fromisoformat(seconds + ("+00:00" if zone == "Z" else zone))
    except ValueError as exc:
        raise InputError("invalid RFC 3339 timestamp") from exc
    delta = stamp - EPOCH
    ns = (delta.days * 86400 + delta.seconds) * NS + int((fraction or "").ljust(9, "0"))
    if not 0 <= ns < FOREVER:
        raise InputError("timestamp outside supported range")
    return ns


def utc(ns):
    sec, fraction = divmod(ns, NS)
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{fraction:09d}Z"


def encode(body):
    if not isinstance(body, dict) or body.get("api_version", "v1") != "v1":
        raise InputError("expected a v1 JSON object")
    try:
        payload = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (ValueError, TypeError, RecursionError) as exc:
        raise InputError("invalid JSON object") from exc
    if len(payload) > MAX_BODY:
        raise InputError("object too large")
    return payload


def string(body, field, max_size=255, optional=False):
    value = body.get(field, "" if optional else None)
    if (
        not isinstance(value, str)
        or len(value) > max_size
        or (not value and not optional)
        or any(ord(c) < 32 for c in value)
    ):
        raise InputError("invalid " + field)
    return value


def run_label(value):
    if not isinstance(value, str) or not RUN_ID.fullmatch(value):
        raise InputError("invalid run_id")
    return value


def addr(value):
    try:
        if not isinstance(value, str) or "%" in value:
            raise ValueError()
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise InputError("invalid IP address") from exc


def integer(body, field, maximum=FOREVER):
    value = body.get(field)
    if type(value) is not int or not 0 <= value <= maximum:
        raise InputError("invalid " + field)
    return value


def string_list(body, field, maximum):
    items = body.get(field)
    if (
        not isinstance(items, list)
        or len(items) > maximum
        or any(not isinstance(v, str) or not 1 <= len(v) <= 255 for v in items)
    ):
        raise InputError("invalid " + field)
    return items


def network_tuple(body):
    if not isinstance(body, dict) or body.get("protocol", "TCP") not in ("tcp", "TCP"):
        raise InputError("expected a TCP tuple")
    return (
        addr(body.get("src_ip")),
        addr(body.get("dst_ip")),
        integer(body, "src_port", 65535),
        integer(body, "dst_port", 65535),
    )


SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks(run_id TEXT PRIMARY KEY, first_ns INTEGER NOT NULL, last_ns INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS task_time ON tasks(last_ns);
CREATE TABLE IF NOT EXISTS events(
    event_id TEXT PRIMARY KEY, kind TEXT NOT NULL, wall INTEGER NOT NULL, node TEXT NOT NULL,
    boot TEXT NOT NULL, boot_ns INTEGER, src TEXT NOT NULL, dst TEXT NOT NULL, run_id TEXT NOT NULL,
    signature TEXT, netns INTEGER, until_ns INTEGER, subject_uid TEXT NOT NULL, since_ns INTEGER, raw TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS event_run ON events(run_id,wall);
CREATE INDEX IF NOT EXISTS event_src ON events(node,src,wall);
CREATE INDEX IF NOT EXISTS event_dst ON events(node,dst,wall) WHERE kind='packet_observation';
CREATE INDEX IF NOT EXISTS event_quality ON events(node,wall) WHERE kind='collector_quality';
CREATE INDEX IF NOT EXISTS quality_session ON events(node,until_ns) WHERE kind='collector_quality';
CREATE INDEX IF NOT EXISTS event_subject ON events(subject_uid) WHERE subject_uid<>'';
CREATE INDEX IF NOT EXISTS event_netns ON events(node,boot,netns,wall) WHERE netns IS NOT NULL;
CREATE INDEX IF NOT EXISTS binding_run ON events(run_id,until_ns) WHERE kind='pod_netns_binding';
CREATE INDEX IF NOT EXISTS event_signature ON events(signature,wall) WHERE signature IS NOT NULL;
CREATE INDEX IF NOT EXISTS packet_tuple_time ON events(src,dst,json_extract(raw,'$.src_port'),
    json_extract(raw,'$.dst_port'),wall) WHERE kind='packet_observation';
CREATE INDEX IF NOT EXISTS nat_tuple_time ON events(node,boot,src,dst,json_extract(raw,'$.src_port'),
    json_extract(raw,'$.dst_port'),json_extract(raw,'$.observer_netns'),wall) WHERE kind='conntrack_observation';
CREATE INDEX IF NOT EXISTS event_expiry ON events(wall);
CREATE INDEX IF NOT EXISTS event_boot ON events(node,boot);
CREATE TABLE IF NOT EXISTS clocks(
    node TEXT NOT NULL, boot TEXT NOT NULL, low INTEGER NOT NULL, high INTEGER NOT NULL,
    PRIMARY KEY(node,boot));
CREATE TABLE IF NOT EXISTS pods(
    id INTEGER PRIMARY KEY, uid TEXT NOT NULL, namespace TEXT NOT NULL, node TEXT NOT NULL,
    run_id TEXT NOT NULL, seen INTEGER NOT NULL, until_ns INTEGER NOT NULL, action TEXT NOT NULL,
    rv TEXT NOT NULL, host INTEGER NOT NULL, raw TEXT NOT NULL, UNIQUE(uid,seen,rv,action));
CREATE INDEX IF NOT EXISTS pod_uid_time ON pods(uid,seen);
CREATE INDEX IF NOT EXISTS pod_run_time ON pods(run_id,seen);
CREATE INDEX IF NOT EXISTS pod_expiry ON pods(until_ns);
CREATE UNIQUE INDEX IF NOT EXISTS pod_watch_rv ON pods(uid,rv,action) WHERE action <> 'SYNC';
CREATE TABLE IF NOT EXISTS pod_ips(
    id INTEGER NOT NULL REFERENCES pods ON DELETE CASCADE, node TEXT NOT NULL, ip TEXT NOT NULL,
    PRIMARY KEY(id,ip));
CREATE INDEX IF NOT EXISTS pod_address ON pod_ips(node,ip,id);
CREATE TABLE IF NOT EXISTS pod_labels(uid TEXT NOT NULL,run_id TEXT NOT NULL,first_ns INTEGER NOT NULL,
    PRIMARY KEY(uid,run_id));
CREATE INDEX IF NOT EXISTS label_run ON pod_labels(run_id,uid);
CREATE TABLE IF NOT EXISTS coverage(namespace TEXT NOT NULL, seen INTEGER NOT NULL, status TEXT NOT NULL,
    reason TEXT NOT NULL, PRIMARY KEY(namespace,seen));
CREATE INDEX IF NOT EXISTS coverage_time ON coverage(seen);
CREATE TABLE IF NOT EXISTS diagnoses(run_id TEXT PRIMARY KEY REFERENCES tasks ON DELETE CASCADE,
    generated INTEGER NOT NULL,result TEXT NOT NULL);
"""


class EvidenceStore:
    def __init__(
        self,
        path,
        *,
        clock=time.time_ns,
        retention_days=7,
        clock_skew_ms=1000,
        watch_ttl_seconds=90,
        max_db_mib=512,
    ):
        if not 1 <= retention_days <= 365 or not 0 <= clock_skew_ms <= 60_000:
            raise ValueError("invalid retention or clock uncertainty")
        if not 1 <= watch_ttl_seconds <= 3600 or not 4 <= max_db_mib <= 65536:
            raise ValueError("invalid watch TTL or database size limit")
        self.path = str(path)
        self.clock = clock
        self.retention = retention_days * DAY
        self.skew = clock_skew_ms * 1_000_000
        self.ttl = watch_ttl_seconds * NS
        self.max_bytes = max_db_mib * 1024**2
        with self.connection() as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise ValueError("database must support WAL")
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, 2):
                raise ValueError("unsupported database version")
            if version == 1:
                db.execute("ALTER TABLE events ADD COLUMN subject_uid TEXT NOT NULL DEFAULT ''")
                db.execute("ALTER TABLE events ADD COLUMN since_ns INTEGER")
            for statement in SCHEMA.split(";"):
                if statement.strip():
                    db.execute(statement)
            if version == 1:
                rows = db.execute("""SELECT event_id,kind,run_id,wall,raw FROM events
                    WHERE kind IN ('task_probe','pod_netns_binding','collector_quality')""")
                for row in rows:
                    raw = json.loads(row["raw"])
                    if row["kind"] == "collector_quality":
                        session = raw["stats"].get("collector")
                        if (
                            isinstance(session, dict)
                            and session.get("started_at")
                            and session.get("ended_at")
                        ):
                            db.execute(
                                "UPDATE events SET since_ns=?,until_ns=? WHERE event_id=?",
                                (
                                    instant(session["started_at"]),
                                    instant(session["ended_at"]),
                                    row["event_id"],
                                ),
                            )
                    else:
                        db.execute(
                            "UPDATE events SET subject_uid=? WHERE event_id=?",
                            (raw["pod_uid"], row["event_id"]),
                        )
                        self.claim(db, raw["pod_uid"], row["run_id"], row["wall"])
            db.execute("PRAGMA user_version=2")

    @contextmanager
    def connection(self, *, write=False):
        with closing(sqlite3.connect(self.path, timeout=5, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            pages = self.max_bytes // db.execute("PRAGMA page_size").fetchone()[0]
            db.execute(f"PRAGMA max_page_count={pages}")
            db.execute("PRAGMA journal_size_limit=16777216")
            if write:
                db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def check_age(self, ns):
        if ns < self.clock() - self.retention:
            raise InputError("observation expired")
        if ns > self.clock() + 300 * NS:
            raise InputError("observation more than five minutes in the future")

    @staticmethod
    def touch(db, run, ns):
        if run:
            db.execute(
                """INSERT INTO tasks VALUES(?,?,?) ON CONFLICT(run_id) DO UPDATE SET
                first_ns=min(first_ns,excluded.first_ns),last_ns=max(last_ns,excluded.last_ns)""",
                (run, ns, ns),
            )

    @staticmethod
    def claim(db, uid, run, ns):
        if run:
            db.execute(
                """INSERT INTO pod_labels VALUES(?,?,?) ON CONFLICT(uid,run_id)
                DO UPDATE SET first_ns=min(first_ns,excluded.first_ns)""",
                (uid, run, ns),
            )

    def add_event(self, body):
        payload = encode(body)
        eid, kind, node = (string(body, key) for key in ("event_id", "event_type", "node"))
        string(body, "source")
        ns = instant(body.get("timestamp"))
        boot = string(body, "boot_id", optional=kind == "task_probe")
        boot_ns = integer(body, "boot_timestamp_ns") if "boot_timestamp_ns" in body else None
        src = addr(body["src_ip"]) if "src_ip" in body else ""
        dst = addr(body["dst_ip"]) if "dst_ip" in body else ""
        run, subject_uid, signature, since, until = "", "", None, None, None
        netns = integer(body, "netns_inode") if "netns_inode" in body else None
        for port in ("src_port", "dst_port"):
            if port in body:
                integer(body, port, 65535)
        if kind == "task_probe":
            run = run_label(body.get("run_id"))
            subject_uid = string(body, "pod_uid")
            if body.get("outcome") not in (
                "refused",
                "timeout",
                "success",
                "dns_error",
                "route_error",
                "error",
                "started",
                "finished",
            ):
                raise InputError("unknown task probe outcome")
        elif kind in ("pod_netns_binding", "lab_fault_observation"):
            run = run_label(body.get("run_id"))
            subject_uid = string(body, "pod_uid")
            until = instant(body.get("valid_until"))
            if not netns or not ns < until <= ns + 3600 * NS:
                raise InputError("invalid observed namespace or duration")
            if kind == "pod_netns_binding" and body["source"] != "cri/netns":
                raise InputError("invalid CRI namespace binding source")
            if kind == "lab_fault_observation":
                string(body, "ifname")
                string(body, "target_pod_uid")
                integer(body, "loss_percent", 100)
                observed = (
                    body["source"],
                    body.get("direction"),
                    body.get("protocol"),
                    body.get("filter_kind"),
                    body.get("qdisc_kind"),
                )
                if (
                    observed != ("lab/tc-netem", "egress", "TCP", "flower", "netem")
                    or not dst
                    or not integer(body, "dst_port", 65535)
                    or integer(body, "drops_after") < integer(body, "drops_before")
                    or type(body.get("removed")) is not bool
                ):
                    raise InputError("invalid lab qdisc observation")
        elif kind == "collector_quality":
            stats = body.get("stats")
            if not isinstance(stats, dict):
                raise InputError("collector_quality needs stats")
            collector = stats.get("collector")
            if isinstance(collector, dict) and collector.get("started_at") and collector.get("ended_at"):
                since = instant(collector["started_at"])
                until = instant(collector["ended_at"])
                if since > until:
                    raise InputError("collector window ends before start")
        elif kind in ("tcp_state_change", "tcp_retransmit", "packet_observation", "conntrack_observation"):
            if not src or not dst or boot_ns is None or body.get("protocol") != "TCP":
                raise InputError("missing observer tuple, TCP protocol or boot timestamp")
            ports = [integer(body, key, 65535) for key in ("src_port", "dst_port")]
            if "connection_id" in body:
                string(body, "connection_id")
            if kind == "packet_observation":
                flags = string_list(body, "tcp_flags", 9)
                seq, ack = (integer(body, key, 2**32 - 1) for key in ("seq", "ack"))
                if "tcp_data_len" in body:
                    length = integer(body, "tcp_data_len", 2**32 - 1)
                    signature = json.dumps([src, dst, *ports, seq, ack, sorted(set(flags)), length])
            elif kind == "conntrack_observation":
                original, reply = network_tuple(body.get("original")), network_tuple(body.get("reply"))
                translated = original != (reply[1], reply[0], reply[3], reply[2])
                if (
                    body["source"] != "netfilter/conntrack_get"
                    or not integer(body, "observer_netns")
                    or original != (src, dst, *ports)
                    or body.get("translated") is not translated
                ):
                    raise InputError("invalid conntrack original/reply tuple or translation")
        else:
            raise InputError("unknown event_type")
        with self.connection(write=True) as db:
            existing = db.execute("SELECT raw FROM events WHERE event_id=?", (eid,)).fetchone()
            if existing:
                if existing["raw"] != payload:
                    raise Conflict("event_id already used for different content")
                return False
            self.check_age(ns)
            if kind in ("pod_netns_binding", "lab_fault_observation"):
                self.check_age(until)
            db.execute(
                """INSERT INTO events(event_id,kind,wall,node,boot,boot_ns,src,dst,run_id,signature,netns,
                until_ns,subject_uid,since_ns,raw) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    eid,
                    kind,
                    ns,
                    node,
                    boot,
                    boot_ns,
                    src,
                    dst,
                    run,
                    signature,
                    netns,
                    until,
                    subject_uid,
                    since,
                    payload,
                ),
            )
            if boot_ns is not None and boot:
                offset = ns - boot_ns
                db.execute(
                    """INSERT INTO clocks VALUES(?,?,?,?) ON CONFLICT(node,boot) DO UPDATE SET
                    low=min(low,excluded.low),high=max(high,excluded.high)""",
                    (node, boot, offset, offset),
                )
            self.touch(db, run, ns)
            self.claim(db, subject_uid, run, ns)
        return True

    def add_pod(self, body):
        payload = encode(body)
        uid, ns_name, rv = (string(body, key) for key in ("uid", "namespace", "resource_version"))
        string(body, "name")
        node = string(body, "node", optional=True)  # Pending Pod may not have a node yet.
        ns = instant(body.get("observed_at"))
        action = body.get("action")
        if (
            action not in ("ADDED", "MODIFIED", "DELETED", "SYNC")
            or type(body.get("host_network")) is not bool
        ):
            raise InputError("invalid pod action or host_network")
        run = body.get("run_id") or ""
        if run:
            run_label(run)
        ips = {addr(ip) for ip in string_list(body, "ips", 32)}
        string_list(body, "container_ids", 256)
        with self.connection(write=True) as db:
            query = "SELECT raw FROM pods WHERE uid=? AND rv=? AND action=?"
            args = (uid, rv, action)
            if action == "SYNC":
                query += " AND seen=?"
                args += (ns,)
            existing = db.execute(query, args).fetchone()
            if existing:
                previous = json.loads(existing["raw"])
                previous["observed_at"] = body["observed_at"]
                if previous != body:
                    raise Conflict("pod resourceVersion replay has conflicting data")
                return False
            self.check_age(ns)
            after = db.execute("SELECT min(seen) FROM pods WHERE uid=? AND seen>?", (uid, ns)).fetchone()[0]
            # 同一时刻的冲突保留在相同区间内，查询时报告 ambiguous。
            db.execute("UPDATE pods SET until_ns=? WHERE uid=? AND seen<? AND until_ns>?", (ns, uid, ns, ns))
            row = db.execute(
                """INSERT INTO pods(uid,namespace,node,run_id,seen,until_ns,action,rv,host,raw)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (uid, ns_name, node, run, ns, after or FOREVER, action, rv, body["host_network"], payload),
            )
            db.executemany("INSERT INTO pod_ips VALUES(?,?,?)", [(row.lastrowid, node, ip) for ip in ips])
            self.claim(db, uid, run, ns)
            self.touch(db, run, ns)
        return True

    def add_coverage(self, body):
        encode(body)
        if body.get("source") != "kubernetes/watch" or body.get("status") not in ("ready", "gap"):
            raise InputError("invalid metadata coverage transition")
        namespace, status = string(body, "namespace"), body["status"]
        ns = instant(body.get("observed_at"))
        reason = string(body, "reason", 2048, optional=True)
        with self.connection(write=True) as db:
            current = db.execute(
                "SELECT status,reason FROM coverage WHERE namespace=? AND seen=?", (namespace, ns)
            ).fetchone()
            if current:
                if tuple(current) == (status, reason):
                    return False
                raise Conflict("coverage transition at this instant has different content")
            self.check_age(ns)
            db.execute("INSERT INTO coverage VALUES(?,?,?,?)", (namespace, ns, status, reason))
        return True

    def window(self, start, end, limit):
        finish = instant(end) if end is not None else self.clock() + 1
        begin = instant(start) if start is not None else max(0, finish - DAY)
        if begin >= finish or finish - begin > DAY:
            raise InputError("query window must be positive and at most 24 hours")
        if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
            raise InputError("limit must be 1..200")
        return begin, finish, {"api_version": "v1", "window": {"start": utc(begin), "end": utc(finish)}}

    def list_tasks(self, start=None, end=None, limit=100):
        begin, finish, result = self.window(start, end, limit)
        with self.connection() as db:
            deadline = time.monotonic() + 3
            db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
            rows = db.execute(
                """SELECT * FROM tasks WHERE last_ns>=? AND first_ns<?
                ORDER BY last_ns DESC,run_id LIMIT ?""",
                (begin, finish, limit + 1),
            ).fetchall()
        result.update(
            truncated=len(rows) > limit,
            tasks=[
                {"run_id": r["run_id"], "first_seen": utc(r["first_ns"]), "last_seen": utc(r["last_ns"])}
                for r in rows[:limit]
            ],
        )
        return result

    def query(self, run, view, *, start=None, end=None, limit=100):
        from .evidence_query import read_view

        run = run_label(run)
        if view not in ("diagnosis", "timeline", "connections", "quality"):
            raise InputError("unknown task view")
        begin, finish, result = self.window(start, end, limit)
        generated = self.clock()
        with self.connection() as db:
            db.execute("BEGIN")
            if not db.execute("SELECT 1 FROM tasks WHERE run_id=?", (run,)).fetchone():
                raise UnknownTask(run)
            deadline = time.monotonic() + 3.0
            db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
            while True:
                result.update(read_view(db, self, run, view, begin, finish, limit))
                size = len(json.dumps(result).encode())
                if size <= MAX_RESPONSE or limit == 1:
                    break
                # 按整条记录裁剪后重算，保持诊断引用与质量标记一致。
                limit = max(1, int(limit * MAX_RESPONSE / size * 0.9))
        if view == "diagnosis":
            with self.connection(write=True) as db:
                # 保存每个已知任务最近一次分析，查询始终从同一份读事务快照重算。
                db.execute(
                    """INSERT INTO diagnoses SELECT run_id,?,? FROM tasks WHERE run_id=?
                    ON CONFLICT(run_id) DO UPDATE SET generated=excluded.generated,result=excluded.result
                    WHERE excluded.generated>=generated""",
                    (generated, json.dumps(result, separators=(",", ":")), run),
                )
        return result

    def prune(self):
        cutoff = self.clock() - self.retention
        with self.connection(write=True) as db:
            db.execute("DELETE FROM events WHERE wall<?", (cutoff,))
            db.execute("DELETE FROM coverage WHERE seen<?", (cutoff - self.ttl,))
            db.execute(
                """DELETE FROM pods WHERE until_ns<=? OR (seen<? AND ((action='DELETED' AND NOT EXISTS(
                    SELECT 1 FROM pods p WHERE p.uid=pods.uid AND p.seen=pods.seen AND p.action<>'DELETED'))
                OR NOT EXISTS(SELECT 1 FROM coverage c WHERE c.namespace IN(pods.namespace,'*')
                              AND c.seen>=? AND c.status='ready')))""",
                (cutoff, cutoff, cutoff),
            )
            db.execute("""DELETE FROM pod_labels WHERE NOT EXISTS(SELECT 1 FROM pods p WHERE p.uid=pod_labels.uid)
                AND NOT EXISTS(SELECT 1 FROM events e WHERE e.subject_uid<>'' AND e.subject_uid=pod_labels.uid)""")
            db.execute("""DELETE FROM clocks WHERE NOT EXISTS(SELECT 1 FROM events e WHERE
                e.node=clocks.node AND e.boot=clocks.boot)""")
            db.execute(
                """DELETE FROM tasks WHERE last_ns<? AND NOT EXISTS(
                SELECT 1 FROM pods WHERE pods.run_id=tasks.run_id)""",
                (cutoff,),
            )
            db.execute("DELETE FROM diagnoses WHERE generated<?", (cutoff,))
