"""Bounded historical joins. Socket ownership, IP candidates, and packet sightings have distinct scopes."""

import heapq
import json
from collections import Counter, defaultdict

from .nat_paths import nat_paths
from .store import FOREVER, instant, utc

MAX_SNAPSHOTS = 256
MAX_OVERLAP = 32
MAX_COVERAGE = 6144
MAX_PATH_POINTS = 32


def watch_coverage(db, namespace, begin, end, ttl, point_limit=MAX_COVERAGE):
    # 先找起点的有效状态，再前进。较早的 ready 心跳仅在规定 TTL 内有效。
    scope = namespace
    if not db.execute("SELECT 1 FROM coverage WHERE namespace=? AND seen<? LIMIT 1", (scope, end)).fetchone():
        scope = "*"
    prev = db.execute(
        "SELECT * FROM coverage WHERE namespace=? AND seen<=? ORDER BY seen DESC LIMIT 1", (scope, begin)
    ).fetchone()
    changes = db.execute(
        """SELECT * FROM coverage WHERE namespace=? AND seen>? AND seen<?
        ORDER BY seen LIMIT ?""",
        (scope, begin, end, point_limit + 1),
    ).fetchall()
    truncated = len(changes) > point_limit
    stops = [*([prev] if prev else []), *changes[:point_limit]]
    ready_ns, cursor, gaps = 0, begin, []
    for i, point in enumerate(stops):
        if point["status"] == "gap":
            continue
        start = max(begin, point["seen"])
        next_at = stops[i + 1]["seen"] if i + 1 < len(stops) else (changes[-1]["seen"] if truncated else end)
        stop = min(end, next_at, point["seen"] + ttl)
        if start >= stop:
            continue
        if cursor < start:
            gaps.append((cursor, start))
        ready_ns += stop - start
        cursor = stop
    if cursor < end:
        gaps.append((cursor, end))
    status = (
        "complete" if ready_ns == end - begin and not truncated else ("partial" if ready_ns else "unknown")
    )
    return {
        "namespace": namespace,
        "source": "kubernetes/watch",
        "status": status,
        "ready_ns": ready_ns,
        "gaps": [{"start": utc(a), "end": utc(b)} for a, b in gaps[:16]],
        "truncated": truncated or len(gaps) > 16,
    }


def read_pods(db, run, begin, end, skew):
    rows = db.execute(
        """SELECT * FROM pods WHERE run_id=? AND seen<? AND until_ns>?
        ORDER BY seen DESC,id DESC LIMIT ?""",
        (run, end + skew, begin - skew, MAX_SNAPSHOTS + 1),
    ).fetchall()
    return rows[:MAX_SNAPSHOTS], len(rows) > MAX_SNAPSHOTS


def event_inputs(db, run, pods, begin, end, skew, limit):
    # 每次检索必须由任务、节点+地址或已验证的命名空间约束，并共享扫描额度。
    budget = max(100, 2 * limit)
    rows = {}
    truncated = False
    remaining = budget

    def add(sql, args):
        nonlocal truncated, remaining
        if remaining <= 0:
            truncated = True
            return
        hits = db.execute(sql + " ORDER BY wall,event_id LIMIT ?", (*args, remaining + 1)).fetchall()
        if len(hits) > remaining:
            truncated = True
        for hit in hits[:remaining]:
            rows[hit["event_id"]] = hit
        remaining -= len(hits)

    add("SELECT * FROM events WHERE run_id=? AND wall>=? AND wall<?", (run, begin, end))
    add(
        """SELECT * FROM events WHERE run_id=? AND kind IN ('pod_netns_binding','lab_fault_observation')
        AND wall<? AND until_ns>?""",
        (run, begin, begin),
    )
    bindings = db.execute(
        """SELECT * FROM events WHERE run_id=? AND kind='pod_netns_binding'
        AND until_ns>? AND wall<? ORDER BY until_ns LIMIT ?""",
        (run, begin - skew, end + skew, MAX_OVERLAP + 1),
    ).fetchall()
    for binding in bindings[:MAX_OVERLAP]:
        add(
            """SELECT * FROM events WHERE node=? AND boot=? AND netns=? AND wall>=? AND wall<?
            AND kind IN ('tcp_state_change','tcp_retransmit')""",
            (
                binding["node"],
                binding["boot"],
                binding["netns"],
                max(begin, binding["wall"] - skew),
                min(end, binding["until_ns"] + skew),
            ),
        )
    truncated |= len(bindings) > MAX_OVERLAP

    # 将同地址相邻的历史快照合并为查询窗口，避免 relist 后反复读取同一条事件。
    windows = defaultdict(list)
    for p in pods:
        if p["action"] != "DELETED":
            for ip in db.execute("SELECT ip FROM pod_ips WHERE id=?", (p["id"],)):
                windows[p["node"], ip[0]].append(
                    (max(begin, p["seen"] - skew), min(end, p["until_ns"] + skew))
                )
    lookups = 0
    for (node, ip), spans in windows.items():
        merged = []
        for a, b in sorted(spans):
            if merged and a <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
            elif a < b:
                merged.append((a, b))
        for a, b in merged:
            if lookups >= 512 or remaining <= 0:
                return list(rows.values()), True
            add(
                """SELECT * FROM events WHERE node=? AND src=? AND wall>=? AND wall<?
                AND kind IN ('tcp_state_change','tcp_retransmit','packet_observation','conntrack_observation')""",
                (node, ip, a, b),
            )
            add(
                """SELECT * FROM events WHERE node=? AND dst=? AND wall>=? AND wall<?
                AND kind='packet_observation'""",
                (node, ip, a, b),
            )
            lookups += 2
    return list(rows.values()), truncated


def assess(db, store, candidates, row, run, endpoint):
    uids = sorted({p["uid"] for p in candidates})
    result = {"level": "unknown", "endpoint": endpoint, "pod_uids": uids[:MAX_OVERLAP]}
    if len(candidates) > MAX_OVERLAP:
        return dict(result, level="ambiguous", reason="identity_lookup_truncated")
    if not any(c["run_id"] == run for c in candidates):
        return None
    if len(uids) > 1 or len({p["run_id"] for p in candidates}) > 1:
        return dict(result, level="ambiguous", reason="competing_pod_history")
    uid = uids[0]
    if db.execute(
        "SELECT 1 FROM pod_labels WHERE uid=? AND run_id<>? AND first_ns<=? LIMIT 1",
        (uid, run, row["wall"] + store.skew),
    ).fetchone():
        return dict(result, level="ambiguous", reason="run_label_changed")
    if db.execute("SELECT 1 FROM pod_labels WHERE run_id=? AND uid<>? LIMIT 1", (run, uid)).fetchone():
        return dict(result, level="ambiguous", reason="run_id_reused")
    lo, hi = max(0, row["wall"] - store.skew), row["wall"] + store.skew
    stable = next((p for p in candidates if p["seen"] <= lo and hi < p["until_ns"]), None)
    if not stable:
        return dict(result, reason="pod_interval_clock_boundary")
    if db.execute(
        "SELECT 1 FROM pods WHERE uid=? AND seen=? AND id<>? LIMIT 1", (uid, stable["seen"], stable["id"])
    ).fetchone():
        return dict(result, level="ambiguous", reason="simultaneous_pod_updates")
    if stable["host"]:
        return dict(result, reason="host_network")
    if (
        row["boot"]
        and db.execute(
            "SELECT 1 FROM clocks WHERE node=? AND boot=? AND high-low>?",
            (row["node"], row["boot"], store.skew * 2),
        ).fetchone()
    ):
        return dict(result, reason="node_clock_disagreement")
    if watch_coverage(db, stable["namespace"], lo, hi + 1, store.ttl, 32)["status"] != "complete":
        return dict(result, reason="metadata_gap")
    return dict(
        result,
        level="confirmed" if endpoint == "socket_netns" else "ip_time_candidate",
        pod_uid=uid,
        namespace=stable["namespace"],
        resource_version=stable["rv"],
        reason="cri_sandbox_and_socket_netns"
        if endpoint == "socket_netns"
        else "historical_node_address_time",
    )


def socket_binding(db, store, row, run):
    if not row["netns"] or row["kind"] not in ("tcp_retransmit", "tcp_state_change"):
        return None
    lo, hi = row["wall"] - store.skew, row["wall"] + store.skew
    rows = db.execute(
        """SELECT * FROM events WHERE node=? AND boot=? AND netns=? AND kind='pod_netns_binding'
        AND wall<=? AND until_ns>? ORDER BY wall LIMIT ?""",
        (row["node"], row["boot"], row["netns"], hi, lo, MAX_OVERLAP + 1),
    ).fetchall()
    if not rows:
        return None
    claims = {(b["run_id"], json.loads(b["raw"])["pod_uid"]) for b in rows}
    result = {
        "level": "unknown",
        "endpoint": "socket_netns",
        "evidence_ids": [b["event_id"] for b in rows[:MAX_OVERLAP]],
    }
    if len(rows) > MAX_OVERLAP:
        return dict(result, level="ambiguous", reason="identity_lookup_truncated")
    if len(claims) > 1:
        return dict(result, level="ambiguous", reason="conflicting_netns_bindings")
    claim, uid = claims.pop()
    if claim != run:
        return dict(result, reason="socket_bound_to_another_pod")
    if not any(b["wall"] <= lo and hi < b["until_ns"] for b in rows):
        return dict(result, reason="binding_clock_boundary")
    pods = db.execute(
        """SELECT * FROM pods WHERE uid=? AND node=? AND seen<=? AND until_ns>?
        AND action<>'DELETED' LIMIT ?""",
        (uid, row["node"], hi, lo, MAX_OVERLAP + 1),
    ).fetchall()
    pod_level = assess(db, store, pods, row, run, "socket_netns")
    if not pod_level:
        return dict(result, reason="pod_history_missing")
    result.update(pod_level)
    return result


def attribute(db, store, row, run):
    declared = {
        "task_probe": ("task_reported", "authenticated_task_adapter"),
        "pod_netns_binding": ("binding_record", "cri_sandbox_inspection"),
        "lab_fault_observation": ("experiment_record", "scoped_lab_qdisc_readout"),
    }
    if row["kind"] in declared:
        raw = json.loads(row["raw"])
        if db.execute(
            "SELECT 1 FROM pod_labels WHERE run_id=? AND uid<>? LIMIT 1", (run, raw["pod_uid"])
        ).fetchone():
            return {"level": "ambiguous", "reason": "run_id_reused", "pod_uid": raw["pod_uid"]}
        if db.execute(
            "SELECT 1 FROM pod_labels WHERE uid=? AND run_id<>? AND first_ns<=? LIMIT 1",
            (raw["pod_uid"], run, row["wall"] + store.skew),
        ).fetchone():
            return {"level": "ambiguous", "reason": "run_label_changed", "pod_uid": raw["pod_uid"]}
        level, reason = declared[row["kind"]]
        return {"level": level, "reason": reason, "pod_uid": raw["pod_uid"]}
    binding = socket_binding(db, store, row, run)
    if binding:
        return binding
    endpoints = ["src", "dst"] if row["kind"] == "packet_observation" else ["src"]
    matches = []
    for side in endpoints:
        pods = db.execute(
            """SELECT p.* FROM pod_ips i JOIN pods p ON p.id=i.id WHERE i.node=? AND i.ip=?
            AND p.seen<=? AND p.until_ns>? AND p.action<>'DELETED' LIMIT ?""",
            (row["node"], row[side], row["wall"] + store.skew, row["wall"] - store.skew, MAX_OVERLAP + 1),
        ).fetchall()
        result = assess(db, store, pods, row, run, side)
        if result:
            matches.append(result)
    return next((m for m in matches if m["level"] == "ip_time_candidate"), matches[0] if matches else None)


def ordered(rows):
    # 分组内保留启动时钟顺序，跨组以可用 UTC 归并，不宣称节点间严格排序。
    groups = defaultdict(list)
    for r in rows:
        key = (r["node"], r["boot"]) if r["boot"] and r["boot_ns"] is not None else (None, r["event_id"])
        groups[key].append(r)
    for group in groups.values():
        group.sort(key=lambda r: (r["boot_ns"] or 0, r["wall"], r["event_id"]))
    return heapq.merge(*groups.values(), key=lambda r: (r["wall"], r["event_id"]))


def quality_samples(db, scopes, begin, end, limit):
    samples = []
    for node in sorted(scopes):
        # 采集器汇总是节点/启动实例的累计样本，绝不按任务分摊。
        hits = db.execute(
            """SELECT * FROM events WHERE kind='collector_quality' AND node=? AND
            ((wall>=? AND wall<?) OR (until_ns>? AND since_ns<?))
            ORDER BY wall DESC LIMIT ?""",
            (node, begin, end, begin, end, limit - len(samples) + 1),
        ).fetchall()
        for row in hits:
            raw = json.loads(row["raw"])
            sample = {
                "event_id": row["event_id"],
                "source": raw["source"],
                "node": node,
                "boot_id": row["boot"],
                "timestamp": raw["timestamp"],
                "scope": "node_boot",
                "stats": raw["stats"],
            }
            if row["since_ns"] is not None:
                session = raw["stats"]["collector"]
                sample["interval"] = {"start": session["started_at"], "end": session["ended_at"]}
            samples.append(sample)
        if len(samples) > limit:
            return samples[:limit], True
    return samples, False


def collector_coverage(db, scopes, samples, begin, end, skew, clipped):
    # 心跳是一个时点。只有探针实际挂载到摘钩之间的区间才能覆盖查询窗口。
    sessions = defaultdict(list)
    for sample in samples:
        key = (sample["node"], sample["boot_id"])
        scopes[sample["node"]].add(sample["boot_id"])
        if "interval" in sample:
            bounds = sample["interval"]
            sessions[key].append((max(begin, instant(bounds["start"])), min(end, instant(bounds["end"]))))
    result = []
    for node, boots in sorted(scopes.items()):
        for boot in sorted(boots or {""}):
            cursor, gaps = begin, []
            for a, b in sorted(sessions[node, boot]):
                if a >= b or b <= cursor:
                    continue
                if a > cursor:
                    gaps.append((cursor, a))
                cursor = b
            if cursor < end:
                gaps.append((cursor, end))
            covered = end - begin - sum(b - a for a, b in gaps)
            inconsistent = db.execute("SELECT 1 FROM clocks WHERE node=? AND boot=? AND high-low>?",
                                      (node, boot, 2 * skew)).fetchone() is not None
            status = "unknown"
            if covered and not inconsistent:
                status = "partial" if gaps or clipped else "complete"
            result.append({"node": node, "boot_id": boot or None, "status": status, "covered_ns": covered,
                           "gaps": [{"start": utc(a), "end": utc(b)} for a, b in gaps[:16]],
                           "clock_disagreement": inconsistent, "truncated": clipped or len(gaps) > 16})
    return result


def sampled_paths(db, anchors, begin, end, skew, limit):
    used, paths = set(), []
    points_budget = limit
    for row in anchors:
        sig = row["signature"]
        if not sig or row["event_id"] in used:
            continue
        if points_budget <= 0:
            return paths, True
        # 同一序号可能重传，跨接口 offload 也可改变分段；这里只列候选观测点。
        tolerance = max(1_000_000, 2 * skew)
        cap = min(points_budget, MAX_PATH_POINTS)
        rows = db.execute(
            """SELECT * FROM events WHERE signature=? AND wall>=? AND wall<? ORDER BY wall,event_id LIMIT ?""",
            (sig, max(begin, row["wall"] - tolerance), min(end, row["wall"] + tolerance + 1), cap + 1),
        ).fetchall()
        points = []
        for other in rows[:cap]:
            raw = json.loads(other["raw"])
            points.append(
                {
                    key: raw[key]
                    for key in (
                        "event_id",
                        "node",
                        "boot_id",
                        "timestamp",
                        "source",
                        "ifindex",
                        "ifname",
                        "interface_netns",
                        "direction",
                        "packet_len",
                        "gso_segs",
                    )
                    if key in raw
                }
            )
            used.add(other["event_id"])
        paths.append(
            {
                "anchor_id": row["event_id"],
                "confidence": "candidate",
                "points": points,
                "match": "directed_tcp_tuple_seq_ack_flags_data_length",
                "tolerance_ns": tolerance,
                "truncated": len(rows) > cap,
            }
        )
        points_budget -= len(points)
        if len(rows) > cap:
            return paths, True
    return paths, False


def read_view(db, store, run, view, begin, end, limit):
    from .diagnosis import connections, diagnose

    pods, truncated = read_pods(db, run, begin, end, store.skew)
    rows, clipped = event_inputs(db, run, pods, begin, end, store.skew, limit)
    truncated |= clipped
    assigned, unassigned, anchors = [], [], []
    mappings = []
    counts = Counter()
    nodes = {p["node"] for p in pods if p["node"]}
    boots = defaultdict(set)
    for row in ordered(rows):
        match = attribute(db, store, row, run)
        if not match:
            continue
        if len(assigned) + len(unassigned) >= limit:
            truncated = True
            break
        item = {"event_id": row["event_id"], "raw": json.loads(row["raw"]), "attribution": match}
        counts[match["level"]] += 1
        truncated |= match.get("reason") == "identity_lookup_truncated"
        if match["level"] in ("unknown", "ambiguous"):
            unassigned.append(item)
            continue
        nodes.add(row["node"])
        if row["boot"]:
            boots[row["node"]].add(row["boot"])
        assigned.append(item)
        if row["kind"] == "conntrack_observation":
            mappings.append((row, match["pod_uid"]))
        if row["signature"]:
            anchors.append(row)
    result = {"run_id": run, "truncated": truncated}
    if view == "timeline":
        snapshots = []
        for p in reversed(pods[:limit]):
            raw = json.loads(p["raw"])
            snapshots.append(
                dict(
                    raw,
                    source="kubernetes/watch",
                    valid_from=utc(p["seen"]),
                    valid_until=utc(p["until_ns"]) if p["until_ns"] != FOREVER else None,
                )
            )
        return dict(
            result,
            events=assigned,
            unassigned=unassigned,
            pods=snapshots,
            truncated=truncated or len(pods) > limit,
        )
    if view in ("diagnosis", "connections"):
        paths, clipped = sampled_paths(db, anchors, begin, end, store.skew, limit)
        translations, nat_clipped = nat_paths(
            db, mappings, lambda r: attribute(db, store, r, run), begin, end, store.skew, limit
        )
        result.update(connections=connections(assigned), sampled_paths=paths, nat_paths=translations,
                      truncated=truncated or clipped or nat_clipped)
    if view == "connections":
        return result

    namespaces = sorted({p["namespace"] for p in pods})
    coverage = [watch_coverage(db, ns, begin, end, store.ttl) for ns in namespaces[:16]]
    q, clipped = quality_samples(db, sorted(nodes)[:32], begin, end, min(32, limit))
    scopes = {node: boots[node] for node in sorted(nodes)[:32]}
    node_coverage = collector_coverage(db, scopes, q, begin, end, store.skew, clipped)
    result["truncated"] |= (
        clipped or len(nodes) > 32 or len(namespaces) > 16
        or any(c["truncated"] for c in coverage + node_coverage)
    )
    quality = {
        "identity_counts": dict(counts),
        "metadata_coverage": coverage,
        "collector_samples": q,
        "collector_coverage": node_coverage,
        "clock_uncertainty_ns": store.skew,
        "watch_ttl_ns": store.ttl,
        "truncated": result["truncated"],
        "unassigned": [{"event_id": r["event_id"], "reason": r["attribution"]["reason"]} for r in unassigned],
    }
    result["quality"] = quality
    if view == "diagnosis":
        result.update(diagnose(assigned, quality, result["nat_paths"]))
    return result
