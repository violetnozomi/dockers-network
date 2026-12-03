"""Evidence-backed observations. A refusal and the cause of that refusal are different claims."""

from collections import defaultdict

from .store import instant


def connections(events):
    groups = {}
    for item in events:
        raw, eid = item["raw"], item["event_id"]
        if raw["event_type"] not in ("tcp_state_change", "tcp_retransmit", "task_probe"):
            continue
        if raw["event_type"] == "task_probe" and "dst_port" not in raw:
            continue
        conn = (
            raw.get("connection_id")
            if raw["event_type"] != "task_probe" and raw.get("connection_id_source") == "socket_generation"
            else None
        )
        key = (raw["node"], raw.get("boot_id"), conn, None if conn else eid)
        if key not in groups:
            groups[key] = {
                "connection_id": conn,
                "node": raw["node"],
                "boot_id": raw.get("boot_id"),
                "identity": "socket_generation" if conn else "unlinked_observation",
                "first_seen": raw["timestamp"],
                "last_seen": raw["timestamp"],
                "evidence_ids": [],
                "observations": [],
            }
        group = groups[key]
        group["evidence_ids"].append(eid)
        for field in (
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "netns_inode",
            "open_role",
            "observed_connect_ns",
        ):
            if field in raw and (raw[field] or field not in group):
                group[field] = raw[field]
        when = instant(raw["timestamp"])
        if when < instant(group["first_seen"]):
            group["first_seen"] = raw["timestamp"]
        if when >= instant(group["last_seen"]):
            group["last_seen"] = raw["timestamp"]
        if "observation" in raw:
            group["observations"].append(
                {
                    "event_id": eid,
                    "old_state": raw.get("old_state"),
                    "new_state": raw.get("new_state"),
                    "observation": raw["observation"],
                }
            )
    return list(groups.values())


# 固定规则只报告其输入实际支持的结论，检查项描述进一步区分原因所需的证据。
RULES = {
    "connection_refused": ("任务适配器记录连接请求被拒绝。", "检查对应地址、端口的监听状态和对端 RST。"),
    "dns_resolution_error": ("任务解析目标名称时报告错误。", "核对域名、解析错误和解析器响应。"),
    "route_error_reported": (
        "任务收到操作系统的不可达错误。",
        "核对该 Pod 网络命名空间的路由和对端返回的不可达信息。",
    ),
    "probe_timeout": ("任务在其截止时间内未完成请求。", "核对该操作的阶段、两端观测和截止时间。"),
    "handshake_retransmission": (
        "在握手状态观察到 TCP 重传。",
        "核对 SYN、对端监听、SYN-ACK 或 RST，以及双方路由。",
    ),
    "established_retransmission": (
        "在 ESTABLISHED 状态观察到 TCP 重传。",
        "对比双方序列号、确认号、RTT、队列丢弃和 MTU。",
    ),
    "unestablished_close": (
        "采集器记录主动连接在观察到建立之前关闭。",
        "结合任务的 connect 错误和目标端记录核对关闭原因。",
    ),
}

LOSS_KEYS = {
    "perf_lost_samples",
    "queue_drops",
    "decode_errors",
    "output_errors",
    "read_errors",
    "helper_output_failures",
    "field_read_failures",
    "identity_read_failures",
    "unconfirmed",
    "transport_drops",
    "dropped",
    "unacknowledged",
}


def counter_status(value):
    losses, unknown = False, False
    if isinstance(value, dict):
        for key, child in value.items():
            if key in LOSS_KEYS:
                losses |= type(child) is int and child > 0
                unknown |= child is None
            elif key == "collector":
                unknown |= child is None
            elif key == "flush_completed":
                unknown |= child is False
            if isinstance(child, dict):
                sub_loss, sub_unknown = counter_status(child)
                losses |= sub_loss
                unknown |= sub_unknown
    return losses, unknown


def diagnose(events, quality, nat_paths=()):
    facts, grouped, missing = [], defaultdict(list), []
    if not quality["metadata_coverage"] or any(
        c["status"] != "complete" for c in quality["metadata_coverage"]
    ):
        missing.append("metadata_window_incomplete")
    if not quality["collector_samples"]:
        missing.append("collector_quality_unavailable")
    if not quality["collector_coverage"] or any(c["status"] != "complete" for c in quality["collector_coverage"]):
        missing.append("collector_window_incomplete")
    statuses = [counter_status(s["stats"]) for s in quality["collector_samples"]]
    if any(loss for loss, _ in statuses):
        missing.append("collector_loss_observed")
    if any(unknown for _, unknown in statuses):
        missing.append("collector_counters_incomplete")
    if quality["truncated"]:
        missing.append("query_truncated")
    if quality["unassigned"]:
        missing.append("identity_unresolved")
    for status in ("incomplete", "ambiguous"):
        if any(path["status"] == status for path in nat_paths):
            missing.append("nat_path_" + status)
    if not events:
        missing.append("no_assigned_events")

    for item in events:
        raw, eid = item["raw"], item["event_id"]
        kind, identity, signal = raw["event_type"], item["attribution"]["level"], None
        observation = {
            "kind": kind,
            "sources": [raw["source"]],
            "evidence_ids": [eid],
            "timestamp": raw["timestamp"],
            "node": raw["node"],
            "identity": identity,
        }
        for key in (
            "outcome",
            "phase",
            "tcp_state",
            "old_state",
            "new_state",
            "observation",
            "observed_connect_ns",
            "dst_ip",
            "dst_port",
            "direction",
            "ifindex",
        ):
            if key in raw:
                observation[key] = raw[key]
        if kind == "conntrack_observation":
            observation.update({k: raw[k] for k in ("original", "reply", "translated", "observer_netns")})
        if kind == "lab_fault_observation":
            observation.update(
                {
                    k: raw[k]
                    for k in (
                        "ifname",
                        "netns_inode",
                        "boot_id",
                        "valid_until",
                        "target_pod_uid",
                        "filter_kind",
                        "qdisc_kind",
                        "loss_percent",
                        "drops_before",
                        "drops_after",
                        "removed",
                    )
                }
            )
        facts.append(observation)
        if kind == "task_probe":
            signal = {
                "refused": "connection_refused",
                "dns_error": "dns_resolution_error",
                "route_error": "route_error_reported",
                "timeout": "probe_timeout",
            }.get(raw["outcome"])
        elif kind == "tcp_retransmit":
            state = raw.get("tcp_state")
            if state in ("SYN_SENT", "SYN_RECV", "NEW_SYN_RECV"):
                signal = "handshake_retransmission"
            elif state == "ESTABLISHED":
                signal = "established_retransmission"
        elif (
            kind == "tcp_state_change"
            and raw.get("open_role") == "active"
            and raw.get("observation") == "closed_before_established"
        ):
            signal = "unestablished_close"
        if signal:
            confidence = "direct" if identity in ("confirmed", "task_reported") else "candidate"
            # 仅对相同证据类型和身份可靠性合并引用，避免给未确认的任务归因升级。
            grouped[signal, confidence].append(eid)

    candidates, checks = [], []
    for signal in RULES:
        for confidence in ("direct", "candidate"):
            if (signal, confidence) not in grouped:
                continue
            basis, check = RULES[signal]
            candidates.append(
                {
                    "kind": signal,
                    "confidence": confidence,
                    "basis": basis,
                    "evidence_ids": grouped[signal, confidence],
                    "check": check,
                }
            )
            if check not in checks:
                checks.append(check)
    if not candidates:
        candidates.append(
            {
                "kind": "unknown",
                "confidence": "unknown",
                "basis": "当前证据不能确定任务故障。",
                "evidence_ids": [],
            }
        )
    if any(c["kind"] == "handshake_retransmission" for c in candidates):
        missing.append("peer_handshake_or_listener_evidence")
    if any(c["kind"] == "established_retransmission" for c in candidates):
        missing.append("peer_rtt_queue_or_mtu_evidence")
    if not checks:
        checks.append("核对时间窗口、节点采集质量和目标端同一连接的记录。")
    return {
        "facts": facts,
        "candidates": candidates,
        "assessment_confidence": (
            "unknown"
            if not facts
            else "limited"
            if missing or any(c["confidence"] != "direct" for c in candidates)
            else "direct"
        ),
        "checks": checks,
        "missing_evidence": missing,
        "unverified_causes": ["policy_drop", "nat_mapping_error", "packet_loss_location"],
    }
