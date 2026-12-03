"""用瞬时 Conntrack 快照和 TCP 报文头为地址转换提供有界的候选证据。"""

from collections import defaultdict
import json

from .store import NS, network_tuple, utc


def reverse(t):
    return t[1], t[0], t[3], t[2]


def packet_points(db, t, lo, hi, cap):
    return db.execute(
        """SELECT * FROM events WHERE kind='packet_observation' AND src=? AND dst=?
        AND json_extract(raw,'$.src_port')=? AND json_extract(raw,'$.dst_port')=?
        AND wall>=? AND wall<? ORDER BY wall,event_id LIMIT ?""",
        (*t, lo, hi, cap + 1),
    ).fetchall()


def correlate(db, anchor, pod_uid, identify, begin, end, skew, cap):
    raw = json.loads(anchor["raw"])
    original, reply = network_tuple(raw["original"]), network_tuple(raw["reply"])
    post = reverse(reply)
    changes_source = (original[0], original[2]) != (post[0], post[2])
    changes_destination = (original[1], original[3]) != (post[1], post[3])
    translation = (
        "dnat_and_snat"
        if changes_source and changes_destination
        else ("dnat" if changes_destination else "snat")
    )
    radius = 5 * NS + skew
    tolerance = max(1_000_000, 2 * skew)
    lo, hi = max(begin, anchor["wall"] - radius), min(end, anchor["wall"] + radius + 1)
    result = {
        "snapshot_id": anchor["event_id"],
        "node": anchor["node"],
        "boot_id": anchor["boot"],
        "translation": translation,
        "observer_netns": raw["observer_netns"],
        "original": raw["original"],
        "reply": raw["reply"],
        "window": {"start": utc(lo), "end": utc(hi)},
        "pair_tolerance_ns": tolerance,
        "status": "incomplete",
        "reasons": [],
        "matches": [],
        "points": {},
        "truncated": False,
    }
    # 同个观察命名空间先后出现不同映射时，无从用单次 GET 恢复某个报文的转换代际。
    competing = db.execute(
        """SELECT raw FROM events WHERE kind='conntrack_observation' AND node=? AND boot=? AND src=? AND dst=?
        AND json_extract(raw,'$.src_port')=? AND json_extract(raw,'$.dst_port')=?
        AND json_extract(raw,'$.observer_netns')=? AND wall>=? AND wall<? ORDER BY wall LIMIT 17""",
        (anchor["node"], anchor["boot"], *original, raw["observer_netns"], lo, hi),
    ).fetchall()
    reasons = set()
    if len(competing) > 16:
        result["truncated"] = True
    if any(network_tuple(json.loads(c["raw"])["reply"]) != reply for c in competing):
        reasons.add("competing_conntrack_mappings")

    clocks = {}

    def reliable(row):
        scope = row["node"], row["boot"]
        if scope not in clocks:
            clocks[scope] = not db.execute(
                "SELECT 1 FROM clocks WHERE node=? AND boot=? AND high-low>?", (*scope, 2 * skew)
            ).fetchone()
        return clocks[scope]

    for direction, virtual, backend in (
        ("forward", original, reverse(reply)),
        ("reverse", reverse(original), reply),
    ):
        legs = []
        syn_sequences = set()
        for side, t in (("original", virtual), ("translated", backend)):
            groups = defaultdict(list)
            points = packet_points(db, t, lo, hi, cap)
            result["truncated"] |= len(points) > cap
            for point in points[:cap]:
                if side == "original" and (point["node"], point["boot"]) != (
                    anchor["node"],
                    anchor["boot"],
                ):
                    continue
                if point["node"] == anchor["node"] and point["boot"] != anchor["boot"]:
                    continue
                if side == "original":
                    match = identify(point)
                    if (
                        not match
                        or match.get("pod_uid") != pod_uid
                        or match["level"] != "ip_time_candidate"
                    ):
                        reasons.add("original_endpoint_identity_unresolved")
                        continue
                if not reliable(point) or not reliable(anchor):
                    reasons.add("node_clock_disagreement")
                    continue
                p = json.loads(point["raw"])
                if "tcp_data_len" not in p:
                    continue
                flags = tuple(sorted(set(p["tcp_flags"])))
                if "SYN" in flags and "ACK" not in flags:
                    syn_sequences.add(p["seq"])
                key = (p["seq"], p["ack"], flags, p["tcp_data_len"])
                groups[key].append(point)
                result["points"][point["event_id"]] = {
                    k: p[k]
                    for k in (
                        "node",
                        "boot_id",
                        "ifindex",
                        "ifname",
                        "interface_netns",
                        "direction",
                        "timestamp",
                    )
                    if k in p
                }
            legs.append(groups)
        if len(syn_sequences) > 1:
            reasons.add("tuple_reuse_or_multiple_handshakes")
        for key in sorted(legs[0].keys() & legs[1].keys()):
            a, b = legs[0][key], legs[1][key]
            pairs = [(x, y) for x in a for y in b if abs(x["wall"] - y["wall"]) <= tolerance]
            if not pairs:
                continue
            pair_ids = [sorted({pair[i]["event_id"] for pair in pairs}) for i in (0, 1)]
            for ids in pair_ids:
                sites = [
                    tuple(
                        result["points"][eid].get(k)
                        for k in ("node", "boot_id", "interface_netns", "ifindex", "direction")
                    )
                    for eid in ids
                ]
                if len(sites) != len(set(sites)):
                    reasons.add("retransmission_or_repeated_sighting")
            result["matches"].append(
                {
                    "direction": direction,
                    "seq": key[0],
                    "ack": key[1],
                    "tcp_flags": key[2],
                    "tcp_data_len": key[3],
                    "original_side_ids": pair_ids[0],
                    "translated_side_ids": pair_ids[1],
                }
            )
    if not result["matches"]:
        reasons.add("missing_matching_packet_pair")
    if result["truncated"]:
        reasons.add("observation_limit")
    if reasons - {"missing_matching_packet_pair"}:
        result["status"] = "ambiguous"
    elif result["matches"]:
        result["status"] = "candidate"
    result["reasons"] = sorted(reasons)
    return result


def nat_paths(db, anchors, identify, begin, end, skew, limit):
    anchors = [(a, uid) for a, uid in anchors if json.loads(a["raw"])["translated"]]
    # 四个方向共享读取预算，最多返回八份快照；按事件 ID 引用，不合并为 socket 身份。
    count = min(len(anchors), 8, max(1, limit // 4))
    per_leg = min(32, max(1, limit // (4 * max(count, 1))))
    paths = [correlate(db, a, uid, identify, begin, end, skew, per_leg) for a, uid in anchors[:count]]
    return paths, len(anchors) > count or any(p["truncated"] for p in paths)
