"""用真实 Kubernetes Watch 向临时证据服务写入路径实验的身份历史。"""

from contextlib import contextmanager
import secrets
import threading
import time
from urllib.parse import urlencode

from controlplane.client import Client
from controlplane.server import make_server
from controlplane.shipper import envelope
from controlplane.store import EvidenceStore, instant
from controlplane.watch import Inventory, Kube, PodWatch


@contextmanager
def observe_tasks(context, namespace, root):
    writer_token, reader_token = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    api = make_server(
        EvidenceStore(root / "evidence.sqlite"),
        "127.0.0.1",
        0,
        ingest_token=writer_token,
        read_token=reader_token,
    )
    url = "http://127.0.0.1:" + str(api.server_port)
    server = threading.Thread(target=api.serve_forever)
    server.start()
    stop, ready = threading.Event(), threading.Event()
    errors = []

    class ScopedKube(Kube):
        def command(self, query):
            cmd = super().command(query)
            return [cmd[0], "--context", context, *cmd[1:]]

    def watch():
        inv = Inventory(root / "inventory.sqlite")
        client = Client(url, writer_token)

        def send(path, data):
            client.request("POST", "/v1/" + path, data)
            if path == "coverage" and data["status"] == "ready":
                ready.set()

        try:
            PodWatch(namespace, ScopedKube(namespace), inv, send).run(stop)
        except Exception as err:
            errors.append(err)
        finally:
            inv.db.close()
            client.close()

    watcher = threading.Thread(target=watch)
    watcher.start()
    writer, reader = Client(url, writer_token), Client(url, reader_token)
    try:
        if not ready.wait(25):
            raise RuntimeError(
                f"scoped Pod watch did not complete its initial List: {errors}"
            )
        yield writer, reader
    finally:
        writer.close()
        reader.close()
        stop.set()
        watcher.join(28)
        api.shutdown()
        server.join()
        api.server_close()
        if watcher.is_alive() or errors:
            raise RuntimeError(f"watch shutdown: {errors}")


def check_queries(clients, report, packets, nat, delete_client):
    writer, reader = clients
    pod = report["pods"]["client"]
    run = pod["run_id"]
    for raw in [*packets, nat]:
        writer.request("POST", "/v1/events", envelope(raw))
    # 下发的探测命令与 UID 均由本实验确定，记录的是实际 socket 调用结果。
    for name, case in report["cases"].items():
        if case["source_pod"] != "client":
            continue
        writer.request(
            "POST",
            "/v1/events",
            envelope(
                {
                    "event_type": "task_probe",
                    "source": "task/path_lab",
                    "timestamp": case["observed_at"],
                    "node": pod["node"],
                    "run_id": run,
                    "pod_uid": pod["uid"],
                    "outcome": case["outcome"],
                    "src_ip": case["local"][0],
                    "src_port": case["local"][1],
                    "dst_ip": case["remote"][0],
                    "dst_port": case["remote"][1],
                    "protocol": "TCP",
                }
            ),
        )

    def get(name, **kwargs):
        return reader.request(
            "GET",
            "/v1/tasks/"
            + run
            + "/"
            + name
            + "?"
            + urlencode(dict(limit=200, **kwargs)),
        )

    bounds = dict(start=report["start"], end=report["finish"])
    # 删除是下一项实验动作。让最后一条事实与身份变动之间至少隔开服务声明的时钟误差。
    skew = get("quality", **bounds)["quality"]["clock_uncertainty_ns"]
    time.sleep(max(0, (instant(bounds["end"]) + skew - time.time_ns()) / 1e9))
    before = get("timeline", **bounds)
    before_nat = get("connections", **bounds)["nat_paths"]
    delete_client()
    deadline = time.monotonic() + 12
    while not any(
        p["uid"] == pod["uid"] and p["action"] == "DELETED"
        for p in get("timeline")["pods"]
    ):
        if time.monotonic() > deadline:
            raise RuntimeError("watch did not record Pod deletion")
        time.sleep(0.15)
    after = get("timeline", **bounds)
    ids = [r["event_id"] for r in after["events"]]
    if (
        set(ids) != {r["event_id"] for r in before["events"]}
        or nat["event_id"] not in ids
    ):
        before_ids = {r["event_id"] for r in before["events"]}
        reasons = {r["event_id"]: r["attribution"]["reason"] for r in after["unassigned"]}
        raise RuntimeError(f"history mismatch: before={len(before_ids)} after={len(ids)} "
                           f"missing={[(i, reasons.get(i)) for i in sorted(before_ids-set(ids))[:5]]} "
                           f"NAT={nat['event_id'] in before_ids}/{nat['event_id'] in ids}")
    conns = get("connections", **bounds)
    mappings = [p for p in conns["nat_paths"] if p["snapshot_id"] == nat["event_id"]]
    expected_sequences = set(report["conntrack"]["syn_sequences_before_and_after_dnat"])
    if len(mappings) != 1 or before_nat != conns["nat_paths"]:
        raise RuntimeError("DNAT candidate evidence changed after Pod deletion")
    mapping = mappings[0]
    if not any(m["direction"] == "forward" and "SYN" in m["tcp_flags"] and m["seq"] in expected_sequences
               and m["original_side_ids"] and m["translated_side_ids"] for m in mapping["matches"]):
        raise RuntimeError("task query did not link measured pre/post-translation SYN evidence")
    paths = [
        p for p in conns["sampled_paths"] if len({x["node"] for x in p["points"]}) > 1
    ]
    if not paths:
        raise RuntimeError("no two-node candidate packet path in the task query")
    diag = get("diagnosis", **bounds)
    return {
        "run_id": run,
        "pod_uid": pod["uid"],
        "window": bounds,
        "pod_deletion_observed": True,
        "same_ids_before_and_after_delete": True,
        "event_ids": ids,
        "nat_event_id": nat["event_id"],
        "nat_path": mapping,
        "multi_node_path": paths[0],
        "facts": list(dict.fromkeys(f["kind"] for f in diag["facts"])),
        "candidates": [c["kind"] for c in diag["candidates"]],
        "truncated": conns["truncated"],
    }
