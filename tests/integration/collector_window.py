"""在实验节点结束当前采集会话，以同一次最终统计验证完整和部分窗口。"""

import argparse
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from cluster_lab import Lab, SYSTEM
from task import Client, view
from controlplane.store import instant, utc


def measure(lab, run_id):
    lab.verify()
    record = json.loads((lab.state / "runs" / (run_id + ".json")).read_text())
    node = lab.name + "-worker"
    if (
        record["node"] != node
        or lab.obj("get", "node", node)["metadata"]["labels"].get("sandbox-net/observe") != "true"
    ):
        raise ValueError("choose a task on the owned resident collector node")
    bounds = record["start"], record["end"]
    with lab.evidence_url() as url:
        reader = Client(url, (lab.state / "reader.token").read_text(), str(lab.state / "ca.crt"))
        try:
            before = view(reader, run_id, "quality", *bounds)
            lab.kubectl("label", "node", node, "sandbox-net/observe-")
            try:
                deadline = time.monotonic() + 30
                while True:
                    full = view(reader, run_id, "quality", *bounds)
                    sessions = [s for s in full["quality"]["collector_samples"] if "interval" in s]
                    if sessions:
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("resident collector did not deliver final counters")
                    time.sleep(0.2)
                if not all(c["status"] == "complete" for c in full["quality"]["collector_coverage"]):
                    raise RuntimeError("final session did not cover the test window")
                mid = (instant(bounds[0]) + instant(bounds[1])) // 2
                # 扩展同一任务的查询窗口到实际挂载前两秒，保证可验证的前缀空白。
                early = utc(instant(sessions[0]["interval"]["start"]) - 2_000_000_000)
                partial = view(reader, run_id, "diagnosis", early, utc(mid))
                if "collector_window_incomplete" not in partial["missing_evidence"] or not any(
                    c["status"] == "partial" and c["gaps"]
                    for c in partial["quality"]["collector_coverage"]
                ):
                    raise RuntimeError("partial final counters misrepresented as complete")
                # 仅读本次私有 PVC 的汇总计数，不导出宿主其他连接或凭据。
                sql = """import json,sqlite3,sys
db=sqlite3.connect('file:/data/evidence.sqlite?mode=ro',uri=True)
q="SELECT count(*) FROM events WHERE kind IN ('tcp_state_change','tcp_retransmit') AND ? IN (json_extract(raw,'$.src_port'),json_extract(raw,'$.dst_port'))"
print(json.dumps({p:db.execute(q,(int(p),)).fetchone()[0] for p in sys.argv[1:]}))
"""
                selected = lab.meta["tcp_ports"].split(",")
                counts = json.loads(lab.kubectl("-n", SYSTEM, "exec", "deployment/evidence", "--",
                                                "python3", "-c", sql, *selected, "8443"))
                if counts["8443"] != 0:
                    raise RuntimeError("resident evidence traffic was recursively ingested")
                return {
                    "run_id": run_id,
                    "resident_tcp_counts": counts,
                    "before_stop": before,
                    "after_stop": full,
                    "extended_window": partial["window"],
                    "extended_coverage": partial["quality"]["collector_coverage"],
                    "missing_evidence": partial["missing_evidence"],
                }
            finally:
                lab.kubectl("label", "node", node, "sandbox-net/observe=true")
                lab.kubectl(
                    "-n",
                    SYSTEM,
                    "rollout",
                    "status",
                    "daemonset/node-collector",
                    "--timeout=90s",
                    timeout=100,
                )
        finally:
            reader.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--run-id", required=True)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    with args.output.open("x") as output:
        json.dump(measure(Lab(args.state), args.run_id), output, indent=2)
        output.write("\n")
