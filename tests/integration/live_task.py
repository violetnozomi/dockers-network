"""在自建 kind 集群用内核查询分别核对正常截止和中断后的 TCX 链接。"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from cluster_lab import Lab, run
from task import delete_owned, gate, inspect_binding, manifest, utc, wait_phase


def verify(lab):
    lab.verify()
    node = lab.name + "-worker"
    run_id = "run-" + uuid.uuid4().hex
    name = "probe-" + run_id[-12:]
    start = utc()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        binary = Path(tmp) / "tcxlinks"
        run(
            ["go", "build", "-trimpath", "-o", str(binary), "./tests/integration/tcxlinks"],
            env=dict(os.environ, CGO_ENABLED="0"),
        )
        directory = run(
            ["docker", "exec", node, "mktemp", "-d", "/usr/local/lib/sandbox-links.XXXXXXXX"]
        ).strip()
        stack.callback(run, ["docker", "exec", node, "rm", "-r", directory])
        # 通过节点挂载命名空间写入本次私有目录，系统 /tmp 使用 noexec。
        with binary.open("rb") as src:
            subprocess.run(
                [
                    "docker",
                    "exec",
                    "-i",
                    node,
                    "sh",
                    "-ec",
                    'cat > "$1"; chmod 700 "$1"',
                    "sh",
                    directory + "/read",
                ],
                stdin=src,
                check=True,
                timeout=15,
            )
        pod = lab.create(manifest(lab, name, run_id, "http", "service", "same", True), lab.ns)
        uid = pod["metadata"]["uid"]
        with ExitStack() as pod_cleanup:
            pod_cleanup.callback(delete_owned, lab, name, uid)
            wait_phase(lab, name, uid, {"Running"})
            sandbox = inspect_binding(lab, name, uid, node)
            ns = "/proc/" + str(sandbox["sandbox_pid"]) + "/ns/net"

            def hooks():
                return json.loads(
                    run(["docker", "exec", node, "nsenter", "--net=" + ns, "--", directory + "/read"])
                )

            target = (
                lab.obj("-n", lab.ns, "get", "svc", "sandbox-target")["spec"]["clusterIP"] + ":18080"
            )
            cmd = [
                sys.executable,
                str(ROOT / "scripts/task.py"),
                "observe",
                "--state",
                str(lab.state),
                "--run-id",
                run_id,
                "--pod-uid",
                uid,
                "--endpoint",
                target,
            ]
            report = {"run_id": run_id, "pod_uid": uid, "endpoint": target, "baseline": hooks()}
            for mode in ("interrupt", "deadline"):
                with subprocess.Popen(
                    cmd + ["--seconds", "30" if mode == "interrupt" else "5"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ) as proc:
                    try:
                        if not select.select([proc.stderr], [], [], 15)[0]:
                            raise RuntimeError("operator readiness timed out")
                        first = proc.stderr.readline().strip()
                        if first != "path observer ready":
                            raise RuntimeError(first + proc.stderr.read()[-1500:])
                        during = hooks()
                        if any(len(set(during[k]) - set(report["baseline"][k])) != 1 for k in during):
                            raise RuntimeError("expected one new link on each hook")
                        if mode == "interrupt":
                            proc.send_signal(signal.SIGTERM)
                        else:
                            gate(lab, name, "start")
                        out, err = proc.communicate(timeout=20)
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                    after = hooks()
                    if after != report["baseline"] or proc.returncode != (
                        143 if mode == "interrupt" else 0
                    ):
                        raise RuntimeError(
                            f"unexpected cleanup {during} {after} rc={proc.returncode} {err}"
                        )
                    report[mode] = {"during": during, "after": after, "exit_code": proc.returncode}
                    if mode == "deadline":
                        session = json.loads(out)
                        if not session["events"] or not session["stats"]["flush_completed"]:
                            raise RuntimeError("missing real task observations")
                        report["session"] = session
            gate(lab, name, "exit")
            wait_phase(lab, name, uid, {"Succeeded"})
        attempt = subprocess.run(cmd + ["--seconds", "1"], text=True, capture_output=True, timeout=15)
        if not attempt.returncode or "expected one current Pod" not in attempt.stderr:
            raise RuntimeError("live request for deleted Pod did not report its absence")
        report["deleted_live_request"] = {
            "exit_code": attempt.returncode,
            "error": attempt.stderr.splitlines()[-1],
        }
        query = json.loads(
            run(
                [
                    sys.executable,
                    str(ROOT / "scripts/task.py"),
                    "query",
                    "--state",
                    str(lab.state),
                    "--run-id",
                    run_id,
                    "--start",
                    start,
                    "--end",
                    utc(),
                ]
            )
        )
        report["historical_packet_ids"] = [
            eid for f in query["facts"] if f["kind"] == "packet_observation" for eid in f["evidence_ids"]
        ]
        if not set(report["session"]["events"]) <= set(report["historical_packet_ids"]):
            raise RuntimeError("task-scoped packets missing from historical query")
        return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    with args.output.open("x") as out:
        json.dump(verify(Lab(args.state)), out, indent=2)
        out.write("\n")
