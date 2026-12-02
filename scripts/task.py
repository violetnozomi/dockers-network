#!/usr/bin/env python3
"""Create a sealed test Pod, ingest its measured result, delete it and query the same UTC window."""

import argparse
import contextlib
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.parse
import uuid

from cluster_lab import (
    IMAGE,
    ROOT,
    Lab,
    container_security,
    install_signal_handler,
    pod_security,
    run,
)
from task_probe import MODES, TARGETS
from task_fault import handshake_loss

sys.path.insert(0, str(ROOT))
from controlplane.client import Client, RequestError


def utc():
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def manifest(lab, name, run_id, mode, target, placement, sync):
    refs = {
        "POD_UID": "metadata.uid",
        "POD_NAMESPACE": "metadata.namespace",
        "NODE_NAME": "spec.nodeName",
        "RUN_ID": "metadata.labels['sandbox-net/run-id']",
    }
    env = [
        {"name": key, "valueFrom": {"fieldRef": {"fieldPath": path}}}
        for key, path in refs.items()
    ]
    command = ["python3", "/app/task_probe.py", mode, "--target", target]
    if sync:
        command.append("--sync")
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "labels": {"sandbox-net/run-id": run_id}},
        "spec": {
            "restartPolicy": "Never",
            "activeDeadlineSeconds": 90,
            "terminationGracePeriodSeconds": 1,
            "automountServiceAccountToken": False,
            "securityContext": pod_security(),
            "nodeName": lab.name
            + ("-worker" if placement == "same" else "-control-plane"),
            "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "1Mi"}}],
            "containers": [
                {
                    "name": "task",
                    "image": IMAGE,
                    "imagePullPolicy": "IfNotPresent",
                    "env": env,
                    "command": command,
                    "securityContext": container_security(),
                    "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                }
            ],
        },
    }


def wait_phase(lab, name, uid, phases, seconds=50):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        pod = lab.obj("-n", lab.ns, "get", "pod", name)
        if pod["metadata"]["uid"] != uid:
            raise RuntimeError("task Pod UID changed")
        phase = pod["status"]["phase"]
        if phase in phases:
            return pod
        if phase == "Failed":
            raise RuntimeError(
                f"task Pod failed: {pod['status'].get('reason', 'see pod status')}"
            )
        time.sleep(0.3)
    raise RuntimeError("task Pod did not reach expected phase")


def delete_owned(lab, name, uid):
    path = f"/api/v1/namespaces/{lab.ns}/pods/{name}"
    body = {
        "kind": "DeleteOptions",
        "apiVersion": "v1",
        "preconditions": {"uid": uid},
        "gracePeriodSeconds": 1,
    }
    lab.kubectl("delete", "--raw", path, "-f", "-", data=json.dumps(body))
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        body = lab.kubectl(
            "-n", lab.ns, "get", "pod", name, "--ignore-not-found", "-o", "json"
        )
        if not body or json.loads(body)["metadata"]["uid"] != uid:
            return
        time.sleep(0.2)
    raise RuntimeError("owned Pod deletion timeout")


def inspect_binding(lab, name, uid, node):
    # 只读本次 kind 节点。CRI sandbox UID 与 PID、进程启动时间、netns、boot ID 在任务前后各读取一次。
    if node not in {lab.name + "-worker", lab.name + "-control-plane"}:
        raise RuntimeError("unexpected kind node")
    base = [
        "docker",
        "exec",
        node,
        "crictl",
        "--runtime-endpoint=unix:///run/containerd/containerd.sock",
    ]
    sandboxes = json.loads(
        run(
            base + ["pods", "--namespace", lab.ns, "--name", name, "-o", "json"],
            timeout=4,
        )
    )
    matched = [
        s
        for s in sandboxes["items"]
        if s["metadata"]["uid"] == uid and s["state"] == "SANDBOX_READY"
    ]
    if len(matched) != 1:
        raise RuntimeError("no unique live CRI sandbox for Pod UID")
    sid = matched[0]["id"]
    info = json.loads(run(base + ["inspectp", sid], timeout=4))
    status = info["status"]
    if (
        status["metadata"]["uid"],
        status["state"],
        status["metadata"]["namespace"],
        status["metadata"]["name"],
    ) != (uid, "SANDBOX_READY", lab.ns, name):
        raise RuntimeError("CRI sandbox identity changed")
    pid = int(info["info"]["pid"])
    if pid <= 0:
        raise RuntimeError("CRI sandbox PID unavailable")
    read_process = (
        "import json,pathlib,sys; p=pathlib.Path('/proc')/sys.argv[1]; "
        "print(json.dumps([pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(), "
        "(p/'ns/net').stat().st_ino, (p/'stat').read_text().rsplit(')',1)[1].split()[19]]))"
    )
    boot, inode, start_tick = json.loads(
        run(
            ["docker", "exec", node, "python3", "-c", read_process, str(pid)], timeout=4
        )
    )
    netns_path = next(
        (
            v["path"]
            for v in info["info"]["runtimeSpec"]["linux"]["namespaces"]
            if v["type"] == "network"
        ),
        "",
    )
    return {
        "netns_path": netns_path,
        "sandbox_id": sid,
        "sandbox_pid": pid,
        "sandbox_start_tick": start_tick,
        "boot_id": boot,
        "netns_inode": inode,
    }


def gate(lab, name, which):
    if which not in ("start", "exit"):
        raise ValueError("invalid task gate")
    lab.kubectl(
        "-n",
        lab.ns,
        "exec",
        name,
        "-c",
        "task",
        "--",
        "touch",
        "/tmp/" + which,
        timeout=5,
    )


def logs(lab, name, uid, run_id, node):
    lines = lab.kubectl(
        "-n", lab.ns, "logs", name, "-c", "task", "--limit-bytes=16384"
    ).splitlines()
    events = [json.loads(line) for line in lines]
    for i, e in enumerate(events, 1):
        if (
            e.get("pod_uid"),
            e.get("run_id"),
            e.get("node"),
            e.get("event_id"),
            e.get("event_type"),
        ) != (uid, run_id, node, f"{uid}-{i}", "task_probe"):
            raise RuntimeError("sealed task output disagrees with API identity")
    return events


def get_binding(lab, name, uid, run_id, node, fault):
    wait_phase(lab, name, uid, {"Running"})
    try:
        before = inspect_binding(lab, name, uid, node)
    except (
        RuntimeError,
        OSError,
        ValueError,
        KeyError,
        subprocess.TimeoutExpired,
    ) as error:
        before = None
        print("CRI sample unavailable: " + str(error)[:220], file=sys.stderr)
    start = utc()
    if before:
        # 实验服务按两端各 1 秒时钟误差判断，只在稳定区间内确认归属。
        time.sleep(1.25)
    if fault and not before:
        raise RuntimeError("fault requires a verified live sandbox")
    experiment = (
        handshake_loss(lab, node, before) if fault else contextlib.nullcontext(None)
    )
    with experiment as receipt:
        gate(lab, name, "start")
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            entries = logs(lab, name, uid, run_id, node)
            if entries and entries[-1]["outcome"] == "finished":
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("task probe did not finish during CRI sample")
    if before:
        time.sleep(1.25)
    end = utc()
    try:
        try:
            after = inspect_binding(lab, name, uid, node) if before else None
        except (
            RuntimeError,
            OSError,
            ValueError,
            KeyError,
            subprocess.TimeoutExpired,
        ) as error:
            print("CRI end sample unavailable: " + str(error)[:220], file=sys.stderr)
            after = None
        if before and after == before:
            binding = {k: v for k, v in before.items() if k != "netns_path"}
            return dict(
                binding,
                event_id=uid + "-netns",
                event_type="pod_netns_binding",
                source="cri/netns",
                run_id=run_id,
                pod_uid=uid,
                node=node,
                timestamp=start,
                valid_until=end,
            ), receipt
        return None, receipt
    finally:
        gate(lab, name, "exit")


def send(client, event):
    for i in range(3):
        try:
            return client.request("POST", "/v1/events", event)
        except (OSError, RequestError) as error:
            if i == 2 or isinstance(error, RequestError) and error.status < 500:
                raise
            time.sleep(0.3 * (i + 1))


def view(client, run_id, kind, start, end):
    query = urllib.parse.urlencode({"start": start, "end": end, "limit": 200})
    return client.request("GET", f"/v1/tasks/{run_id}/{kind}?{query}")


def execute(lab, reader, writer, mode, target, placement, slot=None, bind=False):
    if mode == "timeout":
        target, bind = "pod", True
    run_id = "run-" + uuid.uuid4().hex
    name = "probe-" + (slot or run_id[-12:])
    start = utc()
    pod = lab.create(manifest(lab, name, run_id, mode, target, placement, bind), lab.ns)
    uid, node = pod["metadata"]["uid"], pod["spec"]["nodeName"]
    record = {
        "run_id": run_id,
        "namespace": lab.ns,
        "pod_name": name,
        "pod_uid": uid,
        "node": node,
        "mode": mode,
        "target": target,
        "placement": placement,
        "start": start,
    }
    report_path = lab.state / "runs" / (run_id + ".json")
    report_path.parent.mkdir(exist_ok=True, mode=0o700)
    try:
        binding, fault = (
            get_binding(lab, name, uid, run_id, node, mode == "timeout")
            if bind
            else (None, None)
        )
        pod = wait_phase(lab, name, uid, {"Succeeded"})
        events = logs(lab, name, uid, run_id, node)
        if (
            len(events) != 3
            or events[0]["outcome"] != "started"
            or events[-1]["outcome"] != "finished"
        ):
            raise RuntimeError("incomplete task probe output")
        record.update(
            pod_ip=pod["status"]["podIP"],
            events=events,
            binding=binding,
            fault=fault,
            end=utc(),
        )
        if fault and (
            not fault["drops"] or any(q["kind"] != "noqueue" for q in fault["restored"])
        ):
            raise RuntimeError(
                "fault qdisc did not count drops or did not restore the original interface"
            )
        report_path.write_text(json.dumps(record, indent=2) + "\n")
        receipts = [binding] if binding else []
        if fault:
            operator = {
                "event_type": "lab_fault_observation",
                "source": "lab/tc-netem",
                "event_id": uid + "-netem",
                "pod_uid": uid,
                "run_id": run_id,
                "node": node,
                "boot_id": fault["boot_id"],
                "netns_inode": fault["netns_inode"],
                "timestamp": fault["start"],
                "valid_until": fault["end"],
                "ifname": "eth0",
                "direction": "egress",
                "protocol": "TCP",
                "dst_ip": fault["target_ip"],
                "dst_port": 18080,
                "target_pod_uid": fault["target_pod_uid"],
                "filter_kind": "flower",
                "qdisc_kind": "netem",
                "loss_percent": 100,
                "drops_before": fault["drops_before"],
                "drops_after": fault["drops"],
                "removed": True,
            }
            receipts.append(operator)
        for event in receipts + events:
            send(writer, event)
        record["before_delete"] = view(
            reader, run_id, "diagnosis", start, record["end"]
        )
    finally:
        delete_owned(lab, name, uid)
    record["after_delete"] = view(reader, run_id, "diagnosis", start, record["end"])
    record["timeline"] = view(reader, run_id, "timeline", start, record["end"])
    deadline = time.monotonic() + 12
    while True:
        history = view(reader, run_id, "timeline", start, utc())["pods"]
        if any(p["uid"] == uid and p["action"] == "DELETED" for p in history):
            record["pod_history"] = history
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(
                "Pod disappeared from API but watcher has not persisted its deletion"
            )
        time.sleep(0.2)
    ids = {
        e["event_id"]
        for e in record["timeline"]["events"]
        if e["raw"]["event_type"] == "task_probe"
    }
    if ids != {e["event_id"] for e in events}:
        raise RuntimeError(
            "post-delete timeline lost or inherited another task's probe events"
        )
    if events[1]["outcome"] == "refused":
        for stage in ("before_delete", "after_delete"):
            if not any(
                c["kind"] == "connection_refused"
                and events[1]["event_id"] in c["evidence_ids"]
                for c in record[stage]["candidates"]
            ):
                raise RuntimeError("refusal diagnosis missing direct probe evidence")
    report_path.write_text(json.dumps(record, indent=2) + "\n")
    return record


def main():
    install_signal_handler()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "query", "demo"))
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--mode", choices=MODES, default="http")
    parser.add_argument("--target", choices=tuple(TARGETS), default="service")
    parser.add_argument("--placement", choices=("same", "cross"), default="cross")
    parser.add_argument(
        "--bind-netns",
        action="store_true",
        help="verify the lifetime of the Pod's CRI network namespace",
    )
    parser.add_argument("--run-id")
    args = parser.parse_args()
    os.umask(0o077)
    lab = Lab(args.state)
    lab.verify()
    with lab.evidence_url() as url:
        reader = Client(
            url,
            (lab.state / "reader.token").read_text(),
            str(lab.state / "ca.crt"),
            timeout=6,
        )
        if args.action == "query":
            if not args.run_id or not re.fullmatch(r"run-[0-9a-f]{32}", args.run_id):
                parser.error("query requires a task --run-id from this lab")
            record = json.loads(
                (lab.state / "runs" / (args.run_id + ".json")).read_text()
            )
            print(
                json.dumps(
                    view(
                        reader, args.run_id, "diagnosis", record["start"], record["end"]
                    ),
                    indent=2,
                )
            )
            reader.close()
            return
        writer = Client(
            url,
            (lab.state / "writer.token").read_text(),
            str(lab.state / "ca.crt"),
            timeout=6,
        )
        try:
            cases = (
                [(args.mode, args.target, args.placement)]
                if args.action == "run"
                else [
                    ("tcp", "pod", "same"),
                    ("http", "pod", "cross"),
                    ("http", "service", "cross"),
                    ("refused", "pod", "same"),
                    ("dns", "service", "cross"),
                    ("timeout", "pod", "same"),
                ]
            )
            outcomes = []
            for mode, target, placement in cases:
                row = execute(
                    lab,
                    reader,
                    writer,
                    mode,
                    target,
                    placement,
                    "demo" if args.action == "demo" else None,
                    args.bind_netns or args.action == "demo",
                )
                outcome = row["events"][1]["outcome"]
                outcomes.append(
                    {
                        k: row[k]
                        for k in (
                            "run_id",
                            "pod_uid",
                            "pod_ip",
                            "node",
                            "mode",
                            "target",
                        )
                    }
                    | {
                        "outcome": outcome,
                        "bound_netns": bool(row["binding"]),
                        "after_delete": True,
                    }
                )
                if args.action == "demo" and outcome != (
                    mode if mode in ("refused", "timeout") else "success"
                ):
                    raise RuntimeError(f"unexpected measured {mode} result: {outcome}")
            print(
                json.dumps(
                    {"context": lab.ctx, "namespace": lab.ns, "runs": outcomes},
                    indent=2,
                )
            )
        finally:
            writer.close()
            reader.close()


if __name__ == "__main__":
    main()
