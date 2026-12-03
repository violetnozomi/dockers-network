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
    SYSTEM,
    Lab,
    container_security,
    install_signal_handler,
    pod_security,
)
from task_probe import CLOSED_PORT, OPEN_PORT, MODES, TARGETS
from task_fault import handshake_loss

sys.path.insert(0, str(ROOT))
from controlplane.client import Client, RequestError
from task_observe import inspect_binding, observation


def utc():
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def manifest(lab, name, run_id, mode, target, placement, sync, port=None):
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
    if port is not None:
        command.extend(["--port", str(port)])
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


def get_binding(lab, name, uid, run_id, node, fault, observe=None):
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
    with (observe or contextlib.nullcontext()) as session, experiment as receipt:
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
            ), receipt, session
        return None, receipt, session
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
    params = {k: v for k, v in (("start", start), ("end", end), ("limit", 200)) if v is not None}
    query = urllib.parse.urlencode(params)
    return client.request("GET", f"/v1/tasks/{run_id}/{kind}?{query}")


def execute(lab, reader, writer, mode, target, placement, slot=None, bind=False, port=None, observe_seconds=None):
    if port is not None and (target != "service" or port != lab.meta.get("service_port")
                             or mode not in ("http", "tcp")):
        raise ValueError("--port requires the configured extra fixture Service port and an HTTP or TCP task")
    if observe_seconds is not None:
        if mode == "dns" or not 1 <= observe_seconds <= 20:
            raise ValueError("integrated TCP observation requires 1..20 seconds")
        bind = True
    if mode == "timeout":
        target, bind = "pod", True
    run_id = "run-" + uuid.uuid4().hex
    name = "probe-" + (slot or run_id[-12:])
    start = utc()
    pod = lab.create(manifest(lab, name, run_id, mode, target, placement, bind, port), lab.ns)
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
        observe = None
        if observe_seconds:
            if target == "service":
                ip = lab.obj("-n", lab.ns, "get", "service", "sandbox-target")["spec"]["clusterIP"]
            else:
                ip = lab.obj("-n", lab.ns, "get", "pod", "sandbox-target")["status"]["podIP"]
            observed_port = port or (CLOSED_PORT if mode == "refused" else OPEN_PORT)
            dest = f"[{ip}]:{observed_port}" if ":" in ip else f"{ip}:{observed_port}"
            observe = observation(lab, run_id, uid, dest, observe_seconds, writer)
        binding, fault, session = (
            get_binding(lab, name, uid, run_id, node, mode == "timeout", observe)
            if bind
            else (None, None, None)
        )
        if session:
            record["live_observation"] = session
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
    parser.add_argument("action", choices=("run", "query", "collector", "observe", "demo"))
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
    parser.add_argument("--start", help="UTC history window start")
    parser.add_argument("--end", help="UTC history window end")
    parser.add_argument("--port", type=int, help="extra fixture Service port for an HTTP/TCP task")
    parser.add_argument("--seconds", type=int, help="live session duration (1..120, or 1..20 for run)")
    parser.add_argument("--endpoint", help="live observation of an exact IP:port or [IPv6]:port")
    parser.add_argument("--pod-uid", help="expected live task Pod UID")
    args = parser.parse_args()
    os.umask(0o077)
    lab = Lab(args.state)
    lab.verify()
    if args.action == "collector":
        ds = lab.obj("-n", SYSTEM, "get", "daemonset", "node-collector")
        settings = lab.obj("-n", SYSTEM, "get", "configmap", "sandbox-settings")
        print(json.dumps({"mode": "resident", "configured_tcp_ports": settings["data"]["tcp-ports"],
                          "desired": ds["status"]["desiredNumberScheduled"], "ready": ds["status"].get("numberReady", 0)}))
        return
    if args.action == "observe" and not all((args.run_id, args.pod_uid, args.endpoint, args.seconds)):
        parser.error("observe requires --run-id, --pod-uid, --endpoint and --seconds")
    with lab.evidence_url() as url:
        reader = Client(
            url,
            (lab.state / "reader.token").read_text(),
            str(lab.state / "ca.crt"),
            timeout=6,
        )
        if args.action == "query":
            if not args.run_id or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", args.run_id):
                parser.error("query requires a valid --run-id")
            if bool(args.start) != bool(args.end):
                parser.error("specify both --start and --end for a historical interval")
            start, end = args.start, args.end
            saved = lab.state / "runs" / (args.run_id + ".json")
            if not start and saved.is_file():
                record = json.loads(saved.read_text())
                start, end = record["start"], record["end"]
            print(json.dumps(view(reader, args.run_id, "diagnosis", start, end), indent=2))
            reader.close()
            return
        writer = Client(
            url,
            (lab.state / "writer.token").read_text(),
            str(lab.state / "ca.crt"),
            timeout=6,
        )
        try:
            if args.action == "observe":
                with observation(lab, args.run_id, args.pod_uid, args.endpoint, args.seconds, writer) as session:
                    print("path observer ready", file=sys.stderr, flush=True)
                print(json.dumps(session, indent=2))
                return
            cases = [(args.mode, args.target, args.placement, args.port, args.seconds)]
            if args.action == "demo":
                cases = [
                    ("tcp", "pod", "same", None, None),
                    ("http", "pod", "cross", None, None),
                    ("http", "service", "cross", None, None),
                    ("refused", "pod", "same", None, None),
                    ("dns", "service", "cross", None, None),
                    ("timeout", "pod", "same", None, None),
                ]
                if extra := lab.meta.get("service_port"):
                    cases.append(("http", "service", "same", extra, 5))
            outcomes = []
            for mode, target, placement, port, seconds in cases:
                row = execute(
                    lab, reader, writer, mode, target, placement,
                    "demo" if args.action == "demo" else None,
                    args.bind_netns or args.action == "demo", port, seconds,
                )
                if args.action == "demo" and port:
                    session = row["live_observation"]
                    raw = [item["raw"] for item in row["timeline"]["events"]]
                    if not session["events"] or not any(e["event_type"] == "tcp_state_change"
                                                       and e["dst_port"] == port for e in raw):
                        raise RuntimeError("extra Service port lacked task packet or resident TCP state evidence")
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
