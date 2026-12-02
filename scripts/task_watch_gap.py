#!/usr/bin/env python3
"""Disconnect the only watcher on a dedicated kind lab, exercise a held Pod, and verify the relist."""

import argparse
import json
from pathlib import Path
import time
import uuid

from cluster_lab import install_signal_handler, Lab, SYSTEM
from task import (
    Client,
    RequestError,
    delete_owned,
    gate,
    logs,
    manifest,
    send,
    utc,
    view,
    wait_phase,
)


def until(fn, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            value = fn()
        except RequestError as error:
            if error.status != 404:
                raise
            value = None
        if value:
            return value
        time.sleep(0.25)
    raise RuntimeError("watcher experiment condition timed out")


def exercise(lab, reader, writer):
    name = "probe-watch-gap"
    old, new = ("run-" + uuid.uuid4().hex for _ in range(2))
    start = utc()
    pod = lab.create(manifest(lab, name, old, "tcp", "pod", "same", True), lab.ns)
    old_uid, node = pod["metadata"]["uid"], pod["spec"]["nodeName"]
    owned_uid = old_uid
    scaled = False
    try:
        active = wait_phase(lab, name, old_uid, {"Running"})
        old_ip = active["status"]["podIP"]
        until(
            lambda: any(
                old_ip in p["ips"]
                for p in view(reader, old, "timeline", start, utc())["pods"]
            )
        )
        lab.kubectl("-n", SYSTEM, "scale", "deploy/pod-watcher", "--replicas=0")
        scaled = True
        until(
            lambda: (
                not lab.obj("-n", SYSTEM, "get", "pods", "-l", "app=pod-watcher")[
                    "items"
                ]
            )
        )
        offline = utc()
        gate(lab, name, "start")
        until(
            lambda: any(
                e["outcome"] == "finished" for e in logs(lab, name, old_uid, old, node)
            ),
            seconds=10,
        )
        gate(lab, name, "exit")
        wait_phase(lab, name, old_uid, {"Succeeded"})
        events = logs(lab, name, old_uid, old, node)
        for event in events:
            send(writer, event)
        delete_owned(lab, name, old_uid)
        owned_uid = None
        replacement = lab.create(
            manifest(lab, name, new, "dns", "service", "same", True), lab.ns
        )
        new_uid = owned_uid = replacement["metadata"]["uid"]
        lab.kubectl("-n", SYSTEM, "scale", "deploy/pod-watcher", "--replicas=1")
        lab.kubectl(
            "-n",
            SYSTEM,
            "rollout",
            "status",
            "deploy/pod-watcher",
            "--timeout=60s",
            timeout=65,
        )
        scaled = False
        old_view = view(reader, old, "timeline", start, utc())
        new_view = view(reader, new, "timeline", start, utc())
        if not any(
            p["uid"] == old_uid and p["action"] == "DELETED" for p in old_view["pods"]
        ):
            raise RuntimeError("relist did not close formerly active UID")
        if not any(
            p["uid"] == new_uid and p["action"] == "SYNC" for p in new_view["pods"]
        ):
            raise RuntimeError("relist did not discover replacement UID")
        uncertain = [
            e
            for e in old_view["unassigned"]
            if e["attribution"]["reason"] == "metadata_gap"
        ]
        if not uncertain or any(
            e["raw"]["event_type"] == "tcp_state_change" for e in old_view["events"]
        ):
            raise RuntimeError(
                "expected actual kernel observations held out during metadata outage"
            )
        return {
            "cluster": lab.name,
            "namespace": lab.ns,
            "name": name,
            "old_uid": old_uid,
            "new_uid": new_uid,
            "old_run": old,
            "new_run": new,
            "old_ip": old_ip,
            "stop_completed": offline,
            "old_pods": old_view["pods"],
            "new_pods": new_view["pods"],
            "task_probe": events,
            "unassigned": uncertain,
            "quality": view(reader, old, "quality", start, utc()),
        }
    finally:
        if scaled:
            lab.kubectl("-n", SYSTEM, "scale", "deploy/pod-watcher", "--replicas=1")
        if owned_uid:
            delete_owned(lab, name, owned_uid)


if __name__ == "__main__":
    install_signal_handler()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    lab = Lab(args.state)
    lab.verify()
    with lab.evidence_url() as url:
        reader = Client(
            url, (lab.state / "reader.token").read_text(), str(lab.state / "ca.crt")
        )
        writer = Client(
            url, (lab.state / "writer.token").read_text(), str(lab.state / "ca.crt")
        )
        try:
            result = exercise(lab, reader, writer)
            print(json.dumps(result, indent=2))
        finally:
            reader.close()
            writer.close()
