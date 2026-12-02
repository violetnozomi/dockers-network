#!/usr/bin/env python3
"""Observe natural kindnet address reuse using short, bounded Jobs on the dedicated worker."""

import argparse
import ipaddress
import json
from pathlib import Path
import uuid

from cluster_lab import (
    install_signal_handler,
    IMAGE,
    Lab,
    container_security,
    pod_security,
    run,
)
from task import Client, execute, view


def free_before(lab, desired):
    node = lab.name + "-worker"
    config = json.loads(
        run(["docker", "exec", node, "cat", "/etc/cni/net.d/10-kindnet.conflist"])
    )
    ipam = next(
        (
            p["ipam"]
            for p in config["plugins"]
            if p.get("ipam", {}).get("type") == "host-local"
        ),
        {},
    )
    if config["name"] != "kindnet" or ipam.get("dataDir") != "/run/cni-ipam-state":
        raise RuntimeError(
            "this allocator observation requires kindnet with host-local IPAM"
        )
    net = ipaddress.ip_network(ipam["ranges"][0][0]["subnet"])
    if net.version != 4 or not 24 <= net.prefixlen <= 28 or desired not in net:
        raise RuntimeError("expected an isolated /24 to /28 IPv4 range")
    directory = "/run/cni-ipam-state/kindnet/"
    last = ipaddress.ip_address(
        run(["docker", "exec", node, "cat", directory + "last_reserved_ip.0"]).strip()
    )
    used = set(run(["docker", "exec", node, "ls", "-1", directory]).splitlines())
    if str(desired) in used:
        raise RuntimeError("original Pod address is still occupied")
    addresses = list(net.hosts())[1:]  # 默认 host-local 网关占第一个可用地址。
    index = addresses.index(last)
    ring = addresses[index + 1 :] + addresses[: index + 1]
    return sum(str(a) not in used for a in ring[: ring.index(desired)])


def burn(lab, ns, count):
    spec = {
        "restartPolicy": "Never",
        "nodeName": lab.name + "-worker",
        "automountServiceAccountToken": False,
        "securityContext": pod_security(),
        "containers": [
            {
                "name": "release",
                "image": IMAGE,
                "imagePullPolicy": "IfNotPresent",
                "command": ["python3", "--version"],
                "securityContext": container_security(),
                "resources": {
                    "requests": {"cpu": "5m", "memory": "12Mi"},
                    "limits": {"cpu": "100m", "memory": "48Mi"},
                },
            }
        ],
    }
    job = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"generateName": "consume-"},
        "spec": {
            "parallelism": min(count, 8),
            "completions": count,
            "backoffLimit": 0,
            "activeDeadlineSeconds": 300,
            "template": {"spec": spec},
        },
    }
    obj = lab.create(job, ns)
    name = obj["metadata"]["name"]
    lab.kubectl(
        "-n",
        ns,
        "wait",
        "--for=condition=complete",
        "job/" + name,
        "--timeout=305s",
        timeout=310,
    )
    # 先删除这一批已完成的容器，下一次从宿主只读地重新核对可用地址。
    lab.kubectl(
        "-n",
        ns,
        "delete",
        "job",
        name,
        "--cascade=foreground",
        "--wait=true",
        timeout=75,
    )


def exercise(lab, reader, writer):
    first = execute(lab, reader, writer, "refused", "pod", "same", "ip-reuse", True)
    desired = ipaddress.ip_address(first["pod_ip"])
    ns = "sandbox-net-ipam-" + uuid.uuid4().hex[:10]
    created = lab.create(
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {
                    "sandbox-net/lab": lab.name,
                    "pod-security.kubernetes.io/enforce": "restricted",
                },
            },
        }
    )
    uid = created["metadata"]["uid"]
    count = 0
    try:
        while True:
            remaining = free_before(lab, desired)
            if not remaining:
                break
            batch = min(remaining, 96)
            if count + batch > 260:
                raise RuntimeError(
                    "external allocations interrupted this controlled rotation"
                )
            burn(lab, ns, batch)
            count += batch
        second = execute(lab, reader, writer, "tcp", "pod", "same", "ip-reuse", True)
        if second["pod_ip"] != str(desired) or second["pod_uid"] == first["pod_uid"]:
            raise RuntimeError("expected distinct Pod UIDs at one address")
        past = view(reader, first["run_id"], "timeline", first["start"], first["end"])
        original_ids = {e["event_id"] for e in first["events"]}
        if {
            e["event_id"]
            for e in past["events"]
            if e["raw"]["event_type"] == "task_probe"
        } != original_ids:
            raise RuntimeError("original task history changed after IP reuse")
        if not original_ids.isdisjoint(
            e["event_id"] for e in second["timeline"]["events"]
        ):
            raise RuntimeError("new UID inherited original probe evidence")
        return {
            "cluster": lab.name,
            "namespace": lab.ns,
            "same_pod_name": first["pod_name"],
            "pod_ip": str(desired),
            "allocator": "kindnet/host-local",
            "short_lived_completed_pods": count,
            "runs": [
                {
                    k: r[k]
                    for k in ("run_id", "pod_uid", "mode", "events", "pod_history")
                }
                for r in (first, second)
            ],
        }
    finally:
        body = {
            "kind": "DeleteOptions",
            "apiVersion": "v1",
            "preconditions": {"uid": uid},
        }
        lab.kubectl(
            "delete",
            "--raw",
            "/api/v1/namespaces/" + ns,
            "-f",
            "-",
            data=json.dumps(body),
        )
        lab.kubectl(
            "wait", "--for=delete", "namespace/" + ns, "--timeout=60s", timeout=65
        )


if __name__ == "__main__":
    install_signal_handler()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    lab = Lab(parser.parse_args().state)
    lab.verify()
    with lab.evidence_url() as url:
        reader = Client(
            url, (lab.state / "reader.token").read_text(), str(lab.state / "ca.crt")
        )
        writer = Client(
            url, (lab.state / "writer.token").read_text(), str(lab.state / "ca.crt")
        )
        try:
            print(json.dumps(exercise(lab, reader, writer), indent=2))
        finally:
            reader.close()
            writer.close()
