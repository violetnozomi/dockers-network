"""在显式指定的本地两节点 kind 实验集群验证两处 TC 观测、受控故障和 Service DNAT。"""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import io
from pathlib import Path
import random
import signal
import re
import subprocess
import tempfile
import time
import uuid
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from controlplane.nat import parse_conntrack
from path_evidence import observe_tasks, check_queries

PORT = 18180
IMAGE = "docker.io/library/python:3.12-slim"
IMAGE_ID = "sha256:25c5b8011a3425a140bf5fa73be0feabd3c0d5b323eecb19dc02437a368ae075"
SERVER = """import socketserver, pathlib
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.recv(16): self.request.sendall(b'OK')
with socketserver.ThreadingTCPServer(('0.0.0.0',18180),Echo) as server:
    pathlib.Path('/tmp/serving').touch()
    server.serve_forever()"""
CLIENT = """import json,socket,sys,time
host,port,sport=sys.argv[1:]
with socket.socket() as s:
    s.settimeout(2.4)
    s.bind(('',int(sport)))
    try:
        s.connect((host,int(port)))
        s.sendall(b'test')
        result='success' if s.recv(2)==b'OK' else 'bad_response'
    except TimeoutError: result='timeout'
    except ConnectionRefusedError: result='refused'
    print(json.dumps({'outcome':result,'local':s.getsockname(),'remote':[host,int(port)]}))
"""


def run(*args, payload=None, timeout=35):
    p = subprocess.run(
        list(map(str, args)),
        input=payload,
        capture_output=True,
        timeout=timeout,
        text=True,
    )
    if p.returncode:
        raise RuntimeError(f"{args[:6]}: {p.stderr[-1500:]} {p.stdout[-350:]}")
    return p.stdout


def snapshot_on_node(node, original):
    # 此 kind 节点提供 Python 和 conntrack-tools。将与运行环境相同的查询入口放入临时 zipapp。
    root = Path(__file__).resolve().parents[2]
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as archive:
        archive.writestr("controlplane/__init__.py", "")
        for name in ("client", "shipper", "nat"):
            path = "controlplane/" + name + ".py"
            archive.write(root / path, path)
        archive.writestr("__main__.py", "from controlplane.nat import main\nmain()\n")
    command = """set -eu
dir=$(mktemp -d /tmp/sandbox-net-nat.XXXXXX)
trap 'rm -r "$dir"' EXIT
cat > "$dir/read.pyz"
python3 "$dir/read.pyz" "$@"
"""
    proc = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            "-e",
            "NODE_NAME=" + node,
            node,
            "sh",
            "-c",
            command,
            "sh",
            original["src_ip"],
            str(original["src_port"]),
            original["dst_ip"],
            str(original["dst_port"]),
        ],
        input=blob.getvalue(),
        capture_output=True,
        timeout=10,
    )
    if proc.returncode:
        raise RuntimeError("exact conntrack query: " + proc.stderr.decode()[-500:])
    return json.loads(proc.stdout)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--context", required=True)
    p.add_argument(
        "--task-evidence",
        action="store_true",
        help="watch real Pods and verify scoped path and NAT queries after deletion",
    )
    p.add_argument(
        "--image",
        default=IMAGE,
        help="local kind image tag; the pinned amd64 image ID is verified",
    )
    p.add_argument("--observer", type=Path, default=Path("bin/path-observer"))
    p.add_argument("--output-dir", type=Path, required=True)
    a = p.parse_args()
    if not re.fullmatch(r"kind-sandbox-net-lab-[a-z0-9-]+", a.context):
        p.error("use an explicitly named kind-sandbox-net-lab-* context")
    if not a.observer.is_file() or a.output_dir.exists():
        p.error("build path-observer and choose a new output directory")

    def kub(*args, **kw):
        return run("kubectl", "--context", a.context, *args, **kw)

    nodes = sorted(
        i["metadata"]["name"]
        for i in json.loads(kub("get", "nodes", "-o", "json"))["items"]
    )
    cluster = a.context.removeprefix("kind-")
    if len(nodes) != 2 or any(
        run(
            "docker",
            "inspect",
            "--format",
            '{{index .Config.Labels "io.x-k8s.kind.cluster"}}',
            n,
        ).strip()
        != cluster
        for n in nodes
    ):
        p.error("expected two Docker nodes owned by this kind cluster")
    ns = "sandbox-net-path-" + uuid.uuid4().hex[:10]

    def k(*args, **kw):
        return kub("-n", ns, *args, **kw)

    def d(node, *args, **kw):
        return run("docker", "exec", node, *args, **kw)

    def apply(obj):
        k("create", "-f", "-", payload=json.dumps(obj))

    def fetch(name):
        return json.loads(k("get", "pod", name, "-o", "json"))

    def execpod(name, *cmd):
        return k("exec", name, "--", *cmd)

    report = {
        "context": a.context,
        "namespace": ns,
        "start": datetime.now(timezone.utc).isoformat(),
        "image": a.image,
        "nodes": {},
        "pods": {},
        "cases": {},
        "observer": {},
    }
    rows = []
    with ExitStack() as cleanup:
        kub("create", "namespace", ns)
        cleanup.callback(
            kub, "delete", "ns", ns, "--wait=true", "--timeout=90s", timeout=100
        )
        tmp = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
        evidence = (
            cleanup.enter_context(observe_tasks(a.context, ns, tmp))
            if a.task_evidence
            else None
        )
        for node in nodes:
            conf_files = sorted(
                n
                for n in d(node, "ls", "/etc/cni/net.d").splitlines()
                if n.endswith((".conf", ".conflist")) and not n.startswith(".")
            )
            configs = [
                json.loads(d(node, "cat", "/etc/cni/net.d/" + n)) for n in conf_files
            ]
            active = next((c for c in configs if c.get("type") != "loopback"), None)
            if active is None:
                raise RuntimeError("cannot identify the cluster network configuration")
            report["nodes"][node] = {
                "kernel": d(node, "uname", "-r").strip(),
                "boot_id": d(node, "cat", "/proc/sys/kernel/random/boot_id").strip(),
                "cni": active,
                "cni_config_files": conf_files,
            }
        for name, node in (
            ("client", nodes[0]),
            ("peer", nodes[1]),
            ("same", nodes[1]),
        ):
            c = {
                "name": "app",
                "image": a.image,
                "imagePullPolicy": "Never",
                "command": [
                    "python",
                    "-u",
                    "-c",
                    SERVER if name == "peer" else "import time; time.sleep(600)",
                ],
            }
            if name == "peer":
                c["readinessProbe"] = {
                    "exec": {
                        "command": [
                            "python",
                            "-c",
                            "import os; assert os.path.isfile('/tmp/serving')",
                        ]
                    },
                    "periodSeconds": 1,
                }
            apply(
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": name,
                        "labels": {
                            "sandbox-net/path-role": name,
                            "sandbox-net/run-id": ns + "-" + name,
                        },
                    },
                    "spec": {
                        "nodeName": node,
                        "automountServiceAccountToken": False,
                        "restartPolicy": "Never",
                        "terminationGracePeriodSeconds": 1,
                        "containers": [c],
                    },
                }
            )
        apply(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "echo"},
                "spec": {
                    "selector": {"sandbox-net/path-role": "peer"},
                    "ports": [{"port": PORT, "targetPort": PORT}],
                },
            }
        )
        k("wait", "--for=condition=Ready", "pod", "--all", "--timeout=60s", timeout=75)
        for name in ("client", "peer", "same"):
            po = fetch(name)
            if po["status"]["containerStatuses"][0]["imageID"] != IMAGE_ID:
                raise RuntimeError(
                    "unexpected test image ID; load the documented amd64 image"
                )
            node = po["spec"]["nodeName"]
            ip = po["status"]["podIP"]
            ifindex = int(execpod(name, "cat", "/sys/class/net/eth0/iflink"))
            devices = json.loads(d(node, "ip", "-j", "-d", "link", "show"))
            device = next(v for v in devices if v["ifindex"] == ifindex)
            if device.get("linkinfo", {}).get("info_kind") != "veth":
                raise RuntimeError("fault experiment requires an owned Pod veth")
            report["pods"][name] = {
                "uid": po["metadata"]["uid"],
                "run_id": po["metadata"]["labels"]["sandbox-net/run-id"],
                "ip": ip,
                "node": node,
                "host_link": device,
                "image_id": po["status"]["containerStatuses"][0]["imageID"],
                "route_to_pod": json.loads(d(node, "ip", "-j", "route", "get", ip)),
            }
        target = report["pods"]["peer"]["ip"]
        vip = json.loads(k("get", "service", "echo", "-o", "json"))["spec"]["clusterIP"]
        report["cluster_ip"] = vip
        watchers = []

        def pod_dev(pod):
            return report["pods"][pod]["host_link"]["ifname"]

        points = [
            ("client", "client", target, PORT, pod_dev("client")),
            ("peer", "peer", target, PORT, pod_dev("peer")),
            ("service_origin", "client", vip, PORT, pod_dev("client")),
            ("refusal", "peer", target, PORT + 1, pod_dev("peer")),
        ]
        for pod, other in (("client", "peer"), ("peer", "client")):
            info = report["pods"][pod]
            route = json.loads(
                d(info["node"], "ip", "-j", "route", "get", report["pods"][other]["ip"])
            )[0]
            device = json.loads(
                d(info["node"], "ip", "-j", "-d", "link", "show", "dev", route["dev"])
            )[0]
            info["route_to_other_pod"] = route
            if device.get("linkinfo", {}).get("info_kind") == "vxlan":
                info["overlay_link"] = device
                points.append((pod + "_vxlan", pod, target, PORT, device["ifname"]))
            bridge = info["host_link"].get("master")
            if bridge:
                master = json.loads(
                    d(
                        info["node"],
                        "ip",
                        "-j",
                        "-d",
                        "link",
                        "show",
                        "dev",
                        str(bridge),
                    )
                )[0]
                info["master_link"] = master
                if master.get("linkinfo", {}).get("info_kind") == "bridge":
                    points.append(
                        (pod + "_bridge", pod, target, PORT, master["ifname"])
                    )
        for name, pod, endpoint, port, device in points:
            remote = "/usr/local/lib/" + ns + "-" + name
            info = report["pods"][pod]
            node = info["node"]
            d(node, "mkdir", "-m", "700", remote)
            cleanup.callback(d, node, "rm", "-r", remote)
            with a.observer.open("rb") as binary:
                subprocess.run(
                    [
                        "docker",
                        "exec",
                        "-i",
                        node,
                        "sh",
                        "-c",
                        'umask 077; cat > "$1" && chmod 700 "$1"',
                        "sh",
                        remote + "/observe",
                    ],
                    stdin=binary,
                    check=True,
                    timeout=20,
                )
            out = (tmp / (name + ".events")).open("w")
            log = (tmp / (name + ".log")).open("w")
            cleanup.callback(out.close)
            cleanup.callback(log.close)
            # 唯一的临时目录保存确切 PID，发送信号前核对进程文件。
            proc = subprocess.Popen(
                [
                    "docker",
                    "exec",
                    "-e",
                    "NODE_NAME=" + node,
                    node,
                    "sh",
                    "-c",
                    'echo $$ > "$1/pid"; exec "$1/observe" --interface "$2" --endpoint "$3"',
                    "sh",
                    remote,
                    device,
                    f"{endpoint}:{port}",
                ],
                stdout=out,
                stderr=log,
            )

            def stop(node=node, proc=proc, remote=remote):
                if proc.poll() is None:
                    d(
                        node,
                        "sh",
                        "-c",
                        'p=$(cat "$1/pid"); test "$(readlink /proc/$p/exe)" = "$1/observe" && kill -TERM "$p"',
                        "sh",
                        remote,
                    )
                proc.wait(timeout=8)

            cleanup.callback(stop)
            watchers.append((name, proc, stop))
            deadline = time.monotonic() + 8
            while not (tmp / (name + ".log")).read_text():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("TC startup timeout")
                time.sleep(0.05)
            first = (tmp / (name + ".log")).read_text().splitlines()[0]
            if not first.startswith("{"):
                raise RuntimeError((tmp / (name + ".log")).read_text()[-2000:])
            site = json.loads(first)["site"]
            peer_node = next(n for n in nodes if n != node)
            underlay = next(
                x["address"]
                for x in json.loads(kub("get", "node", peer_node, "-o", "json"))[
                    "status"
                ]["addresses"]
                if x["type"] == "InternalIP"
            )
            route = json.loads(d(node, "ip", "-j", "route", "get", underlay))[0]
            report["observer"][name] = {
                "site": site,
                "endpoint": f"{endpoint}:{port}",
                "underlay_route": route,
                "underlay_link": json.loads(
                    d(node, "ip", "-j", "-d", "link", "show", "dev", route["dev"])
                )[0],
                "route_to_peer_pod": json.loads(
                    d(node, "ip", "-j", "route", "get", target)
                ),
            }
        base = random.SystemRandom().randrange(26000, 32000)

        def connect(case, pod, dst, port, sport, expected):
            result = json.loads(
                execpod(pod, "python", "-c", CLIENT, dst, str(port), str(sport))
            )
            if result["outcome"] != expected:
                raise RuntimeError(f"{case}: {result}")
            report["cases"][case] = dict(
                result,
                source_pod=pod,
                observed_at=datetime.now(timezone.utc).isoformat(),
            )

        connect("same_node", "same", target, PORT, base, "success")
        connect("cross_node", "client", target, PORT, base + 1, "success")
        connect("refused", "client", target, PORT + 1, base + 2, "refused")
        peer = report["pods"]["peer"]
        dev = peer["host_link"]["ifname"]
        # 只向本次新建目标 Pod 的独占 veth 添加 qdisc，使用 add 避免覆盖现有配置。
        d(
            peer["node"],
            "tc",
            "qdisc",
            "add",
            "dev",
            dev,
            "root",
            "netem",
            "loss",
            "100%",
        )
        try:
            connect("cross_node_fault", "client", target, PORT, base + 3, "timeout")
            report["qdisc_during_fault"] = json.loads(
                d(peer["node"], "tc", "-j", "-s", "qdisc", "show", "dev", dev)
            )
        finally:
            d(peer["node"], "tc", "qdisc", "del", "dev", dev, "root")
        connect("recovery", "client", target, PORT, base + 4, "success")
        connect("service", "client", vip, PORT, base + 5, "success")
        orig = report["pods"]["client"]["ip"]
        ct = d(
            nodes[0],
            "conntrack",
            "-G",
            "-p",
            "tcp",
            "-s",
            orig,
            "-d",
            vip,
            "--sport",
            str(base + 5),
            "--dport",
            str(PORT),
            "-o",
            "xml",
        )
        tuples = parse_conntrack(ct)
        nat = snapshot_on_node(nodes[0], tuples["original"])
        if not nat["translated"] or nat["reply"] != tuples["reply"]:
            raise RuntimeError(
                "conntrack evidence changed between two exact observations"
            )
        if tuples["original"]["dst_ip"] != vip or tuples["reply"]["src_ip"] != target:
            raise RuntimeError(f"DNAT tuple mismatch: {tuples}")
        report["conntrack"] = {
            "source_node": nodes[0],
            "observed_at": datetime.now(timezone.utc).isoformat(),
            **tuples,
        }
        for name, proc, stop in watchers:
            stop()
            if proc.returncode:
                raise RuntimeError((tmp / (name + ".log")).read_text()[-1000:])
            for line in (tmp / (name + ".events")).read_text().splitlines():
                row = json.loads(line)
                if row["src_port"] in range(base, base + 6) or row["dst_port"] in range(
                    base, base + 6
                ):
                    rows.append(row)
            report["observer"][name]["stats"] = json.loads(
                (tmp / (name + ".log")).read_text().splitlines()[-1]
            )["stats"]
        for i, key in enumerate(
            (
                "same_node",
                "cross_node",
                "refused",
                "cross_node_fault",
                "recovery",
                "service",
            )
        ):
            selected = [
                r
                for r in rows
                if r["src_port"] == base + i or r["dst_port"] == base + i
            ]
            report["cases"][key]["point_counts"] = {
                n: sum(r["node"] == n for r in selected) for n in nodes
            }
            if key == "refused" and not any("RST" in r["tcp_flags"] for r in selected):
                raise RuntimeError(
                    "missing reset for the refused application connection"
                )
            if key == "service":
                syn = [r for r in selected if r["tcp_flags"] == ["SYN"]]
                sequences = {r["seq"] for r in syn if r["dst_ip"] == vip} & {
                    r["seq"] for r in syn if r["dst_ip"] == target
                }
                if not sequences:
                    raise RuntimeError("no matching pre/post-DNAT SYN sequence")
                report["conntrack"]["syn_sequences_before_and_after_dnat"] = sorted(
                    sequences
                )
            if key == "cross_node_fault" or key == "cross_node":
                syn = [
                    r
                    for r in selected
                    if "SYN" in r["tcp_flags"] and "ACK" not in r["tcp_flags"]
                ]
                if not any(
                    {r["node"] for r in syn if r["seq"] == s} == set(nodes)
                    for s in {r["seq"] for r in syn}
                ):
                    raise RuntimeError(
                        f"{key}: no matching SYN sequence at both observed points"
                    )
        if not any(x.get("drops", 0) > 0 for x in report["qdisc_during_fault"]):
            raise RuntimeError("missing netem drop counter")
        report["finish"] = datetime.now(timezone.utc).isoformat()
        a.output_dir.mkdir(parents=True)
        (a.output_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        (a.output_dir / "events.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows)
        )
        (a.output_dir / "conntrack-raw.txt").write_text(ct)
        (a.output_dir / "nat-event.json").write_text(json.dumps(nat, indent=2) + "\n")
        task_query = None
        if evidence:
            task_query = check_queries(
                evidence,
                report,
                rows,
                nat,
                lambda: k("delete", "pod", "client", "--wait=true", "--timeout=20s"),
            )
        if task_query:
            (a.output_dir / "task-query.json").write_text(
                json.dumps(task_query, indent=2) + "\n"
            )
    print(
        json.dumps(
            {"rows": len(rows), "cases": report["cases"], "namespace_removed": ns}
        )
    )


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
