#!/usr/bin/env python3
"""创建独占的两节点 Flannel VXLAN 集群，运行路径实验并自动清理。"""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

from cluster_lab import NODE_IMAGE, ROOT, kind_env

VERSION = "v0.25.7"
MANIFEST = "https://github.com/flannel-io/flannel/releases/download/v0.25.7/kube-flannel.yml"
MANIFEST_SHA = "d7d56fcd6e1dd58dc8927cf075dc77c426c27687c1197c3e8dfcfb3f4d50e6f4"
IMAGES = {
    "docker.io/flannel/flannel:v0.25.7": "bc5476d21c449d3e2cbb24f101c2bc92570cc0bdfead7fa387f8375be9160026",
    "docker.io/flannel/flannel-cni-plugin:v1.5.1-flannel2": "962fd97b50f9c6693b3e1ff4786c5643eef5eefafca5f43d3240ae8b87cbac2e",
}
PYTHON = "python:3.12-slim"
PYTHON_ID = "sha256:25c5b8011a3425a140bf5fa73be0feabd3c0d5b323eecb19dc02437a368ae075"
BRIDGE_TGZ = "cni-plugins-linux-amd64-v1.6.2.tgz"
BRIDGE_SHA = "b8e811578fb66023f90d2e238d80cec3bdfca4b44049af74c374d4fae0f9c090"


def cmd(*args, env=None, timeout=150):
    proc = subprocess.run([str(a) for a in args], env=env, capture_output=True, timeout=timeout, text=True)
    if proc.returncode:
        raise RuntimeError(f"{args[:5]}: {proc.stderr[-1400:]} {proc.stdout[-500:]}")
    return proc.stdout.strip()


def download(url, dest):
    curl = ["curl", "-fsSL", "--connect-timeout", "5", "--max-time", "45"]
    try:
        cmd(*curl, "--noproxy", "*", url, "-o", dest)
    except RuntimeError:
        cmd(*curl, url, "-o", dest)


def asset_manifest(assets, dest):
    if assets:
        shutil.copyfile(assets / "kube-flannel.yml", dest)
    else:
        download(MANIFEST, dest)
    if hashlib.sha256(dest.read_bytes()).hexdigest() != MANIFEST_SHA:
        raise RuntimeError("Flannel manifest digest mismatch")


def ensure_bridge(assets, scratch, node):
    available = cmd("docker", "exec", node, "ls", "/opt/cni/bin").splitlines()
    if not {"host-local", "portmap", "loopback"}.issubset(available):
        raise RuntimeError(f"missing base CNI binaries on {node}: {available}")
    if "bridge" in available:
        return
    bridge = scratch / "bridge"
    if not bridge.exists():
        archive = (assets or scratch) / BRIDGE_TGZ
        if not assets:
            download(
                "https://github.com/containernetworking/plugins/releases/download/v1.6.2/" + BRIDGE_TGZ,
                archive,
            )
        if hashlib.sha256(archive.read_bytes()).hexdigest() != BRIDGE_SHA:
            raise RuntimeError("bridge plugin archive digest mismatch")
        with tarfile.open(archive) as f:
            bridge.write_bytes(f.extractfile("./bridge").read())
        bridge.chmod(0o755)
    cmd("docker", "cp", bridge, f"{node}:/opt/cni/bin/bridge")


def load_cni_images(assets, kind, env):
    for ref, expected in IMAGES.items():
        if assets:
            archive = assets / (ref.rsplit("/", 1)[1].split(":")[0] + ".tar")
            with tarfile.open(archive) as f:
                (image,) = json.load(f.extractfile("manifest.json"))
                config_hash = hashlib.sha256(f.extractfile(image["Config"]).read()).hexdigest()
                if ref not in image["RepoTags"] or config_hash != expected:
                    raise RuntimeError(f"incorrect amd64 image archive for {ref}")
            cmd(
                "kind",
                "load",
                "image-archive",
                archive,
                "--name",
                kind,
                env=env,
                timeout=280,
            )
        else:
            cmd("docker", "pull", "--platform=linux/amd64", ref, timeout=150)
            if cmd("docker", "image", "inspect", "--format", "{{.Id}}", ref) != "sha256:" + expected:
                raise RuntimeError(f"incorrect amd64 image config digest for {ref}")
            cmd(
                "kind",
                "load",
                "docker-image",
                ref,
                "--name",
                kind,
                env=env,
                timeout=280,
            )


CAPTURE_DIR = "/usr/local/lib/sandbox-flannel-pcap"


def capture_binary(node, scratch):
    found = cmd("docker", "exec", node, "sh", "-c", "command -v tcpdump || true")
    if found:
        return [found]
    # 临时复制本机 tcpdump 及其运行库到本次实验节点，程序不安装到宿主或其他节点。
    tcpdump = Path(shutil.which("tcpdump") or "")
    if not tcpdump.is_file():
        raise RuntimeError("tcpdump required on node or on linux/amd64 host")
    local = scratch / "pcap-tools"
    local.mkdir()
    shutil.copy2(tcpdump, local / "tcpdump")
    libs = re.findall(r"(/\S+) \(0x", cmd("ldd", str(tcpdump)))
    loader = next(Path(p).name for p in libs if "ld-linux" in p)
    for p in libs:
        shutil.copy2(p, local / Path(p).name)
    remote = CAPTURE_DIR
    cmd("docker", "cp", str(local) + "/.", f"{node}:{remote}/")
    return [f"{remote}/{loader}", "--library-path", remote, f"{remote}/tcpdump"]


def decode_outer(path, events):
    # 只读取 Ethernet + IPv4 + UDP + VXLAN + 内层 Ethernet/IPv4/TCP 固定头。
    with path.open("rb") as f:
        header = f.read(24)
        prefix = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[header[:4]]
        _, _, _, _, snaplen, linktype = struct.unpack(prefix + "HHIIII", header[4:])
        if snaplen != 104 or linktype != 1:
            raise RuntimeError("unexpected pcap snapshot length or link type")
        while packet := f.read(16):
            sec, us, caplen, length = struct.unpack(prefix + "IIII", packet)
            data = f.read(caplen)
            if len(data) != 104 or data[14] != 0x45 or data[64] != 0x45:
                continue
            src, dst = socket.inet_ntoa(data[26:30]), socket.inet_ntoa(data[30:34])
            sip, dip = socket.inet_ntoa(data[76:80]), socket.inet_ntoa(data[80:84])
            sport, dport, seq, ack = struct.unpack("!HHII", data[84:96])
            if (sip, dip, sport, dport, seq) not in events:
                continue
            yield {
                "unix_us": sec * 1_000_000 + us,
                "outer_src": src,
                "outer_dst": dst,
                "outer_udp_dst_port": int.from_bytes(data[36:38], "big"),
                "vni": int.from_bytes(data[46:49], "big"),
                "frame_length": length,
                "inner_src": sip,
                "inner_dst": dip,
                "src_port": sport,
                "dst_port": dport,
                "seq": seq,
                "ack": ack,
                "flags": data[97],
            }


def begin_capture(node, peer_ip, scratch, output):
    prefix = ["docker", "exec", node]
    device = json.loads(cmd(*prefix, "ip", "-j", "route", "get", peer_ip))[0]["dev"]
    # kind 的 /tmp 由节点 systemd 挂载，Docker cp 与节点进程可看到不同的目录。
    cmd(*prefix, "mkdir", "-p", CAPTURE_DIR)
    binary = capture_binary(node, scratch)
    pidfile, pcap = CAPTURE_DIR + "/tcpdump.pid", CAPTURE_DIR + "/outer.pcap"
    expr = (
        f"ip and host {peer_ip} and ip[0]=0x45 and udp dst port 8472 and udp[8]&8!=0 "
        "and udp[28:2]=0x0800 and udp[30]=0x45 and udp[39]=6 "
        "and (udp[50:2]=18180 or udp[52:2]=18180)"
    )
    tcp = subprocess.Popen(
        prefix
        + ["sh", "-c", 'echo $$ > "$1"; shift; exec "$@"', "capture", pidfile]
        + binary
        + ["-i", device, "-p", "-n", "-s", "104", "-U", "-Z", "root", "-w", pcap, expr],
        stdout=output,
        stderr=output,
    )

    def stop():
        if tcp.poll() is None:
            cmd(*prefix, "sh", "-c", 'kill -INT "$(cat "$1")"', "end", pidfile)
            tcp.wait(timeout=10)

    try:
        until = time.monotonic() + 12
        while "listening on" not in (scratch / "capture.log").read_text():
            if tcp.poll() is not None or time.monotonic() > until:
                raise RuntimeError((scratch / "capture.log").read_text())
            time.sleep(0.1)
    except BaseException:
        stop()
        raise
    return stop, pcap


def path_trial(env, scratch, result, context, nodes):
    node = nodes[0]
    peer = json.loads(cmd("kubectl", "--context", context, "get", "node", nodes[1], "-o", "json", env=env))
    peer_ip = next(a["address"] for a in peer["status"]["addresses"] if a["type"] == "InternalIP")
    capture = {}
    with (scratch / "capture.log").open("w") as log:
        try:
            stop, pcap = begin_capture(node, peer_ip, scratch, log)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            capture["outer_capture_error"] = str(e)
            stop = None
        try:
            cmd(
                sys.executable,
                ROOT / "tests/integration/path_cluster.py",
                "--context",
                context,
                "--observer",
                ROOT / "bin/path-observer",
                "--task-evidence",
                "--output-dir",
                result,
                env=env,
                timeout=280,
            )
        finally:
            if stop:
                stop()
    if stop:
        try:
            cmd("docker", "cp", f"{node}:{pcap}", scratch / "outer.pcap")
            rows = [json.loads(line) for line in (result / "events.jsonl").read_text().splitlines()]
            keys = {(r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"], r["seq"]) for r in rows}
            outer = list(decode_outer(scratch / "outer.pcap", keys))
            capture["matched_outer_packets"] = len(outer)
            if not outer or {r["vni"] for r in outer} != {1}:
                capture["outer_capture_error"] = "no verified VNI=1 packets with matching inner TC sequence"
            (result / "vxlan-outer.jsonl").write_text("".join(json.dumps(r) + "\n" for r in outer))
        except (RuntimeError, OSError, KeyError, struct.error, subprocess.SubprocessError) as e:
            capture["outer_capture_error"] = str(e)
    return capture


def run(args):
    scratch = Path(tempfile.mkdtemp(prefix="sandbox-net-flannel-", dir=args.scratch_parent)).resolve()
    name = "sandbox-net-lab-flan-" + secrets.token_hex(4)
    net = name + "-net"
    config = scratch / "kubeconfig"
    env = dict(
        kind_env(),
        KUBECONFIG=str(config),
        KIND_EXPERIMENTAL_DOCKER_NETWORK=net,
        TMPDIR=str(scratch),
    )
    roles = ("control-plane", "worker")
    result = scratch / "result"

    def clean_private_data():
        # 节点退出后 containerd 目录可能由 root 持有，清理范围只有 mkdtemp 下两个本次挂载点。
        try:
            shutil.rmtree(scratch)
            return
        except PermissionError:
            pass
        cmd(
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--pull=never",
            "--mount",
            f"type=bind,src={scratch},dst=/lab",
            PYTHON,
            "python",
            "-c",
            "from pathlib import Path; import shutil; [shutil.rmtree(p) for p in "
            "map(Path,('/lab/control-plane','/lab/worker')) if p.is_dir()]",
        )
        shutil.rmtree(scratch)

    try:
        if name in cmd("kind", "get", "clusters", env=env).splitlines():
            raise RuntimeError("generated name already in use")
        if cmd("docker", "image", "inspect", "--format", "{{.Id}}", PYTHON) != PYTHON_ID:
            raise RuntimeError("pinned python:3.12-slim linux/amd64 image required")
        flannel = scratch / "flannel.yml"
        asset_manifest(args.assets, flannel)
        for role in roles:
            (scratch / role).mkdir()
        # 显式 bind mount 会遮住 kind 镜像预置的控制面镜像。先将固定版本镜像库复制到空目录。
        cmd(
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--pull=never",
            "--mount",
            f"type=bind,src={scratch},dst=/lab",
            "--entrypoint",
            "/bin/sh",
            NODE_IMAGE,
            "-ec",
            "cp -a /var/lib/containerd/. /lab/control-plane/; cp -a /var/lib/containerd/. /lab/worker/",
            timeout=240,
        )
        cfg = {
            "kind": "Cluster",
            "apiVersion": "kind.x-k8s.io/v1alpha4",
            "networking": {
                "disableDefaultCNI": True,
                "podSubnet": "10.244.0.0/16",
                "apiServerAddress": "127.0.0.1",
            },
            "kubeadmConfigPatches": [
                "kind: KubeletConfiguration\nevictionHard:\n  nodefs.available: 250Mi\n  imagefs.available: 250Mi\n  nodefs.inodesFree: 1%\n"
            ],
            "nodes": [
                {
                    "role": r,
                    "extraMounts": [
                        {
                            "hostPath": str(scratch / r),
                            "containerPath": "/var/lib/containerd",
                        }
                    ],
                }
                for r in roles
            ],
        }
        (scratch / "kind.json").write_text(json.dumps(cfg))
        with ExitStack() as resources:
            print(f"Creating {name} on its own Docker bridge", flush=True)
            cmd(
                "docker",
                "network",
                "create",
                "--driver",
                "bridge",
                "--label",
                "sandbox-net/lab=" + name,
                net,
            )
            resources.callback(cmd, "docker", "network", "rm", net)
            resources.callback(
                cmd,
                "kind",
                "delete",
                "cluster",
                "--name",
                name,
                "--kubeconfig",
                config,
                env=env,
            )
            cmd(
                "kind",
                "create",
                "cluster",
                "--name",
                name,
                "--image",
                NODE_IMAGE,
                "--config",
                scratch / "kind.json",
                "--kubeconfig",
                config,
                env=env,
                timeout=280,
            )
            nodes = cmd("kind", "get", "nodes", "--name", name, env=env).splitlines()
            expected_nodes = [name + "-" + r for r in roles]
            if set(nodes) != set(expected_nodes):
                raise RuntimeError("unexpected kind nodes")
            print("Loading pinned CNI and traffic images on the two owned nodes", flush=True)
            load_cni_images(args.assets, name, env)
            cmd(
                "kind",
                "load",
                "docker-image",
                PYTHON,
                "--name",
                name,
                env=env,
                timeout=240,
            )
            k = ["kubectl", "--kubeconfig", config, "--context", "kind-" + name]
            for node in nodes:
                ensure_bridge(args.assets, scratch, node)
            cmd(*k, "create", "-f", flannel, env=env)
            print("Waiting for both flanneld instances and kubelet readiness", flush=True)
            try:
                cmd(
                    *k,
                    "rollout",
                    "status",
                    "ds/kube-flannel-ds",
                    "-n",
                    "kube-flannel",
                    "--timeout=95s",
                    env=env,
                )
                cmd(
                    *k,
                    "wait",
                    "node",
                    "--all",
                    "--for=condition=Ready",
                    "--timeout=95s",
                    env=env,
                )
            except RuntimeError as e:
                raise RuntimeError(
                    str(e) + " " + cmd(*k, "get", "pods", "-n", "kube-flannel", "-o", "wide", env=env)
                ) from e
            print(
                f"Flannel is ready in {name}; collecting inner and outer headers",
                flush=True,
            )
            meta = {
                "kind_image": NODE_IMAGE,
                "flannel": VERSION,
                "manifest_sha256": MANIFEST_SHA,
                "image_configs": IMAGES,
                "nodes": {},
                "kube_context": "kind-" + name,
            }
            for node in expected_nodes:
                item = json.loads(cmd(*k, "get", "node", node, "-o", "json", env=env))
                annotations = {
                    a: v for a, v in item["metadata"]["annotations"].items() if a.startswith("flannel.")
                }
                meta["nodes"][node] = {
                    "uid": item["metadata"]["uid"],
                    "flannel_annotations": annotations,
                    "pod_cidr": item["spec"]["podCIDR"],
                    "bridge_netfilter_sysctl_present": cmd(
                        "docker",
                        "exec",
                        node,
                        "sh",
                        "-c",
                        "test -e /proc/sys/net/bridge/bridge-nf-call-iptables && echo yes || echo no",
                    )
                    == "yes",
                }
            meta.update(path_trial(env, scratch, result, "kind-" + name, expected_nodes))
        meta["cluster_and_docker_network_removed"] = True
        result.mkdir(exist_ok=True)
        (result / "flannel.json").write_text(json.dumps(meta, indent=2) + "\n")
        args.output_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(result, args.output_dir)
    finally:
        clean_private_data()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--scratch-parent",
        required=True,
        type=Path,
        help="private filesystem with several GiB free",
    )
    p.add_argument("--output-dir", required=True, type=Path, help="new evidence directory")
    p.add_argument(
        "--assets",
        type=Path,
        help="offline upstream manifest, two pinned amd64 image archives, and upstream CNI plugin archive",
    )
    args = p.parse_args()
    if args.output_dir.exists() or not args.scratch_parent.is_dir():
        p.error("provide a new output directory and an existing scratch parent")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    run(args)
