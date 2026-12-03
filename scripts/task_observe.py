"""在私有实验集群里按运行标识和 Pod UID 启动限时的只读路径会话。"""

from contextlib import contextmanager
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit

from cluster_lab import IMAGE, run
from controlplane.shipper import envelope
from scripts.node_nat import snapshot_on_node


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
        s for s in sandboxes["items"] if s["metadata"]["uid"] == uid and s["state"] == "SANDBOX_READY"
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
        run(["docker", "exec", node, "python3", "-c", read_process, str(pid)], timeout=4)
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


def endpoint(value):
    parsed = urlsplit("//" + value)
    if (
        not parsed.hostname
        or not parsed.port
        or parsed.netloc != value
        or parsed.username
        or parsed.password
    ):
        raise ValueError("expected a literal IP:port or [IPv6]:port")
    ip = ipaddress.ip_address(parsed.hostname)
    if ip.is_multicast or ip.is_unspecified or "%" in parsed.hostname:
        raise ValueError("expected an exact unicast endpoint")
    return str(ip), parsed.port


def live_pod(lab, run_id, uid):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", run_id):
        raise ValueError("invalid run ID")
    pods = lab.obj("-n", lab.ns, "get", "pods", "-l", "sandbox-net/run-id=" + run_id)["items"]
    if len(pods) != 1:
        raise RuntimeError("expected one current Pod for this run; use query for historical evidence")
    pod = pods[0]
    if (
        pod["metadata"]["uid"] != uid
        or pod["metadata"].get("deletionTimestamp")
        or pod["status"].get("phase") != "Running"
        or pod["spec"].get("hostNetwork")
    ):
        raise RuntimeError("expected the requested live Pod UID in its own network namespace")
    return pod


# 助手容器只能从经核实的 Pod 网络命名空间启动固定二进制。打开的 fd 防止 PID 复用。
ENTER = """
import os, sys
inode, boot, endpoint, duration = sys.argv[1:]
fd = os.open("/run/task.netns", os.O_RDONLY)
if os.fstat(fd).st_ino != int(inode) or open('/proc/sys/kernel/random/boot_id').read().strip() != boot:
    sys.exit('Pod network namespace changed')
os.setns(fd, os.CLONE_NEWNET)
os.close(fd)
os.execv('/usr/local/bin/path-observer', ['path-observer','--interface','eth0','--endpoint',endpoint,
                                         '--duration',duration+'s'])
"""


@contextmanager
def observation(lab, run_id, uid, target, seconds, writer):
    if not 1 <= seconds <= 120:
        raise ValueError("live duration must be 1..120 seconds")
    peer, port = endpoint(target)
    pod = live_pod(lab, run_id, uid)
    ips = {v["ip"] for v in pod["status"]["podIPs"]}
    name, node = pod["metadata"]["name"], pod["spec"]["nodeName"]
    sandbox = inspect_binding(lab, name, uid, node)
    inode = sandbox["netns_inode"]
    ns_path = sandbox["netns_path"].removeprefix("/var")
    if not re.fullmatch(r"/run/netns/cni-[a-zA-Z0-9-]+", ns_path):
        raise RuntimeError("unexpected runtime network namespace path")
    node_pid = int(run(["docker", "inspect", "--format", "{{.State.Pid}}", node]))
    if node_pid <= 0:
        raise RuntimeError("kind node is no longer running")
    mount = f"type=bind,src=/proc/{node_pid}/root{ns_path},dst=/run/task.netns,readonly"
    session = {
        "run_id": run_id,
        "pod_uid": uid,
        "endpoint": target,
        "seconds": seconds,
        "node": node,
        "netns_inode": inode,
        "events": [],
        "conntrack": [],
        "missing_conntrack": [],
        "over_limit": 0,
    }
    # 只挂载一个 nsfs 文件，无凭据或宿主 PID 命名空间。容器 ID 专属于这次会话，内部截止时间在操作者断开后仍生效。
    cid = run(
        [
            "docker",
            "create",
            "--rm",
            "--log-driver=none",
            "--read-only",
            "--user=0",
            "--cap-drop=ALL",
            "--cap-add=SYS_ADMIN",
            "--cap-add=NET_ADMIN",
            "--cap-add=BPF",
            "--cap-add=PERFMON",
            "--security-opt=no-new-privileges",
            "--network=none",
            "--mount",
            mount,
            "--env",
            "NODE_NAME=" + node,
            "--name",
            "sandbox-net-observe-" + uuid.uuid4().hex,
            IMAGE,
            "python3",
            "-c",
            ENTER,
            str(inode),
            sandbox["boot_id"],
            target,
            str(seconds),
        ]
    ).strip()
    if not re.fullmatch("[0-9a-f]{64}", cid):
        raise RuntimeError("invalid observer container ID")
    rows, errors = [], []

    def drain(stream):
        try:
            for line in stream:
                item = json.loads(line)
                if (
                    item["event_type"] != "packet_observation"
                    or item["interface_netns"] != inode
                    or item["boot_id"] != sandbox["boot_id"]
                    or item["node"] != node
                ):
                    raise ValueError("unexpected packet source")
                remote = (peer, port)
                if not (
                    (item["src_ip"] in ips and (item["dst_ip"], item["dst_port"]) == remote)
                    or (item["dst_ip"] in ips and (item["src_ip"], item["src_port"]) == remote)
                ):
                    continue
                if len(rows) < 256:
                    rows.append(envelope(item))
                else:
                    session["over_limit"] += 1
        except (KeyError, OSError, ValueError) as exc:
            errors.append(str(exc))
            # 即使遇到坏记录也排空输出，让子进程在截止时间正常释放探针。
            for _ in stream:
                pass

    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "observer.log"
        try:
            with (
                log.open("w") as err,
                subprocess.Popen(
                    ["docker", "start", "-a", cid], stdout=subprocess.PIPE, stderr=err
                ) as proc,
            ):
                thread = threading.Thread(target=drain, args=(proc.stdout,))
                thread.start()
                try:
                    deadline = time.monotonic() + 12
                    while "\n" not in log.read_text():
                        if proc.poll() is not None or time.monotonic() > deadline:
                            raise RuntimeError("path observer did not become ready")
                        time.sleep(0.05)
                    first = log.read_text().splitlines()[0]
                    if not first.startswith("{"):
                        proc.wait(timeout=3)
                        raise RuntimeError("path observer startup: " + log.read_text()[-500:])
                    ready = json.loads(first)
                    if not ready.get("ready") or ready["site"]["interface_netns"] != inode:
                        raise RuntimeError("path observer attached outside the task")
                    session["site"] = ready["site"]
                    live_pod(lab, run_id, uid)
                    yield session
                    if proc.wait(seconds + 8):
                        raise RuntimeError("path observer failed: " + log.read_text()[-500:])
                finally:
                    if proc.poll() is None:
                        subprocess.run(
                            ["docker", "stop", "-t", "3", cid], capture_output=True, timeout=8
                        )
                    thread.join(6)
                    proc.stdout.close()
                if thread.is_alive() or errors:
                    raise RuntimeError(f"path observation stream incomplete: {errors}")
            session["stats"] = json.loads(log.read_text().splitlines()[-1])["stats"]
            if not session["stats"]["flush_completed"]:
                raise RuntimeError("path observer did not flush")
        finally:
            # create 后尚未成功启动时 --rm 不会触发；按完整 ID 清理。
            removed = subprocess.run(
                ["docker", "rm", "-f", cid], capture_output=True, text=True, timeout=10
            )
            if removed.returncode and "No such container" not in removed.stderr:
                raise RuntimeError("observer cleanup failed: " + removed.stderr[:200])

    originals = {}
    for row in rows:
        if row["src_ip"] in ips and (row["dst_ip"], row["dst_port"]) == (peer, port):
            originals[row["src_ip"], row["src_port"]] = row
    session["conntrack_over_limit"] = max(0, len(originals) - 8)
    snapshots = []
    for row in list(originals.values())[:8]:
        try:
            nat = snapshot_on_node(node, row)
        except (RuntimeError, subprocess.TimeoutExpired):
            session["missing_conntrack"].append(
                {k: row[k] for k in ("src_ip", "src_port", "dst_ip", "dst_port")}
            )
            continue
        snapshots.append(nat)
    # 先获取短暂的 NAT 快照，再顺序上报，避免被 HTTP 队列延迟。
    for row in rows + snapshots:
        writer.request("POST", "/v1/events", row)
        session["conntrack" if row["event_type"] == "conntrack_observation" else "events"].append(
            row["event_id"]
        )
