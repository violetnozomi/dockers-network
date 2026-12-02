"""Fixed experiment: delay-free 100% loss only for TCP/18080 to the generated fixture Pod."""

import contextlib
import datetime as dt
import ipaddress
import json
import re

from cluster_lab import run


@contextlib.contextmanager
def handshake_loss(lab, node, sandbox):
    target = lab.obj("-n", lab.ns, "get", "pod", "sandbox-target")
    if target["metadata"]["labels"].get("app") != "sandbox-target":
        raise RuntimeError("test target identity mismatch")
    ip = ipaddress.ip_address(target["status"]["podIP"])
    if ip.version != 4:
        raise RuntimeError("the kind fault fixture expects an IPv4 Pod")
    path, inode = sandbox["netns_path"], sandbox["netns_inode"]
    if not re.fullmatch(r"/(?:var/)?run/netns/cni-[a-zA-Z0-9-]+", path):
        raise RuntimeError("unexpected CRI network namespace path")
    # 打开并校验命名空间文件描述符后传给 nsenter，避免被删后 PID/路径再次使用。
    checked = (
        "import os,subprocess,sys; fd=os.open(sys.argv[1],os.O_RDONLY); "
        "sys.exit(125) if os.fstat(fd).st_ino != int(sys.argv[2]) else None; "
        "sys.exit(subprocess.run(['nsenter','--net=/proc/self/fd/'+str(fd),'--','tc',*sys.argv[3:]],"
        "pass_fds=(fd,)).returncode)"
    )
    base = ["docker", "exec", node, "python3", "-c", checked, path, str(inode)]

    def tc(*args):
        return run(base + list(args), timeout=5)

    def state():
        return json.loads(tc("-s", "-j", "qdisc", "show", "dev", "eth0"))

    initial = state()
    if any(q["kind"] != "noqueue" for q in initial):
        raise RuntimeError("new owned Pod already has a configured eth0 qdisc")
    report = {
        "node": node,
        "netns_inode": inode,
        "interface": "eth0",
        "target_ip": str(ip),
        "target_port": 18080,
        "target_pod_uid": target["metadata"]["uid"],
        "initial": initial,
    }
    try:
        tc(
            "qdisc",
            "add",
            "dev",
            "eth0",
            "root",
            "handle",
            "71a0:",
            "prio",
            "bands",
            "3",
            "priomap",
            *["0"] * 16,
        )
        tc(
            "qdisc",
            "add",
            "dev",
            "eth0",
            "parent",
            "71a0:3",
            "handle",
            "71b0:",
            "netem",
            "loss",
            "100%",
        )
        tc(
            "filter",
            "add",
            "dev",
            "eth0",
            "parent",
            "71a0:",
            "protocol",
            "ip",
            "pref",
            "1",
            "flower",
            "ip_proto",
            "tcp",
            "dst_ip",
            str(ip),
            "dst_port",
            "18080",
            "flowid",
            "71a0:3",
        )
        report["drops_before"] = next(
            q["drops"] for q in state() if q["handle"] == "71b0:"
        )
        report["boot_id"] = sandbox["boot_id"]
        report["start"] = dt.datetime.now(dt.timezone.utc).isoformat()
        yield report
        report["observed"] = state()
        report["end"] = dt.datetime.now(dt.timezone.utc).isoformat()
        report["drops"] = next(
            q["drops"] for q in report["observed"] if q["handle"] == "71b0:"
        )
    finally:
        if any(q["handle"] == "71a0:" and q["kind"] == "prio" for q in state()):
            tc("qdisc", "del", "dev", "eth0", "root", "handle", "71a0:")
        report["restored"] = state()
