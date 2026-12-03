#!/usr/bin/env python3
"""Private two-node kind lab. Mutations require its private kubeconfig and recorded cluster UID."""

import argparse
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from controlplane.shipper import live_ports
from task_probe import OPEN_PORT, CLOSED_PORT

DEFAULT_PORTS = f"{OPEN_PORT},{CLOSED_PORT}"
IMAGE = "sandbox-net:mvp-v2"
NODE_IMAGE = "kindest/node:v1.32.2@sha256:f226345927d7e348497136874b6d207e0b32cc52154ad8323129352923a3142f"
KUBECTL_SHA = "4f6a959dcc5b702135f8354cc7109b542a2933c46b808b248a214c1f69f817ea"
SYSTEM = "sandbox-net-system"
PREFIX = "sandbox-net-lab-"


def run(cmd, *, data=None, timeout=180, capture=True, env=None):
    result = subprocess.run(
        cmd,
        input=data,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        timeout=timeout,
        env=env,
    )
    if result.returncode:
        # 命令可能带文件路径，不打印 Secret 请求的输入或敏感响应。
        raise RuntimeError(
            f"{cmd[0]} {cmd[1]} failed ({result.returncode}): {(result.stderr or '')[-1400:]}"
        )
    return result.stdout or ""


def install_signal_handler():
    def stop(signum, _frame):
        signal.signal(signum, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)


def kind_env():
    # kind 管理的本地节点和 API 流量留在本机，镜像获取由 Docker daemon 处理。
    return {
        k: v
        for k, v in os.environ.items()
        if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")
    }


def build():
    kubectl = shutil.which("kubectl")
    if (
        not kubectl
        or hashlib.sha256(Path(kubectl).read_bytes()).hexdigest() != KUBECTL_SHA
    ):
        raise RuntimeError(
            "image build requires official linux/amd64 kubectl v1.32.2 on PATH (digest checked)"
        )
    with tempfile.TemporaryDirectory(prefix="sandbox-net-build-") as tmp:
        dst = Path(tmp)
        go_env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64")
        for binary, package in (
            ("sandbox-net", "collector"),
            ("path-observer", "path-observer"),
        ):
            subprocess.run(
                [
                    "go",
                    "build",
                    "-buildvcs=false",
                    "-trimpath",
                    "-o",
                    str(dst / binary),
                    "./cmd/" + package,
                ],
                cwd=ROOT,
                env=go_env,
                check=True,
            )
        shutil.copy2(kubectl, dst / "kubectl")
        for binary in ("sandbox-net", "path-observer", "kubectl"):
            (dst / binary).chmod(0o755)
        shutil.copy2(ROOT / "deploy/Dockerfile", dst / "Dockerfile")
        shutil.copy2(ROOT / "scripts/task_probe.py", dst / "task_probe.py")
        shutil.copytree(
            ROOT / "controlplane",
            dst / "controlplane",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        run(
            ["docker", "build", "--network=none", "-t", IMAGE, str(dst)],
            capture=False,
            timeout=300,
        )


class Lab:
    def __init__(self, state):
        self.state = Path(state).resolve()
        self.meta = json.loads((self.state / "lab.json").read_text())
        self.name = self.meta["cluster"]
        if not re.fullmatch(PREFIX + "[0-9a-f]{8}", self.name):
            raise RuntimeError("invalid lab cluster name")
        self.ns = "sandbox-net-task-" + self.name.removeprefix(PREFIX)
        self.ctx = "kind-" + self.name
        self.config = self.state / "kubeconfig"
        self.k = ["kubectl", "--kubeconfig", str(self.config), "--context", self.ctx]

    def kubectl(self, *args, data=None, timeout=60):
        return run(self.k + list(args), data=data, timeout=timeout, env=kind_env())

    def obj(self, *args):
        return json.loads(self.kubectl(*args, "-o", "json"))

    def verify(self, require_namespace=True):
        if (
            not self.config.is_file()
            or self.kubectl("config", "current-context").strip() != self.ctx
        ):
            raise RuntimeError("private kubeconfig context mismatch")
        current = self.obj("get", "namespace", "kube-system")["metadata"]["uid"]
        if current != self.meta.get("kube_system_uid"):
            raise RuntimeError("private cluster identity mismatch")
        if require_namespace:
            for namespace in (SYSTEM, self.ns):
                obj = self.obj("get", "namespace", namespace)["metadata"]
                if (
                    obj["labels"].get("sandbox-net/lab") != self.name
                    or obj["uid"] != self.meta["namespaces"][namespace]
                ):
                    raise RuntimeError("lab namespace ownership mismatch")

    def save(self):
        target = self.state / "lab.json"
        tmp = target.with_suffix(".new")
        tmp.write_text(json.dumps(self.meta, indent=2) + "\n")
        tmp.replace(target)

    def create(self, obj, namespace=None):
        args = ["-n", namespace] if namespace else []
        return json.loads(
            self.kubectl(*args, "create", "-f", "-", "-o", "json", data=json.dumps(obj))
        )

    def install(self):
        self.verify(require_namespace=False)
        self.meta["namespaces"] = {}
        for namespace in (SYSTEM, self.ns):
            labels = {"sandbox-net/lab": self.name}
            if namespace == self.ns:
                labels["pod-security.kubernetes.io/enforce"] = "restricted"
            obj = self.create(
                {
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {"name": namespace, "labels": labels},
                }
            )
            self.meta["namespaces"][namespace] = obj["metadata"]["uid"]
        self.save()
        self.verify()
        issue_credentials(self)
        self.create(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "sandbox-settings"},
                "data": {"namespace": self.ns, "tcp-ports": self.meta["tcp_ports"]},
            },
            SYSTEM,
        )
        self.kubectl(
            "-n", self.ns, "create", "-f", str(ROOT / "deploy/watcher-rbac.yaml")
        )
        self.kubectl(
            "-n", SYSTEM, "create", "-f", str(ROOT / "deploy/controlplane.yaml")
        )
        # kind 的两个逻辑节点共用一个内核，挂一份全局 tracepoint。
        self.kubectl("label", "node", self.name + "-worker", "sandbox-net/observe=true")
        self.kubectl("-n", SYSTEM, "create", "-f", str(ROOT / "deploy/collector.yaml"))
        self.kubectl("-n", SYSTEM, "rollout", "status", "daemonset/node-collector", "--timeout=120s", timeout=130)
        install_fixture(self)
        for name in ("evidence", "pod-watcher"):
            self.kubectl(
                "-n",
                SYSTEM,
                "rollout",
                "status",
                "deployment/" + name,
                "--timeout=120s",
                timeout=130,
            )

    @contextlib.contextmanager
    def evidence_url(self):
        args = self.k + [
            "-n",
            SYSTEM,
            "port-forward",
            "--address=127.0.0.1",
            "service/evidence",
            ":8443",
        ]
        with (
            tempfile.TemporaryFile() as errors,
            subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=errors, env=kind_env()
            ) as proc,
        ):
            try:
                with selectors.DefaultSelector() as poll:
                    poll.register(proc.stdout, selectors.EVENT_READ)
                    if not poll.select(12):
                        raise RuntimeError("evidence port-forward timed out")
                line = proc.stdout.readline().decode()
                port = re.fullmatch(
                    r"Forwarding from 127\.0\.0\.1:(\d+) -> 8443\s*", line
                )
                if not port:
                    errors.seek(0)
                    raise RuntimeError(
                        "evidence port-forward failed: "
                        + errors.read(400).decode(errors="replace")
                    )
                yield f"https://127.0.0.1:{port.group(1)}"
            finally:
                proc.terminate()
                try:
                    proc.wait(4)
                except subprocess.TimeoutExpired:
                    proc.kill()


def issue_credentials(lab):
    state = lab.state
    key, cert = state / "tls.key", state / "ca.crt"
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "7",
            "-sha256",
            "-subj",
            "/CN=evidence.sandbox-net-system.svc",
            "-addext",
            "subjectAltName=DNS:evidence.sandbox-net-system.svc,DNS:localhost,IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ]
    )
    for access in ("writer", "reader"):
        token = secrets.token_urlsafe(32)
        (state / (access + ".token")).write_text(token)
        lab.create(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "evidence-" + access},
                "type": "Opaque",
                "stringData": {"token": token},
            },
            SYSTEM,
        )
    lab.create(
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "evidence-tls"},
            "type": "kubernetes.io/tls",
            "data": {
                "tls.crt": base64.b64encode(cert.read_bytes()).decode(),
                "tls.key": base64.b64encode(key.read_bytes()).decode(),
            },
        },
        SYSTEM,
    )
    key.unlink()
    lab.create(
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "evidence-ca"},
            "data": {"ca.crt": cert.read_text()},
        },
        SYSTEM,
    )


def pod_security():
    return {
        "runAsNonRoot": True,
        "runAsUser": 65532,
        "runAsGroup": 65532,
        "seccompProfile": {"type": "RuntimeDefault"},
    }


def container_security():
    return {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }


def install_fixture(lab):
    labels = {"app": "sandbox-target"}
    lab.create(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "sandbox-target", "labels": labels},
            "spec": {
                "automountServiceAccountToken": False,
                "nodeName": lab.name + "-worker",
                "securityContext": pod_security(),
                "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "1Mi"}}],
                "containers": [
                    {
                        "name": "server",
                        "image": IMAGE,
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["python3", "/app/task_probe.py", "serve"],
                        "securityContext": container_security(),
                        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                        "readinessProbe": {
                            "exec": {"command": ["test", "-f", "/tmp/ready"]},
                            "periodSeconds": 2,
                        },
                    }
                ],
            },
        },
        lab.ns,
    )
    for name in ("sandbox-target", "sandbox-target-peer"):
        ports = [{"name": "http", "port": 18080}, {"name": "closed", "port": 18081}]
        extra = lab.meta.get("service_port")
        if extra and name == "sandbox-target":
            ports.append({"name": "agent", "port": extra, "targetPort": OPEN_PORT})
        spec = {"selector": labels, "ports": ports}
        if name.endswith("-peer"):
            spec["clusterIP"] = "None"
        lab.create(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": name},
                "spec": spec,
            },
            lab.ns,
        )
    lab.kubectl(
        "-n",
        lab.ns,
        "wait",
        "--for=condition=Ready",
        "pod/sandbox-target",
        "--timeout=90s",
        timeout=100,
    )


def external_node_storage(lab, parent, config):
    root = parent.resolve() / lab.name
    root.mkdir(mode=0o700)
    owner = secrets.token_hex(24)
    (root / ".owner").write_text(owner)
    lab.meta.update(node_storage=str(root), storage_owner=owner)
    lab.save()
    for node in config["nodes"]:
        folder = root / node["role"]
        folder.mkdir()
        mount = "type=bind,src=" + str(folder) + ",dst=/owned"
        # 挂载空目录会遮住 kind 镜像预装的 Kubernetes 镜像，先复制固定摘要的原始内容。
        run(
            [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--mount",
                mount,
                "--entrypoint",
                "/bin/cp",
                NODE_IMAGE,
                "-a",
                "/var/lib/containerd/.",
                "/owned/",
            ],
            timeout=240,
        )
        node["extraMounts"] = [
            {"hostPath": str(folder), "containerPath": "/var/lib/containerd"}
        ]
    config["kubeadmConfigPatches"] = [
        "kind: KubeletConfiguration\nevictionHard:\n  nodefs.available: 250Mi\n  imagefs.available: 250Mi\n  nodefs.inodesFree: 1%\n"
    ]


def clean_storage(lab):
    if "node_storage" not in lab.meta:
        return
    root = Path(lab.meta["node_storage"])
    if (
        root.is_symlink()
        or root.name != lab.name
        or (root / ".owner").read_text() != lab.meta["storage_owner"]
    ):
        raise RuntimeError("external storage ownership mismatch")
    for role in ("worker", "control-plane"):
        folder = root / role
        if folder.is_symlink():
            raise RuntimeError("unexpected external node storage symlink")
        if folder.is_dir():
            run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network=none",
                    "--mount",
                    "type=bind,src=" + str(folder) + ",dst=/owned",
                    "--entrypoint",
                    "/usr/bin/find",
                    NODE_IMAGE,
                    "/owned",
                    "-xdev",
                    "-mindepth",
                    "1",
                    "-delete",
                ],
                timeout=120,
            )
            folder.rmdir()
    (root / ".owner").unlink()
    root.rmdir()


def clean_network(lab):
    network_id = lab.meta.get("network_id")
    if network_id:
        info = json.loads(run(["docker", "network", "inspect", network_id]))[0]
        if (
            info["Name"] != lab.name
            or info["Labels"].get("sandbox-net.lab") != lab.name
        ):
            raise RuntimeError("lab Docker network identity mismatch")
        run(["docker", "network", "rm", network_id])


def up(state, storage=None, ports=DEFAULT_PORTS, service_port=None):
    selected = live_ports(ports, 8443)
    if service_port is not None and (service_port in (OPEN_PORT, CLOSED_PORT) or service_port not in selected):
        raise ValueError("additional fixture Service port must be distinct and included in --ports")
    if state.exists():
        raise RuntimeError("up requires a new private state directory")
    state.mkdir(mode=0o700, parents=True)
    name = PREFIX + secrets.token_hex(4)
    (state / "lab.json").write_text(json.dumps({"cluster": name, "tcp_ports": ",".join(map(str, sorted(selected))), "service_port": service_port}))
    lab = Lab(state)
    existing = run(["kind", "get", "clusters"], env=kind_env()).splitlines()
    if name in existing:
        raise RuntimeError("randomly generated cluster already exists")
    config = {
        "kind": "Cluster",
        "apiVersion": "kind.x-k8s.io/v1alpha4",
        "nodes": [{"role": "control-plane"}, {"role": "worker"}],
    }
    lab.meta["network_id"] = run(
        [
            "docker",
            "network",
            "create",
            "--driver=bridge",
            "--label",
            "sandbox-net.lab=" + name,
            name,
        ]
    ).strip()
    lab.save()
    env = dict(kind_env(), KIND_EXPERIMENTAL_DOCKER_NETWORK=name)
    try:
        if storage:
            external_node_storage(lab, storage, config)
        (state / "kind.json").write_text(json.dumps(config))
        run(
            [
                "kind",
                "create",
                "cluster",
                "--name",
                name,
                "--image",
                NODE_IMAGE,
                "--kubeconfig",
                str(lab.config),
                "--config",
                str(state / "kind.json"),
                "--wait",
                "120s",
            ],
            env=env,
            capture=False,
            timeout=360,
        )
        lab.meta["kube_system_uid"] = lab.obj("get", "namespace", "kube-system")[
            "metadata"
        ]["uid"]
        lab.save()
        run(
            ["kind", "load", "docker-image", IMAGE, "--name", name],
            env=kind_env(),
            capture=False,
            timeout=220,
        )
        lab.install()
    except BaseException:
        # 此调用独占刚创建的随机名；启动中断时清理其已产生的节点。
        run(
            [
                "kind",
                "delete",
                "cluster",
                "--name",
                name,
                "--kubeconfig",
                str(lab.config),
            ],
            env=kind_env(),
            capture=False,
        )
        clear_credentials(lab)
        clean_storage(lab)
        clean_network(lab)
        raise
    return lab


def down(lab):
    lab.verify(require_namespace=False)
    run(
        [
            "kind",
            "delete",
            "cluster",
            "--name",
            lab.name,
            "--kubeconfig",
            str(lab.config),
        ],
        env=kind_env(),
        capture=False,
    )
    clear_credentials(lab)
    clean_storage(lab)
    clean_network(lab)


def clear_credentials(lab):
    for f in ("writer.token", "reader.token", "ca.crt", "tls.key", "kubeconfig"):
        (lab.state / f).unlink(missing_ok=True)


def main():
    install_signal_handler()
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "up", "down", "demo"))
    parser.add_argument(
        "--state", type=Path, help="private lab directory, mandatory except for build"
    )
    parser.add_argument(
        "--node-storage",
        type=Path,
        help="existing scratch filesystem for two private containerd directories",
    )
    parser.add_argument("--ports", default=os.getenv("SANDBOX_NET_PORTS") or DEFAULT_PORTS,
                        help="comma-separated TCP application ports for the resident collector")
    parser.add_argument("--service-port", type=int, help="extra fixture Service port forwarded to TCP/18080")
    args = parser.parse_args()
    if args.action == "build":
        build()
        return
    if args.state is None:
        parser.error("--state is required")
    state = args.state.resolve()
    if args.action == "down":
        down(Lab(state))
        return
    lab = up(state, args.node_storage, args.ports, args.service_port)
    if args.action == "up":
        print(
            json.dumps({"context": lab.ctx, "namespace": lab.ns, "state": str(state)})
        )
        return
    try:
        with subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "scripts/task.py"),
                "demo",
                "--state",
                str(state),
            ]
        ) as child:
            try:
                code = child.wait()
            except BaseException:
                child.terminate()
                try:
                    child.wait(20)
                except subprocess.TimeoutExpired:
                    child.kill()
                raise
            if code:
                raise RuntimeError(f"task demonstration exited {code}")
    finally:
        down(lab)


if __name__ == "__main__":
    main()
