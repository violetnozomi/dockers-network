"""在指定的独占 kind 节点上复用精确 Conntrack GET。"""

import io
import json
from pathlib import Path
import subprocess
import zipfile


def snapshot_on_node(node, original):
    # 此 kind 节点提供 Python 和 conntrack-tools。将与运行环境相同的查询入口放入临时 zipapp。
    root = Path(__file__).resolve().parents[1]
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
