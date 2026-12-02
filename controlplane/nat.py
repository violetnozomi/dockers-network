"""在当前网络命名空间只读查询一个精确的 TCP 连接跟踪条目。"""

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import xml.etree.ElementTree as ET

from .shipper import envelope


def parse_conntrack(xml):
    # 1.4.7 单条 GET 输出完整的 flow，外层 conntrack 可能缺结束标签。
    parser = ET.XMLPullParser(events=["end"])
    parser.feed(xml)
    flows = [node for _, node in parser.read_events() if node.tag == "flow"]
    if len(flows) != 1:
        raise ValueError("expected one complete conntrack flow")
    result = {}
    for meta in flows[0].findall("meta"):
        direction = meta.get("direction")
        if direction not in ("original", "reply"):
            continue
        l3, l4 = meta.find("layer3"), meta.find("layer4")
        if (
            direction in result
            or l3 is None
            or l4 is None
            or l4.get("protoname") != "tcp"
        ):
            raise ValueError("invalid conntrack tuple")
        result[direction] = {
            "src_ip": str(ipaddress.ip_address(l3.findtext("src"))),
            "dst_ip": str(ipaddress.ip_address(l3.findtext("dst"))),
            "src_port": int(l4.findtext("sport")),
            "dst_port": int(l4.findtext("dport")),
            "protocol": "tcp",
        }
    if len(result) != 2:
        raise ValueError("missing original or reply tuple")
    return result


def snapshot(src, dst, sport, dport):
    a, b = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if a.version != b.version or not (0 < sport <= 65535 and 0 < dport <= 65535):
        raise ValueError("invalid original TCP tuple")
    command = [
        "conntrack",
        "-G",
        "-p",
        "tcp",
        "-s",
        str(a),
        "-d",
        str(b),
        "--sport",
        str(sport),
        "--dport",
        str(dport),
        "-o",
        "xml",
    ]
    data = subprocess.run(
        command, capture_output=True, text=True, timeout=4, check=True
    )
    observed_at = datetime.now(timezone.utc).isoformat()
    boot_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    tuples = parse_conntrack(data.stdout)
    expected = {
        "src_ip": str(a),
        "src_port": sport,
        "dst_ip": str(b),
        "dst_port": dport,
        "protocol": "tcp",
    }
    if tuples["original"] != expected:
        raise ValueError("original tuple does not match request")
    reply = tuples["reply"]
    translated = (
        reply["src_ip"],
        reply["src_port"],
        reply["dst_ip"],
        reply["dst_port"],
    ) != (str(b), dport, str(a), sport)
    return envelope(
        {
            **expected,
            **tuples,
            "protocol": "TCP",
            "event_type": "conntrack_observation",
            "source": "netfilter/conntrack_get",
            "timestamp": observed_at,
            "boot_timestamp_ns": boot_ns,
            "node": os.getenv("NODE_NAME") or socket.gethostname(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "observer_netns": os.stat("/proc/self/ns/net").st_ino,
            "translated": translated,
        }
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("src_ip")
    p.add_argument("src_port", type=int)
    p.add_argument("dst_ip")
    p.add_argument("dst_port", type=int)
    a = p.parse_args()
    try:
        print(json.dumps(snapshot(a.src_ip, a.dst_ip, a.src_port, a.dst_port)))
    except (ValueError, OSError, subprocess.SubprocessError, ET.ParseError) as e:
        p.exit(1, f"conntrack evidence unavailable: {e}\n")


if __name__ == "__main__":
    main()
