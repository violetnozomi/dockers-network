"""The sealed task adapter. Only two service names in the Pod's own namespace are reachable by this program."""

import argparse
import datetime as dt
import errno
import json
import os
from pathlib import Path
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


OPEN_PORT, CLOSED_PORT = 18080, 18081
MODES = ("dns", "tcp", "http", "refused", "timeout")
TARGETS = {"service": "sandbox-target", "pod": "sandbox-target-peer"}


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"ok\n")


def run(mode, target, port=None):
    seq = 0
    common = {
        "event_type": "task_probe",
        "source": "kubernetes/task-probe",
        "node": os.environ["NODE_NAME"],
        "pod_uid": os.environ["POD_UID"],
        "run_id": os.environ["RUN_ID"],
    }

    def emit(outcome, detail, **fields):
        nonlocal seq
        seq += 1
        at = (
            dt.datetime.now(dt.timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
        event = dict(
            common,
            event_id=f"{common['pod_uid']}-{seq}",
            timestamp=at,
            outcome=outcome,
            detail=detail,
            **fields,
        )
        print(json.dumps(event, separators=(",", ":")), flush=True)

    host = f"{TARGETS[target]}.{os.environ['POD_NAMESPACE']}.svc"
    port = port or (CLOSED_PORT if mode == "refused" else OPEN_PORT)
    fields = {}
    emit("started", f"{mode} {host}")
    try:
        address = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0]
        family, _, _, _, remote = address
        fields = {"dst_ip": remote[0], "dst_port": port, "protocol": "tcp"}
        if mode == "dns":
            emit("success", f"resolved {host} to {remote[0]}")
        else:
            with socket.socket(family, socket.SOCK_STREAM) as conn:
                try:
                    conn.settimeout(3)
                    conn.connect(remote)
                    fields.update(
                        src_ip=conn.getsockname()[0], src_port=conn.getsockname()[1]
                    )
                    if mode == "http":
                        conn.sendall(
                            f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii")
                        )
                        with conn.makefile("rb") as response:
                            status = response.readline(128).split()
                        if len(status) < 2 or status[1] != b"200":
                            raise ValueError("unexpected HTTP status line")
                    emit(
                        "success",
                        "HTTP 200"
                        if mode == "http"
                        else "TCP connect returned success",
                        **fields,
                    )
                finally:
                    local = conn.getsockname()
                    if local[1] and local[0] not in ("0.0.0.0", "::"):
                        fields.update(src_ip=local[0], src_port=local[1])
    except socket.gaierror as e:
        emit("dns_error", f"getaddrinfo({host}): {e}")
    except ConnectionRefusedError as e:
        emit("refused", f"connect returned ECONNREFUSED (errno {e.errno})", **fields)
    except TimeoutError as e:
        emit("timeout", f"socket operation timed out: {e}", **fields)
    except (OSError, ValueError) as e:
        outcome = (
            "route_error"
            if getattr(e, "errno", None) in (errno.ENETUNREACH, errno.EHOSTUNREACH)
            else "error"
        )
        emit(outcome, str(e), **fields)
    finally:
        emit("finished", f"{mode} complete")


def wait_gate(name):
    deadline = time.monotonic() + 35
    while not Path("/tmp", name).exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("trusted task runner gate expired")
        time.sleep(0.1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve",) + MODES)
    parser.add_argument(
        "--sync",
        action="store_true",
        help="wait for the trusted runner before and after the probe",
    )
    parser.add_argument("--target", choices=tuple(TARGETS), default="service")
    parser.add_argument("--port", type=int, choices=range(1, 65536), metavar="PORT")
    args = parser.parse_args()
    if args.mode == "serve":
        with ThreadingHTTPServer(("0.0.0.0", OPEN_PORT), Fixture) as server:
            Path("/tmp/ready").touch()
            server.serve_forever()
    else:
        if args.sync:
            wait_gate("start")
        run(args.mode, args.target, args.port)
        if args.sync:
            wait_gate("exit")
