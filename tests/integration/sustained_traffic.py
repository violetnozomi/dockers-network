"""仅用于实验 netns，对每条新建连接核对接收字节数。"""

import argparse
import json
import resource
import socket
import socketserver
import threading
import time


BLOCK = b"x" * (256 * 1024)


class Receive(socketserver.BaseRequestHandler):
    def handle(self):
        n = 0
        self.request.settimeout(8)
        while chunk := self.request.recv(65536):
            n += len(chunk)
        self.request.sendall(n.to_bytes(8, "big"))


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 64


def clients(host, port, seconds, workers):
    results = []
    errors = []
    gate = threading.Barrier(workers + 1)

    def send():
        count = 0
        try:
            gate.wait()
            while time.monotonic() < deadline:
                with socket.create_connection((host, port), timeout=8) as conn:
                    conn.sendall(BLOCK)
                    conn.shutdown(socket.SHUT_WR)
                    with conn.makefile("rb") as reply:
                        if reply.read(8) != len(BLOCK).to_bytes(8, "big"):
                            raise RuntimeError("receiver byte count differs")
                    count += 1
            results.append(count)
        except Exception as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=send) for _ in range(workers)]
    for thread in threads:
        thread.start()
    start = time.monotonic()
    deadline = start + seconds
    gate.wait()
    for thread in threads:
        thread.join()
    if errors or len(results) != workers or min(results) == 0:
        raise RuntimeError(f"incomplete workers: {errors} {results}")
    usage = resource.getrusage(resource.RUSAGE_SELF)
    elapsed = time.monotonic() - start
    received = sum(results) * len(BLOCK)
    print(
        json.dumps(
            dict(
                transfer_seconds=elapsed,
                payload_bytes=received,
                connections_per_worker=results,
                payload_MiB_s=received / 2**20 / elapsed,
                client_cpu_seconds=usage.ru_utime + usage.ru_stime,
                client_peak_rss_kib=usage.ru_maxrss,
            )
        )
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["server", "client"])
    p.add_argument("address")
    p.add_argument("port", type=int)
    p.add_argument("seconds", type=int)
    p.add_argument("workers", type=int)
    a = p.parse_args()
    if a.role == "server":
        with Server((a.address, a.port), Receive) as server:
            print("listening", flush=True)
            server.serve_forever()
    else:
        clients(a.address, a.port, a.seconds, a.workers)
