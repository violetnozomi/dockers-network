"""Thread-bounded HTTP interface for the single-instance evidence store."""

import argparse
import hmac
import ipaddress
import json
import os
import sqlite3
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .store import MAX_BODY, Conflict, EvidenceStore, InputError, UnknownTask


class EvidenceServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, store, ingest_token, read_token, tls_context):
        self.store = store
        self.tokens = {"POST": ingest_token, "GET": read_token}
        self.tls = tls_context
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def process_request(self, sock, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(sock)
            return
        try:
            super().process_request(sock, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, sock, address):
        try:
            sock.settimeout(10)
            if self.tls:
                sock = self.tls.wrap_socket(sock, server_side=True)
            super().process_request_thread(sock, address)
        except (OSError, ssl.SSLError):
            sock.close()
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "sandbox-net/1"

    def reply(self, code, body):
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def authenticate(self):
        token = self.server.tokens[self.command]
        if not token:
            return True
        given = self.headers.get("Authorization", "").encode()
        return hmac.compare_digest(given, ("Bearer " + token).encode())

    def do_GET(self):
        self.handle_api()

    def do_POST(self):
        self.handle_api()

    def handle_api(self):
        try:
            target = urlsplit(self.path)
            if self.command == "GET" and target.path == "/healthz":
                self.reply(200, {"status": "ok"})
                return
            if not self.authenticate():
                self.reply(401, {"error": "invalid credentials"})
                return
            if self.command == "POST":
                self.post(target)
            else:
                self.get(target)
        except Conflict as exc:
            self.reply(409, {"error": str(exc)})
        except UnknownTask:
            self.reply(404, {"error": "unknown task"})
        except (ValueError, RecursionError, OverflowError) as exc:
            self.reply(400, {"error": str(exc)[:256]})
        except sqlite3.Error as exc:
            print("SQLite request failed:", exc, file=sys.stderr, flush=True)
            self.reply(503, {"error": "database busy, full, or query work limit reached"})

    def post(self, target):
        methods = {
            "/v1/events": self.server.store.add_event,
            "/v1/pods": self.server.store.add_pod,
            "/v1/coverage": self.server.store.add_coverage,
        }
        if target.path not in methods or target.query:
            self.reply(404, {"error": "unknown endpoint"})
            return
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            self.reply(411, {"error": "one Content-Length required"})
            return
        length = int(self.headers["Content-Length"])
        if not 0 < length <= MAX_BODY:
            self.reply(413, {"error": "JSON body too large or empty"})
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(415, {"error": "expected application/json"})
            return
        data = self.rfile.read(length)
        if len(data) != length:
            raise InputError("incomplete JSON body")
        body = json.loads(data)
        created = methods[target.path](body)
        self.reply(
            201 if created else 200, {"api_version": "v1", "status": "stored" if created else "duplicate"}
        )

    def get(self, target):
        params = parse_qs(target.query, keep_blank_values=True, strict_parsing=True, max_num_fields=3)
        if params.keys() - {"start", "end", "limit"} or any(len(v) != 1 for v in params.values()):
            raise InputError("unknown or repeated query parameter")
        query = {k: v[0] for k, v in params.items()}
        if "limit" in query:
            query["limit"] = int(query["limit"])
        parts = target.path.split("/")
        if parts == ["", "v1", "tasks"]:
            self.reply(200, self.server.store.list_tasks(**query))
        elif (
            len(parts) == 5
            and parts[:3] == ["", "v1", "tasks"]
            and parts[4] in ("timeline", "quality", "diagnosis", "connections")
        ):
            self.reply(200, self.server.store.query(parts[3], parts[4], **query))
        else:
            self.reply(404, {"error": "unknown endpoint"})

    def log_request(self, code="-", size="-"):
        # 不逐行记录高频上报，也不把用户查询和凭证写进日志。
        if isinstance(code, int) and code >= 500:
            print(f"HTTP {self.command} {code}", file=sys.stderr, flush=True)


def make_server(store, host, port, *, ingest_token="", read_token="", tls_context=None):
    loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    if bool(ingest_token) != bool(read_token) or (read_token and read_token == ingest_token):
        raise ValueError("configure different ingestion and read credentials")
    if not loopback and (not tls_context or not read_token):
        raise ValueError("non-loopback listener requires TLS and both credentials")
    return EvidenceServer((host, port), store, ingest_token, read_token, tls_context)


def main():
    parser = argparse.ArgumentParser(description="SQLite WAL sandbox-net evidence service")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", required=True)
    parser.add_argument("--retention-days", type=int, default=7)
    parser.add_argument("--clock-skew-ms", type=int, default=1000)
    parser.add_argument("--watch-ttl-seconds", type=int, default=90)
    parser.add_argument("--max-db-mib", type=int, default=512)
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    args = parser.parse_args()
    try:
        if bool(args.tls_cert) != bool(args.tls_key):
            raise ValueError("provide both TLS certificate and key")
        context = None
        if args.tls_cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.tls_cert, args.tls_key)
        store = EvidenceStore(
            args.db,
            retention_days=args.retention_days,
            clock_skew_ms=args.clock_skew_ms,
            watch_ttl_seconds=args.watch_ttl_seconds,
            max_db_mib=args.max_db_mib,
        )
        store.prune()
        server = make_server(
            store,
            args.host,
            args.port,
            tls_context=context,
            ingest_token=os.environ.get("SANDBOX_NET_INGEST_TOKEN", ""),
            read_token=os.environ.get("SANDBOX_NET_READ_TOKEN", ""),
        )
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(2, f"{exc}\n")

    stop = threading.Event()

    def clean():
        while not stop.wait(60):
            try:
                store.prune()
            except sqlite3.Error as exc:
                print("retention cleanup failed:", exc, file=sys.stderr, flush=True)

    worker = threading.Thread(target=clean, daemon=True)
    worker.start()
    try:
        with server:
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        worker.join()


if __name__ == "__main__":
    main()
