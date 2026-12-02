"""真实 HTTP、持久化和模型工具调用协议；模型端在本机提供固定回复。"""

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from controlplane.assistant import assist
from controlplane.client import Client
from controlplane.server import make_server
from controlplane.store import EvidenceStore


class RoundTrip(unittest.TestCase):
    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            thread.join()
            server.server_close()

        self.addCleanup(stop)
        return "http://127.0.0.1:" + str(server.server_port)

    def test_replay_and_scoped_http_tool_call(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        server = make_server(
            EvidenceStore(Path(tmp.name) / "events.db"),
            "127.0.0.1",
            0,
            ingest_token="fixture-write",
            read_token="fixture-read",
        )
        url = self.serve(server)
        row = {
            "event_type": "task_probe",
            "event_id": "test-socket-1",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "task/adapter",
            "node": "lab",
            "pod_uid": "test-pod",
            "run_id": "run-one",
            "outcome": "refused",
            "dst_ip": "192.0.2.9",
            "dst_port": 18081,
            "protocol": "TCP",
        }
        # 同一 JSON 经过命令行入口重放两次，数据库只保留一条原始记录。
        for _ in range(2):
            run = subprocess.run(
                [sys.executable, "-m", "controlplane.shipper"],
                input=json.dumps(row) + "\n",
                env={
                    **os.environ,
                    "SANDBOX_NET_URL": url,
                    "SANDBOX_NET_TOKEN": "fixture-write",
                    "SANDBOX_NET_PORTS": "",
                },
                text=True,
                capture_output=True,
                timeout=8,
            )
            self.assertEqual(0, run.returncode, run.stderr)
        seen = []

        class Model(BaseHTTPRequestHandler):
            def do_POST(self):
                content = json.loads(
                    self.rfile.read(int(self.headers["Content-Length"]))
                )
                seen.append((self.path, self.headers.get("Authorization"), content))
                if len(seen) == 1:
                    fn, args = "task_timeline", {}
                else:
                    fn, args = (
                        "finish",
                        {
                            "kinds": ["connection_refused"],
                            "evidence_ids": ["test-socket-1"],
                        },
                    )
                data = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "tool_calls": [
                                        {
                                            "type": "function",
                                            "id": "c" + str(len(seen)),
                                            "function": {
                                                "name": fn,
                                                "arguments": json.dumps(args),
                                            },
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        endpoint = self.serve(ThreadingHTTPServer(("127.0.0.1", 0), Model))
        reader = Client(url, "fixture-read")
        llm = Client(endpoint + "/v1", "fixture-model")
        self.addCleanup(reader.close)
        self.addCleanup(llm.close)
        result = assist(reader, "run-one", {"limit": 20}, (llm, "fake-model"))
        self.assertEqual("model_assisted", result["mode"])
        self.assertEqual(["test-socket-1"], result["selection"]["evidence_ids"])
        self.assertEqual(2, len(seen))
        self.assertTrue(
            all(
                p == "/v1/chat/completions" and token == "Bearer fixture-model"
                for p, token, _ in seen
            )
        )
        content = json.loads(seen[1][2]["messages"][-1]["content"])
        self.assertEqual(1, len(content))
        self.assertEqual("refused", content[0]["outcome"])
