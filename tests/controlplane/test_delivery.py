import io
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr
from controlplane.assistant import assist, main as assistant_main
from controlplane.client import Client, RequestError
from controlplane.shipper import Sender, envelope, lines, live_ports, matches_ports, ports


class Fake:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.calls = []

    def close(self):
        pass

    def request(self, method, path, data=None, *, timeout=None):
        self.calls.append((method, path, data))
        result = next(self.responses)
        if isinstance(result, Exception):
            raise result
        return result


def tool(name, arguments):
    return {
        "choices": [
            {
                "message": {
                    "tool_calls": [
                        {
                            "id": "test",
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": json.dumps(arguments),
                            },
                        }
                    ]
                }
            }
        ]
    }


WINDOW = {"start": "2026-12-02T00:00:00.000000007Z", "end": "2026-12-02T00:00:01.000000009Z"}


class DeliveryTests(unittest.TestCase):
    def test_queue_full_retry_uses_identical_id_and_drains(self):
        c = Fake(ConnectionResetError(), {})
        s = Sender(c, 1, 3, 2)
        s.offer({"event_type": "x", "node": "n"})
        s.offer({"event_type": "y", "node": "n"})
        s.finish()
        s.run()
        self.assertEqual(1, s.incoming["queue_drops"])
        self.assertEqual(1, s.outgoing["acknowledged"])
        self.assertEqual(c.calls[0], c.calls[1])
        self.assertEqual(envelope({"node": "n", "event_type": "x"}), c.calls[0][2])

    def test_failed_acks_are_visible(self):
        c = Fake(RequestError(403, "forbidden"))
        s = Sender(c, 2, 3, 2)
        s.offer({"event_type": "x"})
        s.finish()
        s.run()
        self.assertEqual(1, s.outgoing["unconfirmed"])
        self.assertEqual(1, len(c.calls))

    def test_line_limit_recovers_and_http_is_local(self):
        self.assertEqual(
            [None, b"{}\n"], list(lines(io.BytesIO(b"x" * 70000 + b"\n{}\n")))
        )
        self.assertEqual({18080, 18081}, ports("18080,18081"))
        with self.assertRaises(ValueError):
            Client("http://example.com", "token")

    def test_live_port_filter_excludes_transport_in_both_directions(self):
        selected = live_ports("18080,18081,443,8080,37001", 8443)
        for src, dst, expected in ((32100, 18080, True), (18081, 32100, True), (443, 32100, True),
                                   (32100, 8080, True), (37001, 8443, False), (8443, 37001, False),
                                   (32100, 81, False)):
            self.assertEqual(matches_ports({"src_port": src, "dst_port": dst}, selected, 8443), expected)
        for bad in ("", "443,8443", "0", "65536", "443,abc"):
            with self.assertRaises(ValueError):
                live_ports(bad, 8443)

    def test_read_tools_scope_and_reference_validation(self):
        d = {"window": WINDOW, "candidates": [{"kind": "connection_refused", "evidence_ids": ["a"]}]}
        c = Fake(d, {"events": [{"event_id": "a", "raw": {"outcome": "refused"}}]})
        m = Fake(
            tool("task_timeline", {}),
            tool("finish", {"kinds": ["connection_refused"], "evidence_ids": ["a"]}),
        )
        audit = []
        result = assist(c, "run-1", {"limit": 10}, (m, "test"), audit.append)
        self.assertEqual("model_assisted", result["mode"])
        self.assertTrue(
            all(path.startswith("/v1/tasks/run-1/") for _, path, _ in c.calls)
        )
        self.assertEqual(["task_timeline", "finish"], [a["tool"] for a in audit])
        for bad in [
            tool("task_timeline", {"run_id": "another"}),
            tool("exec", {}),
            tool("finish", {"kinds": ["connection_refused"], "evidence_ids": ["fake"]}),
        ]:
            with self.assertRaises(ValueError):
                assist(Fake(d), "run-1", {}, (Fake(bad), "test"))

    def test_all_tools_reuse_server_window_and_do_not_change_input(self):
        for initial in ({"limit": 7}, {"start": WINDOW["start"], "limit": 7}):
            reader = Fake({"window": WINDOW}, {}, {}, {})
            model = Fake(tool("task_timeline", {}), tool("task_connections", {}), tool("task_quality", {}),
                         tool("finish", {"kinds": [], "evidence_ids": []}))
            audit = []
            assist(reader, "task", initial.copy(), (model, "test"), audit.append)
            queries = [parse_qs(urlsplit(path).query) for _, path, _ in reader.calls]
            self.assertEqual(queries[0], {k: [str(v)] for k, v in initial.items()})
            fixed = dict(limit=7, **WINDOW)
            self.assertEqual(queries[1:], [{k: [str(v)] for k, v in fixed.items()}] * 3)
            self.assertEqual([a["window"] for a in audit], [fixed] * 4)
            available = [{t["function"]["name"] for t in body["tools"]} for _, _, body in model.calls]
            self.assertEqual(available[0], {"task_timeline"})
            self.assertNotIn("task_timeline", available[1])
            self.assertEqual(available[-1], {"finish"})

    def test_model_fallback_retains_first_diagnosis(self):
        evidence = Fake({"window": WINDOW}, {"events": []})
        model = Fake(tool("task_timeline", {}), OSError("unavailable"))
        env = {"SANDBOX_NET_URL": "http://localhost", "SANDBOX_NET_MODEL_URL": "http://localhost",
               "SANDBOX_NET_MODEL_KEY": "fixture", "SANDBOX_NET_MODEL": "fixture"}
        output = io.StringIO()
        with (patch.dict("os.environ", env), patch("sys.argv", ["assistant", "run-1", "--with-model"]),
              patch("controlplane.assistant.Client", side_effect=[evidence, model]),
              redirect_stdout(output), redirect_stderr(io.StringIO())):
            assistant_main()
        result = json.loads(output.getvalue())
        self.assertEqual(result["diagnosis"]["window"], WINDOW)
        self.assertEqual(result["model_status"], "rules_fallback")
        self.assertEqual(len(evidence.calls), 2)

    def test_offline_and_step_budget(self):
        self.assertEqual("rules", assist(Fake({}), "test", {})["mode"])
        with self.assertRaisesRegex(ValueError, "limit"):
            assist(
                Fake({"window": WINDOW}, *([{"events": []}] * 5)),
                "test",
                {},
                (Fake(*([tool("task_timeline", {})] * 5)), "test"),
            )
