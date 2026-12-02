import io
import json
import unittest

from controlplane.assistant import assist
from controlplane.client import Client, RequestError
from controlplane.shipper import Sender, envelope, lines, ports


class Fake:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.calls = []

    def request(self, method, path, data=None):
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

    def test_read_tools_scope_and_reference_validation(self):
        d = {"candidates": [{"kind": "connection_refused", "evidence_ids": ["a"]}]}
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

    def test_offline_and_step_budget(self):
        self.assertEqual("rules", assist(Fake({}), "test", {})["mode"])
        with self.assertRaisesRegex(ValueError, "limit"):
            assist(
                Fake({}, *([{"events": []}] * 5)),
                "test",
                {},
                (Fake(*([tool("task_timeline", {})] * 5)), "test"),
            )
