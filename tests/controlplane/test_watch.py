import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from controlplane.watch import Inventory, PodWatch, snapshot


def pod(uid, ip="10.1.0.3", rv="rv/a"):
    return {
        "metadata": {
            "uid": uid,
            "name": "reused",
            "namespace": "sandbox",
            "resourceVersion": rv,
            "labels": {"sandbox-net/run-id": "run-" + uid},
        },
        "spec": {"nodeName": "n"},
        "status": {
            "podIPs": [{"ip": ip}, {"ip": "fd00::1"}],
            "initContainerStatuses": [{"containerID": "r://init"}],
            "containerStatuses": [{"containerID": "r://app"}],
            "ephemeralContainerStatuses": [{}],
        },
    }


def page(items, version="opaque/1", token=""):
    return {"items": items, "metadata": {"resourceVersion": version, "continue": token}}


class PodWatchTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "checkpoint"
        self.inv = Inventory(self.path)
        self.addCleanup(self.inv.db.close)
        self.sent = []
        self.ms = 0

        def clock():
            self.ms += 1
            return (
                dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
                + dt.timedelta(milliseconds=self.ms)
            ).isoformat()

        self.kube = mock.Mock()
        self.send = lambda path, obj: self.sent.append((path, obj))
        self.watch = PodWatch("sandbox", self.kube, self.inv, self.send, clock)

    def test_paginated_relist_closes_old_uid_only_after_complete_list(self):
        self.kube.page.side_effect = [
            page([pod("old")]),
            page([], "other", "token/+"),
            page([pod("new")], "other"),
        ]
        self.watch.relist()
        self.watch.mark_gap("410 Gone")
        self.watch.relist()
        self.assertEqual(
            [c.args[0] for c in self.kube.page.call_args_list], ["", "", "token/+"]
        )
        self.assertEqual(
            [(p["uid"], p["action"]) for route, p in self.sent if route == "pods"],
            [("old", "SYNC"), ("old", "DELETED"), ("new", "SYNC")],
        )
        self.assertEqual(self.watch.version, "other")
        self.assertEqual(self.sent[-1][1]["status"], "ready")

    def test_410_mid_list_keeps_previous_inventory_and_gap(self):
        self.kube.page.side_effect = [
            page([pod("old")]),
            page([pod("new")], "b", "next"),
            RuntimeError("410 Gone"),
        ]
        self.watch.relist()
        self.watch.mark_gap("410 Gone")
        with self.assertRaisesRegex(RuntimeError, "410"):
            self.watch.relist()
        self.assertEqual(
            self.inv.db.execute("SELECT uid FROM active").fetchall(), [("old",)]
        )
        self.assertEqual(self.sent[-1][1]["status"], "gap")
        self.assertIsNone(self.watch.version)

    def test_interrupted_post_is_replayed_with_same_time_and_action_before_relist(self):
        entry = snapshot(pod("old"), "ADDED", self.watch.now())
        with self.assertRaises(ConnectionError):
            self.inv.store(entry, mock.Mock(side_effect=ConnectionError("offline")))
        restarted = Inventory(self.path)
        self.addCleanup(restarted.db.close)
        recovered = PodWatch("sandbox", self.kube, restarted, self.send, self.watch.now)
        self.kube.page.return_value = page([])
        recovered.mark_gap("restart")
        recovered.relist()
        self.assertEqual(self.sent[1], ("pods", entry))
        self.assertEqual(self.sent[2][1]["action"], "DELETED")
        self.assertEqual(
            restarted.db.execute("SELECT count(*) FROM pending").fetchone()[0], 0
        )

    def test_retry_and_restart_announce_one_stable_gap(self):
        self.watch.ready("live")
        self.watch.mark_gap("API\ndisconnected")
        first = self.sent[-1][1]
        self.watch.mark_gap("another transient error")
        PodWatch("sandbox", self.kube, self.inv, self.send, self.watch.now).mark_gap(
            "restarted"
        )
        self.assertEqual(first, self.sent[-1][1])
        self.assertEqual(first["reason"], "API disconnected")
        self.assertEqual(first["observed_at"], "2026-01-01T00:00:00.001001Z")

    def test_crash_after_remote_ready_before_local_commit_closes_both_uncertain_edges(
        self,
    ):
        self.watch.ready("prior heartbeat")
        self.watch.mark_gap("connection reset")
        with mock.patch.object(
            self.inv,
            "record_update",
            side_effect=RuntimeError("crash after remote ACK"),
        ):
            with self.assertRaises(RuntimeError):
                self.watch.ready("list delivered")
        uncommitted_at = self.sent[-1][1]["observed_at"]
        PodWatch("sandbox", self.kube, self.inv, self.send, self.watch.now).mark_gap(
            "restart"
        )
        first, last = (
            dt.datetime.fromisoformat(
                self.sent[i][1]["observed_at"].replace("Z", "+00:00")
            )
            for i in (-2, -1)
        )
        middle = dt.datetime.fromisoformat(uncommitted_at.replace("Z", "+00:00"))
        self.assertLess(first, middle)
        self.assertEqual(last, middle + dt.timedelta(microseconds=1))
        self.assertEqual(self.sent[-1][1]["status"], "gap")

    def test_watch_bookmark_and_modified_advance_only_acknowledged_version(self):
        self.watch.version = "v0"
        self.kube.stream.return_value = [
            {"type": "MODIFIED", "object": pod("x", rv="mod")},
            {"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": "v+z"}}},
        ]
        with self.assertRaisesRegex(RuntimeError, "before server timeout"):
            self.watch.watch_once()
        self.kube.stream.assert_called_once_with("v0")
        self.assertEqual(self.watch.version, "v+z")
        self.assertEqual(self.sent[0][1]["container_ids"], ["r://app", "r://init"])
        self.assertEqual(self.sent[0][1]["ips"], ["10.1.0.3", "fd00::1"])

    def test_paginated_version_change_never_marks_ready(self):
        self.kube.page.side_effect = [
            page([pod("x")], "first", "continue"),
            page([], "other"),
        ]
        with self.assertRaisesRegex(RuntimeError, "inconsistent"):
            self.watch.relist()
        self.assertEqual(self.sent, [])

    def test_pending_host_network_and_unlabeled_pods(self):
        obj = {
            "metadata": {
                "uid": "pending",
                "namespace": "sandbox",
                "name": "a",
                "resourceVersion": "7",
            },
            "spec": {"hostNetwork": True},
            "status": {},
        }
        sample = snapshot(obj, "ADDED", self.watch.now())
        self.assertEqual(
            (sample["host_network"], sample["node"], sample["ips"], sample["run_id"]),
            (True, "", [], ""),
        )


if __name__ == "__main__":
    unittest.main()
