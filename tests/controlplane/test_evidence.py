import concurrent.futures
from contextlib import closing
import http.client
import json
import socket
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from controlplane.server import make_server
from controlplane.store import Conflict, EvidenceStore, InputError


ORIGIN = datetime(2026, 12, 2, tzinfo=timezone.utc)
ORIGIN_NS = int(ORIGIN.timestamp()) * 1_000_000_000


def stamp(seconds):
    return (ORIGIN + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def pod(uid="pod-a", run="run-a", t=2, action="ADDED", **extra):
    return dict(
        {
            "uid": uid,
            "name": "worker",
            "namespace": "tasks",
            "node": "node-a",
            "ips": ["10.1.0.7"],
            "container_ids": ["containerd://abc"],
            "run_id": run,
            "host_network": False,
            "observed_at": stamp(t),
            "action": action,
            "resource_version": f"rv-{t}",
        },
        **extra,
    )


def retrans(eid, t, **extra):
    return dict(
        {
            "event_id": eid,
            "event_type": "tcp_retransmit",
            "timestamp": stamp(t),
            "source": "tcp/tcp_retransmit_skb",
            "boot_id": "boot-a",
            "node": "node-a",
            "boot_timestamp_ns": int(t * 1e9),
            "src_ip": "10.1.0.7",
            "dst_ip": "10.1.2.9",
            "src_port": 32100,
            "dst_port": 8080,
            "protocol": "TCP",
            "phase": "handshake",
            "tcp_state": "SYN_SENT",
            "tcp_flags": ["SYN"],
        },
        **extra,
    )


def probe(eid, t, outcome, **extra):
    return dict(
        {
            "event_id": eid,
            "event_type": "task_probe",
            "timestamp": stamp(t),
            "source": "task/adapter",
            "node": "node-a",
            "pod_uid": "pod-a",
            "run_id": "run-a",
            "outcome": outcome,
            "dst_port": 8080,
        },
        **extra,
    )


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "events.db"
        self.now_ns = ORIGIN_NS + 70_000_000_000
        self.store = EvidenceStore(self.path, clock=lambda: self.now_ns, clock_skew_ms=500)
        self.coverage(0, "ready")

    def coverage(self, t, status):
        return self.store.add_coverage(
            {"source": "kubernetes/watch", "namespace": "tasks", "status": status, "observed_at": stamp(t)}
        )

    def query(self, view="timeline", run="run-a", start=0, end=70, **kwargs):
        return self.store.query(run, view, start=stamp(start), end=stamp(end), **kwargs)

    def test_ip_reuse_out_of_order_deletion_and_persistent_history(self):
        self.store.add_pod(pod("pod-b", "run-b", 30))
        self.store.add_event(retrans("old", 10))
        self.store.add_event(retrans("new", 40))
        self.store.add_pod(pod(t=29, action="DELETED"))
        self.store.add_pod(pod())
        self.store = EvidenceStore(self.path, clock=lambda: self.now_ns)
        self.assertEqual([r["event_id"] for r in self.query()["events"]], ["old"])
        rows = self.query(run="run-b")["events"]
        self.assertEqual(
            [(r["event_id"], r["attribution"]["level"]) for r in rows], [("new", "ip_time_candidate")]
        )
        pods = self.query(run="run-b")["pods"]
        self.assertEqual(pods[0]["container_ids"], ["containerd://abc"])
        self.assertEqual(pods[0]["uid"], "pod-b")

    def test_coverage_gap_stale_watch_and_host_network_do_not_assign_ip(self):
        self.store.add_pod(pod())
        self.coverage(15, "gap")
        self.coverage(25, "ready")
        self.store.add_event(retrans("gap", 20))
        self.store.add_pod(pod(t=30, action="MODIFIED", host_network=True))
        self.store.add_event(retrans("host", 35))
        self.store.add_event(retrans("stale", 130))
        result = self.query(end=140)
        self.assertEqual(result["events"], [])
        self.assertEqual({r["event_id"] for r in result["unassigned"]}, {"gap", "host", "stale"})
        self.assertEqual(
            self.query("quality", end=140)["quality"]["metadata_coverage"][0]["status"], "partial"
        )

    def test_skew_and_overlapping_uids_give_no_connection_to_either_task(self):
        self.store.add_pod(pod())
        self.store.add_pod(pod("pod-b", "run-b", 15, namespace="other"))
        self.store.add_pod(pod(t=20, action="DELETED"))
        self.store.add_event(retrans("overlap", 17))
        self.store.add_event(retrans("boundary", 2.1))
        result = self.query()
        self.assertEqual(result["events"], [])
        levels = {r["event_id"]: r["attribution"]["level"] for r in result["unassigned"]}
        self.assertEqual(levels, {"overlap": "ambiguous", "boundary": "unknown"})

    def test_node_separation_label_change_and_untrusted_run_hint(self):
        self.store.add_pod(pod())
        self.store.add_pod(pod("pod-b", "run-b", 2, node="node-b"))
        self.store.add_event(retrans("node-b", 10, node="node-b"))
        self.store.add_event(retrans("forged", 11, node="node-b", run_id="run-a", pod_uid="pod-a"))
        self.assertEqual(self.query()["events"], [])
        self.assertEqual([r["event_id"] for r in self.query(run="run-b")["events"]], ["node-b", "forged"])
        self.store.add_pod(pod(t=20, action="MODIFIED", run_id="mutated"))
        self.store.add_event(retrans("after-change", 22))
        self.assertEqual(self.query(run="mutated")["events"], [])
        self.assertEqual(self.query(run="mutated")["unassigned"][0]["attribution"]["level"], "ambiguous")

    def test_boot_order_preserved_and_four_tuple_does_not_merge_generations(self):
        self.store.add_pod(pod())
        for eid, t, boot, conn in [
            ("later", 10.1, 200, "g2"),
            ("earlier", 10.2, 100, "g1"),
            ("unlinked", 10.4, 250, None),
        ]:
            row = retrans(eid, t, boot_timestamp_ns=boot)
            if conn:
                row.update(connection_id=conn, connection_id_source="socket_generation")
            self.store.add_event(row)
        self.assertEqual([r["event_id"] for r in self.query()["events"]], ["earlier", "later", "unlinked"])
        conns = self.query("connections")["connections"]
        self.assertCountEqual([c["connection_id"] for c in conns], ["g1", "g2", None])

    def test_same_wall_time_conflict_is_ambiguous(self):
        self.store.add_pod(pod())
        self.store.add_pod(pod(t=20, action="MODIFIED"))
        self.store.add_pod(pod(t=20, action="DELETED", resource_version="opaque-other"))
        self.store.add_event(retrans("undetermined", 24))
        self.assertEqual(self.query()["events"], [])
        self.assertEqual(self.query()["unassigned"][0]["attribution"]["level"], "ambiguous")

    def test_packet_remote_endpoint_is_candidate_on_its_observing_node(self):
        self.store.add_pod(pod())
        sample = retrans(
            "tc-1",
            9,
            event_type="packet_observation",
            source="tc/ingress",
            src_ip="10.1.9.9",
            dst_ip="10.1.0.7",
            ifindex=7,
            direction="ingress",
            seq=123,
            ack=32,
            tcp_flags=["ACK"],
        )
        self.store.add_event(sample)
        row = self.query()["events"][0]
        self.assertEqual(row["raw"], sample)
        self.assertEqual(row["attribution"]["endpoint"], "dst")
        verdict = self.query("diagnosis")
        self.assertNotIn("packet_loss", {r["kind"] for r in verdict["candidates"]})

    def test_refusal_requires_specific_evidence_and_survives_delete(self):
        self.store.add_pod(pod())
        self.store.add_event(retrans("syn", 10))
        self.store.add_event(retrans("data", 12, tcp_state="ESTABLISHED", phase="established"))
        self.store.add_event(probe("deadline", 15, "timeout"))
        d = self.query("diagnosis")
        kinds = {c["kind"]: c for c in d["candidates"]}
        self.assertIn("handshake_retransmission", kinds)
        self.assertIn("established_retransmission", kinds)
        self.assertNotIn("connection_refused", kinds)
        self.assertTrue(d["missing_evidence"])
        self.store.add_event(probe("refusal", 25, "refused", detail="ECONNREFUSED"))
        self.store.add_pod(pod(t=30, action="DELETED"))
        d = self.query("diagnosis")
        refused = next(c for c in d["candidates"] if c["kind"] == "connection_refused")
        self.assertEqual(refused["evidence_ids"], ["refusal"])
        self.assertEqual(refused["confidence"], "direct")
        self.assertIn("task/adapter", [source for f in d["facts"] for source in f["sources"]])
        with closing(sqlite3.connect(self.path)) as db:
            saved = json.loads(db.execute("SELECT result FROM diagnoses WHERE run_id='run-a'").fetchone()[0])
        self.assertEqual(saved["candidates"], d["candidates"])

    def test_truncated_query_and_missing_quality_do_not_assert_health(self):
        self.store.add_pod(pod())
        for n in range(10, 15):
            self.store.add_event(probe(str(n), n, "success"))
        d = self.query("diagnosis", limit=2)
        self.assertTrue(d["truncated"])
        self.assertNotIn("healthy", {c["kind"] for c in d["candidates"]})
        self.assertIn("collector_quality_unavailable", d["missing_evidence"])
        self.assertIn("query_truncated", d["missing_evidence"])

    def test_short_cri_binding_confirms_socket_even_if_local_ip_differs(self):
        self.store.add_pod(pod())
        binding = dict(
            event_type="pod_netns_binding",
            source="cri/netns",
            event_id="bind",
            run_id="run-a",
            pod_uid="pod-a",
            node="node-a",
            boot_id="boot-a",
            netns_inode=37,
            timestamp=stamp(10),
            valid_until=stamp(22),
        )
        self.store.add_event(binding)
        self.store.add_event(retrans("socket", 15, netns_inode=37, src_ip="127.0.0.1"))
        self.store.add_event(retrans("other-boot", 15, netns_inode=37, src_ip="127.0.0.1", boot_id="boot-b"))
        self.store.add_event(retrans("after", 25, netns_inode=37, src_ip="127.0.0.1"))
        rows = {r["event_id"]: r for r in self.query()["events"]}
        self.assertEqual(rows["socket"]["attribution"]["level"], "confirmed")
        self.assertEqual(rows["socket"]["attribution"]["evidence_ids"], ["bind"])
        self.assertNotIn("other-boot", rows)
        self.assertNotIn("after", rows)
        self.store.add_pod(pod("pod-b", "run-b", ips=["10.1.0.9"]))
        self.store.add_event(dict(binding, event_id="contradiction", run_id="run-b", pod_uid="pod-b"))
        unassigned = {r["event_id"]: r for r in self.query()["unassigned"]}
        self.assertEqual(unassigned["socket"]["attribution"]["level"], "ambiguous")

    def test_candidate_packet_points_cross_nodes_require_same_known_signature(self):
        self.store.add_pod(pod())
        a = retrans(
            "client-veth",
            9,
            event_type="packet_observation",
            source="tc/ingress",
            ifindex=7,
            ifname="veth-x",
            direction="ingress",
            seq=88,
            ack=0,
            tcp_data_len=0,
            packet_len=74,
            tcp_flags=["SYN"],
        )
        self.store.add_event(a)
        self.store.add_event(
            dict(
                a,
                event_id="peer",
                node="node-b",
                boot_id="boot-b",
                ifindex=9,
                timestamp=stamp(9.1),
                packet_len=70,
            )
        )
        self.store.add_event(dict(a, event_id="another-seq", node="node-b", seq=89))
        path = self.query("connections")["sampled_paths"][0]
        self.assertEqual({p["event_id"] for p in path["points"]}, {"client-veth", "peer"})
        self.assertEqual(path["confidence"], "candidate")

    def test_node_quality_records_preserve_potentially_overlapping_counters(self):
        self.store.add_pod(pod())
        self.store.add_event(probe("attempt", 10, "refused"))
        stats = {
            "by_source": {"tcp/tcp_retransmit_skb": {"helper_output_failures": 4, "perf_lost_samples": 4}}
        }
        self.store.add_event(
            dict(
                event_type="collector_quality",
                event_id="quality-node",
                source="node/shipper",
                timestamp=stamp(25),
                node="node-a",
                boot_id="boot-a",
                stats=stats,
            )
        )
        q = self.query("quality")["quality"]["collector_samples"]
        self.assertEqual(
            [(s["event_id"], s["scope"], s["stats"]) for s in q], [("quality-node", "node_boot", stats)]
        )
        diagnosis = self.query("diagnosis")
        self.assertIn("collector_loss_observed", diagnosis["missing_evidence"])
        self.assertEqual(diagnosis["assessment_confidence"], "limited")

    def test_collector_interval_union_gaps_and_boot_boundary(self):
        self.store.add_pod(pod())
        self.store.add_event(probe("failure", 20, "refused"))
        def sample(eid, a=None, b=None, boot="boot-a"):
            session = None if a is None else {"started_at": stamp(a), "ended_at": stamp(b)}
            self.store.add_event(dict(event_type="collector_quality", event_id=eid, source="node/shipper",
                                 node="node-a", boot_id=boot, timestamp=stamp(40), stats={"collector": session}))
        def coverage():
            return self.query("quality", start=10, end=45)["quality"]["collector_coverage"]
        sample("heartbeat")
        self.assertEqual(coverage()[0]["status"], "unknown")
        sample("first", 5, 20)
        sample("overlap", 15, 25)
        sample("last", 30, 50)
        self.assertEqual((coverage()[0]["status"], coverage()[0]["covered_ns"]), ("partial", 30_000_000_000))
        self.assertEqual(len(coverage()[0]["gaps"]), 1)
        self.assertIn("collector_window_incomplete", self.query("diagnosis", start=10, end=45)["missing_evidence"])
        sample("other-boot", 25, 30, "boot-b")
        self.assertEqual([v["status"] for v in coverage()], ["partial", "partial"])
        sample("bridge", 25, 30)
        self.assertEqual(coverage()[0]["status"], "complete")

    def test_point_quality_on_another_node_cannot_cover_the_task(self):
        self.store.add_pod(pod())
        self.store.add_event(probe("task", 12, "refused"))
        self.store.add_event(dict(event_type="collector_quality", event_id="unrelated", source="node/shipper",
                                  node="node-b", boot_id="boot-b", timestamp=stamp(50),
                                  stats={"collector": {"started_at": stamp(0), "ended_at": stamp(50)}}))
        result = self.query("diagnosis", start=10, end=40)
        self.assertEqual(result["quality"]["collector_coverage"][0]["status"], "unknown")
        self.assertIn("collector_window_incomplete", result["missing_evidence"])

    def test_dnat_links_fingerprints_in_both_directions_with_time_reuse_and_missing_data(self):
        self.store.add_pod(pod())
        orig = dict(src_ip="10.1.0.7", dst_ip="10.96.2.1", src_port=33991, dst_port=80)
        post = dict(orig, dst_ip="10.1.9.8", dst_port=8080)
        def rev(t):
            return dict(src_ip=t["dst_ip"], dst_ip=t["src_ip"], src_port=t["dst_port"], dst_port=t["src_port"])
        self.store.add_event(retrans("ct", 11, event_type="conntrack_observation", source="netfilter/conntrack_get",
                                     **orig, original=orig, reply=rev(post), translated=True, observer_netns=47))
        def point(eid, t, addr, node="node-a", seq=9, flags=("SYN",), boot="boot-a"):
            self.store.add_event(retrans(eid, t, event_type="packet_observation", source="tc/ingress",
                **addr, seq=seq, ack=12, tcp_flags=list(flags), tcp_data_len=0,
                node=node, boot_id=boot, ifindex=3, direction="ingress"))
        def mapping():
            return self.query("connections")["nat_paths"][0]
        point("pre", 10, orig)
        point("stale", 4, post, "node-b")
        point("wrong-boot", 10, post, boot="old")
        self.assertEqual(mapping()["status"], "incomplete")
        point("post", 10.1, post, "node-b")
        point("return-pre", 10.2, rev(post), "node-b", seq=13, flags=("ACK","SYN"))
        point("return-post", 10.3, rev(orig), seq=13, flags=("ACK","SYN"))
        m = mapping()
        self.assertEqual(m["status"], "candidate")
        self.assertEqual([(v["direction"], v["original_side_ids"], v["translated_side_ids"]) for v in m["matches"]],
                         [("forward", ["pre"], ["post"]), ("reverse", ["return-post"], ["return-pre"])])
        point("retransmission", 10.4, orig)
        self.assertIn("retransmission_or_repeated_sighting", mapping()["reasons"])
        point("reused-syn", 10.5, orig, seq=99)
        self.assertIn("tuple_reuse_or_multiple_handshakes", mapping()["reasons"])
        self.assertEqual(mapping()["status"], "ambiguous")
        self.assertEqual(self.query("connections", end=11)["nat_paths"], [])
        competing = dict(rev(post), src_ip="10.1.9.99")
        self.store.add_event(retrans("ct-2", 12, event_type="conntrack_observation", source="netfilter/conntrack_get",
                                     **orig, original=orig, reply=competing, translated=True, observer_netns=47))
        self.assertIn("competing_conntrack_mappings", mapping()["reasons"])
        self.store.add_pod(pod(t=13, action="DELETED"))
        self.store.add_pod(pod("reused", "run-b", 14))
        point("other-task", 15, orig)
        self.assertNotIn("other-task", mapping()["points"])
        self.assertIn("original_endpoint_identity_unresolved", mapping()["reasons"])

    def test_conntrack_facts_reference_both_tuples_without_claiming_failure(self):
        self.store.add_pod(pod())
        original = {"src_ip": "10.1.0.7", "dst_ip": "10.96.2.1", "src_port": 33200, "dst_port": 80}
        reply = {"src_ip": "10.1.9.8", "dst_ip": "10.1.0.7", "src_port": 8080, "dst_port": 33200}
        row = retrans(
            "nat",
            10,
            event_type="conntrack_observation",
            source="netfilter/conntrack_get",
            **original,
            original=original,
            reply=reply,
            translated=True,
            observer_netns=32,
        )
        self.store.add_event(row)
        verdict = self.query("diagnosis")
        fact = next(f for f in verdict["facts"] if f["kind"] == "conntrack_observation")
        self.assertEqual((fact["original"], fact["reply"], fact["evidence_ids"]), (original, reply, ["nat"]))
        self.assertNotIn("nat_mapping_error", [c["kind"] for c in verdict["candidates"]])
        with self.assertRaises(InputError):
            self.store.add_event(dict(row, event_id="invalid", src_port=123))

    def test_runtime_credential_claims_competing_uids_are_ambiguous(self):
        self.store.add_event(probe("p1", 10, "refused"))
        self.store.add_event(probe("p2", 11, "refused", pod_uid="other"))
        result = self.query()
        self.assertEqual(result["events"], [])
        self.assertEqual(
            [e["attribution"]["level"] for e in result["unassigned"]], ["ambiguous", "ambiguous"]
        )

    def test_final_node_session_quality_outside_query_overlaps_the_connection(self):
        self.store.add_pod(pod())
        self.store.add_event(retrans("socket", 20))
        stats = {
            "status": "final",
            "collector": {
                "started_at": stamp(5),
                "ended_at": stamp(50),
                "by_source": {"tcp/tcp_retransmit_skb": {"perf_lost_samples": 2}},
            },
        }
        self.store.add_event(
            dict(
                event_type="collector_quality",
                event_id="session",
                source="node/shipper",
                timestamp=stamp(52),
                node="node-a",
                boot_id="boot-a",
                stats=stats,
            )
        )
        q = self.query("quality", start=10, end=30)["quality"]
        self.assertEqual([s["event_id"] for s in q["collector_samples"]], ["session"])
        self.assertEqual(q["collector_samples"][0]["interval"], {"start": stamp(5), "end": stamp(50)})

    def test_byte_budget_preserves_complete_rows_and_marks_truncation(self):
        for i in range(70):
            self.store.add_event(probe(str(i), 4 + i / 10, "success", detail="x" * 19000))
        result = self.query()
        self.assertLess(len(json.dumps(result).encode()), 1024 * 1024)
        self.assertTrue(result["truncated"])
        self.assertGreater(len(result["events"]), 0)
        self.assertEqual(len(result["events"][0]["raw"]["detail"]), 19000)

    def test_real_loopback_refusal_survives_pod_tombstone(self):
        # 保持端口已 bind 但没有 listen，避免“先找空闲端口再释放”的竞态。
        with socket.socket() as target:
            target.bind(("127.0.0.1", 0))
            with self.assertRaises(ConnectionRefusedError) as refused:
                socket.create_connection(target.getsockname(), timeout=2)
            self.store.add_pod(pod())
            self.store.add_event(
                probe(
                    "real-errno",
                    10,
                    "refused",
                    detail=str(refused.exception),
                    dst_ip="127.0.0.1",
                    dst_port=target.getsockname()[1],
                )
            )
            self.store.add_pod(pod(t=15, action="DELETED"))
        c = self.query("diagnosis")["candidates"][0]
        self.assertEqual((c["kind"], c["evidence_ids"]), ("connection_refused", ["real-errno"]))

    def test_existing_v1_database_migrates_in_place_without_losing_evidence(self):
        old = self.path.with_name("previous.db")
        row = probe("retained", 15, "refused")
        with closing(sqlite3.connect(old)) as db:
            db.executescript("""CREATE TABLE events(event_id TEXT PRIMARY KEY,kind TEXT,wall INTEGER,node TEXT,
                  boot TEXT,boot_ns INTEGER,src TEXT,dst TEXT,run_id TEXT,signature TEXT,netns INTEGER,
                  until_ns INTEGER,raw TEXT);
                CREATE TABLE tasks(run_id TEXT PRIMARY KEY,first_ns INTEGER NOT NULL,last_ns INTEGER NOT NULL);
                PRAGMA user_version=1;""")
            ns = ORIGIN_NS + 15 * 10**9
            db.execute("INSERT INTO tasks VALUES(?,?,?)", ("run-a", ns, ns))
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "retained",
                    "task_probe",
                    ns,
                    "node-a",
                    "",
                    None,
                    "",
                    "",
                    "run-a",
                    None,
                    None,
                    None,
                    json.dumps(row),
                ),
            )
            db.commit()
        self.store = EvidenceStore(old, clock=lambda: self.now_ns)
        self.assertEqual(self.query()["events"][0]["raw"], row)
        self.store.add_event(probe("fresh", 17, "finished"))
        with closing(sqlite3.connect(old)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(
                db.execute("SELECT subject_uid FROM events WHERE event_id='retained'").fetchone()[0], "pod-a"
            )
        self.assertEqual([r["event_id"] for r in self.query()["events"]], ["retained", "fresh"])

    def test_fault_receipt_includes_scoped_counter_delta_without_assigning_other_flows(self):
        self.store.add_pod(pod())
        receipt = dict(
            event_type="lab_fault_observation",
            source="lab/tc-netem",
            event_id="qdisc",
            run_id="run-a",
            pod_uid="pod-a",
            node="node-a",
            boot_id="boot-a",
            netns_inode=17,
            timestamp=stamp(10),
            valid_until=stamp(20),
            ifname="eth0",
            direction="egress",
            protocol="TCP",
            dst_ip="10.1.2.9",
            dst_port=18080,
            target_pod_uid="server",
            filter_kind="flower",
            qdisc_kind="netem",
            loss_percent=100,
            drops_before=0,
            drops_after=3,
            removed=True,
        )
        self.store.add_event(receipt)
        fact = self.query("diagnosis", start=12, end=18)["facts"][0]
        self.assertEqual((fact["drops_before"], fact["drops_after"], fact["evidence_ids"]), (0, 3, ["qdisc"]))
        self.assertEqual(fact["target_pod_uid"], "server")
        with self.assertRaises(InputError):
            self.store.add_event(dict(receipt, event_id="bad-counter", drops_before=8))

    def test_wal_concurrent_replay_and_conflict(self):
        row = probe("replayed", 12, "success")
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            writes = list(pool.map(self.store.add_event, [row] * 25))
        self.assertEqual(writes.count(True), 1)
        with self.assertRaises(Conflict):
            self.store.add_event(dict(row, outcome="refused"))
        self.assertEqual(self.query()["events"][0]["raw"], row)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")

    def test_retention_preserves_unresolved_tombstone_conflict(self):
        self.store.add_pod(pod(t=2))
        self.store.add_pod(pod(t=2, action="DELETED", resource_version="conflict"))
        later = 8 * 86400
        self.now_ns += later * 10**9
        self.coverage(later + 60, "ready")
        self.store.prune()
        self.store.add_event(retrans("after-prune", later + 65))
        result = self.query(start=later + 60, end=later + 70)
        self.assertEqual(result["events"], [])
        self.assertEqual(result["unassigned"][0]["attribution"]["level"], "ambiguous")

    def test_identity_lookup_budget_does_not_hide_colliding_tasks(self):
        for i in range(36):
            self.store.add_pod(pod(f"uid-{i}", f"run-{i}"))
        self.store.add_event(retrans("collision", 10))
        report = self.query(run="run-35")
        self.assertTrue(report["truncated"])
        self.assertEqual(report["events"], [])
        self.assertEqual(report["unassigned"][0]["attribution"]["level"], "ambiguous")

    def test_retention_removes_expired_run_and_leaves_active_baseline(self):
        self.store.add_pod(pod())
        self.store.add_event(probe("finished", 6, "finished"))
        self.store.add_pod(pod("gone-uid", "run-gone", 2))
        self.store.add_pod(pod("gone-uid", "run-gone", 10, action="DELETED"))
        self.now_ns += 8 * 86400 * 10**9
        self.coverage(8 * 86400 + 60, "ready")
        self.store.prune()
        tasks = self.store.list_tasks()["tasks"]
        self.assertNotIn("run-gone", [task["run_id"] for task in tasks])
        self.store.add_event(retrans("still-active", 8 * 86400 + 65))
        r = self.query(start=8 * 86400 + 60, end=8 * 86400 + 70)
        self.assertEqual([e["event_id"] for e in r["events"]], ["still-active"])
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 1)

    def test_bounds_and_timezone_validation(self):
        for start, end, limit in [(0, 86401, 1), (2, 1, 1), (1, 2, 201)]:
            with self.assertRaises(InputError):
                self.query(start=start, end=end, limit=limit)
        with self.assertRaises(InputError):
            self.store.add_event(probe("bad-clock", 10, "success", timestamp="2026-12-02T10:10:10"))


class HTTPTest(unittest.TestCase):
    def test_routes_auth_idempotence_and_read_only_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp) / "http.db", clock=lambda: ORIGIN_NS + 70 * 10**9)
            server = make_server(store, "127.0.0.1", 0, ingest_token="for-writes", read_token="for-reads")
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

            def request(method, path, token, body=None):
                conn = http.client.HTTPConnection(*server.server_address, timeout=5)
                try:
                    conn.request(
                        method,
                        path,
                        body=json.dumps(body) if body is not None else None,
                        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                    )
                    resp = conn.getresponse()
                    return resp.status, json.loads(resp.read())
                finally:
                    conn.close()

            self.assertEqual(request("GET", "/healthz", "")[0], 200)
            row = probe("http-proof", 15, "refused")
            self.assertEqual(request("POST", "/v1/events", "for-reads", row)[0], 401)
            self.assertEqual(request("POST", "/v1/events", "for-writes", row)[0], 201)
            self.assertEqual(request("POST", "/v1/events", "for-writes", row)[0], 200)
            self.assertEqual(request("POST", "/v1/events", "for-writes", dict(row, outcome="error"))[0], 409)
            self.assertEqual(request("GET", "/v1/tasks", "for-writes")[0], 401)
            self.assertEqual(
                request("GET", "/v1/tasks/run-a/diagnosis", "for-reads")[1]["candidates"][0]["evidence_ids"],
                ["http-proof"],
            )
            self.assertEqual(request("GET", "/v1/tasks/absent/timeline", "for-reads")[0], 404)
            self.assertEqual(request("GET", "/v1/tasks?limit=-1", "for-reads")[0], 400)
