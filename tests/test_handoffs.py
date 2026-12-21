"""Regression tests for handoffs across local and remote topic stores."""
import io
import os
import sqlite3
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import test_hub as fixtures
from topicboard_hub import backup, cli
from topicboard_hub.bridge import DualRouter
from topicboard_hub.policy import Problem
from topicboard_hub.storage import Store


def change(tid, version, summary="check", **fields):
    return dict(topic_id=tid, session_id="review", request_id=f"r-{version}",
                base_version=version, summary=summary, evidence="run-1", **fields)


class Handoffs(unittest.TestCase):
    def setUp(self):
        # Use the suite's real AF_UNIX bridge with distinct client identities.
        self.server = fixtures.SocketRelayMCPAndBackupTests()
        self.server.setUp()
        self.addCleanup(self.server.tearDown)
        self.cx = self.server._client("codex", allow_admin=True)
        self.worker = self.server._client("worker")
        self.key = dict(topic_id="hub-regression", session_id="review")
        out = self.cx.call("topic_create", dict(
            self.key, request_id="init", title="Example", members="codex,worker",
            goal="Review", scope="Example", template="project", mode="parallel",
            summary="Start", reference="doc", evidence="run-1", next_step="Check"))
        self.assertTrue(out["ok"], out)

    def test_reviews_are_per_submission_and_explicit(self):
        tid = self.key["topic_id"]
        assign = change(tid, 1, subject="draft", assignee="worker")
        self.assertTrue(self.cx.call("topic_assign", assign)["ok"])
        post = change(tid, 2, "Already accepted", subject="draft", kind="proposal", next_step="Check")
        self.assertTrue(self.worker.call("topic_checkpoint", post)["ok"])
        self.assertTrue(self.worker.call("topic_checkpoint", post)["replayed"])
        state = self.cx.call("topic_read", self.key)["state"]
        self.assertEqual(state["reviews"]["3"]["review_status"], "pending")

        receipt = change(tid, 3, subject="draft", kind="decision", next_step="Check",
                         submission_version=3, review_status="received")
        self.assertTrue(self.cx.call("topic_checkpoint", receipt)["ok"])
        state = self.worker.call("topic_read", self.key)["state"]
        self.assertEqual(state["reviews"]["3"]["review_status"], "received")
        self.assertEqual(state["assignments"], {"draft": "worker"})
        self.assertFalse(state["verified"])
        self.assertFalse(state["decisions"])
        second = dict(post, request_id="new-draft", base_version=4)
        self.assertTrue(self.worker.call("topic_checkpoint", second)["ok"])
        partial = dict(receipt, base_version=5, request_id="partial",
                       review_status="partially_accepted", summary="Use section one")
        self.assertTrue(self.cx.call("topic_checkpoint", partial)["ok"])
        reviews = self.cx.call("topic_read", self.key)["state"]["reviews"]
        self.assertEqual(reviews["3"]["review_status"], "partially_accepted")
        self.assertEqual(reviews["5"]["review_status"], "pending")

        release = change(tid, 6, "模拟短稿", subject="draft", assignee="release",
                         submission_version=5, review_status="accepted")
        self.assertTrue(self.cx.call("topic_assign", release)["ok"])
        self.assertTrue(self.cx.call("topic_assign", release)["replayed"])
        conflict = self.cx.call("topic_assign", dict(release, review_status="rejected"))
        self.assertEqual(conflict["error"], "REQUEST_REUSED")
        update = dict(receipt, request_id="correct", base_version=7, review_status="rejected")
        self.assertTrue(self.cx.call("topic_checkpoint", update)["ok"])
        self.assertTrue(self.cx.call("topic_close", change(tid, 8))["ok"])
        info = self.worker.call("topic_read", dict(self.key, limit=20))
        self.assertTrue(info["topic"]["closed"])
        self.assertEqual(info["state"]["assignments"], {})
        self.assertEqual(info["state"]["reviews"]["3"]["review_status"], "rejected")
        reviewed = info["state"]["reviews"]["5"]
        self.assertEqual((reviewed["review_status"], reviewed["client"], reviewed["version"]),
                         ("accepted", "codex", 7))
        self.assertIn("created", reviewed)
        self.assertIn("Submission v5", cli._format_topic_markdown(info, info["events"]))
        delta = self.worker.call("topic_read", dict(self.key, since_version=6))
        self.assertEqual(delta["events"][0]["review_status"], "accepted")
        self.assertNotIn("state", delta)
        self.assertTrue(self.cx.call("topic_assign", release)["replayed"])
        late = self.cx.call("topic_checkpoint", dict(receipt, request_id="late", base_version=9))
        self.assertEqual(late["error"], "CLOSED")
        saved = backup.run_offhost_backup(self.cx, self.server.tmp / "review-backup")
        self.assertEqual(saved["verified"][tid]["version"], 9)

    def test_invalid_reviews_are_atomic_and_legacy_release_is_neutral(self):
        tid = self.key["topic_id"]
        assign = change(tid, 1, subject="job", assignee="worker")
        self.assertTrue(self.cx.call("topic_assign", assign)["ok"])
        post = change(tid, 2, subject="job", kind="progress", next_step="Check")
        self.assertTrue(self.worker.call("topic_checkpoint", post)["ok"])
        review = change(tid, 3, subject="job", kind="decision", next_step="Check",
                        review_status="accepted", submission_version=3)
        self.assertFalse(self.worker.call("topic_checkpoint", review)["ok"])
        for fields in ({"subject": "other"}, {"submission_version": 1},
                       {"submission_version": 2}, {"submission_version": 4},
                       {"kind": "verified"}, {"base_version": 2}):
            with self.subTest(fields=fields):
                self.assertFalse(self.cx.call("topic_checkpoint", dict(review, **fields))["ok"])
        release = change(tid, 3, "已采纳模拟短稿", subject="job", assignee="release")
        for fields in ({"review_status": "received"}, {"submission_version": 3},
                       {"review_status": "accepted", "submission_version": 1}):
            self.assertFalse(self.cx.call("topic_assign", dict(release, **fields))["ok"])
        self.assertEqual(self.cx.call("topic_read", self.key)["state"]["assignments"], {"job": "worker"})
        self.assertTrue(self.cx.call("topic_assign", release)["ok"])
        info = self.worker.call("topic_read", self.key)
        self.assertNotIn("reviews", info["state"])
        self.assertNotIn("review_status", info["events"][-1])
        self.assertEqual(info["events"][-1]["summary"], release["summary"])
        self.assertEqual(info["version"], 4)


    def test_legacy_database_keeps_history_and_receipts(self):
        # Make a populated v1 fixture without optional review columns.
        root = self.server.tmp / "legacy"
        views = self.server.tmp / "legacy-views"
        root.mkdir(mode=0o700)
        schema = Path(fixtures.__file__).resolve().parents[1] / "src/topicboard_hub/schema.sql"
        sql = schema.read_text(encoding="utf-8")
        sql = sql.replace(" review_status TEXT,\n submission_version INTEGER,\n", "")
        legacy = sqlite3.connect(str(root / "topics.sqlite3"))
        try:
            legacy.executescript(sql)
            self.assertNotIn("review_status", [r[1] for r in legacy.execute("PRAGMA table_info(events)")])
            legacy.execute("""INSERT INTO topics(topic_id,title,goal,scope,template,mode,visibility,owner,version)
                              VALUES('legacy','Review','History','Example','project','parallel','shared','codex',1)""")
            legacy.executemany("INSERT INTO branches VALUES('legacy',?,1)", [("@",), ("codex",), ("worker",)])
            legacy.execute("""INSERT INTO events VALUES(1,'legacy','@','codex','old','r1','old-digest',
                            '2026-01-01','created','topic','已采纳模拟稿','source','check','','')""")
            legacy.executemany("INSERT INTO feed VALUES('legacy',?,1,1)", [("@",), ("codex",), ("worker",)])
            legacy.commit()
        finally:
            legacy.close()
        os.chmod(root / "topics.sqlite3", 0o600)
        for _ in range(2):
            store = Store(root, views)
            try:
                info = store.call("codex", "topic_read", dict(
                    topic_id="legacy", session_id="check", receipt_request_id="r1"))
                self.assertEqual(info["receipt"], {"found": True, "version": 1})
                self.assertEqual(info["events"][0]["summary"], "已采纳模拟稿")
                self.assertNotIn("review_status", info["events"][0])
                self.assertNotIn("reviews", info["state"])
                self.assertEqual(info["version"], 1)
            finally:
                store.close()

    def test_counterevidence_requires_new_resolution(self):
        local = Store(self.server.tmp / "data", self.server.tmp / "views", initialize=True)
        self.addCleanup(local.close)
        local.create("local", "Example", "Goal", "Scope", "project", "parallel",
                     "shared", "codex", "Start", "Plan", "Check", ["codex", "worker"])
        router = DualRouter(self.cx, local, can_render=False)
        for tid in ("local", "hub-regression"):
            with self.subTest(topic=tid):
                def write(version, kind, summary):
                    return router.call("codex", "topic_checkpoint", change(
                        tid, version, summary, subject="metric", kind=kind, next_step="Check"))

                self.assertTrue(write(1, "conflict", "Needs review")["conflict"])
                self.assertTrue(write(2, "resolution", "p99 = 18 ms")["ok"])
                self.assertFalse(write(3, "verified", "p99: 18 毫秒")["conflict"])
                self.assertTrue(write(4, "verified", "p99 = 99 ms")["conflict"])
                try:
                    out = router.call("codex", "topic_close", change(tid, 5))
                except Problem as exc:
                    out = exc.body
                self.assertEqual(out["error"], "OPEN_ISSUES")
                self.assertTrue(write(5, "resolution", "p99 = 99 ms")["ok"])
                state = router.call("codex", "topic_read", dict(topic_id=tid, session_id="check"))["state"]
                self.assertFalse(state["conflicts"])
                self.assertTrue(router.call("codex", "topic_close", change(tid, 6))["ok"])

    def test_local_agreement_keeps_both_sources(self):
        local = Store(self.server.tmp / "data", self.server.tmp / "views", initialize=True)
        self.addCleanup(local.close)
        local.create("local", "Example", "Goal", "Scope", "project", "parallel",
                     "shared", "codex", "Start", "Plan", "Check", ["codex", "worker"])
        for v, client, summary in [(1, "codex", "pass"), (2, "worker", "pass"), (3, "worker", "fail")]:
            result = local.call(client, "topic_checkpoint", change(
                "local", v, summary, subject="result", kind="verified", next_step="Check"))
            self.assertEqual(result["conflict"], v == 3)

    def test_private_receipt_after_release_and_close(self):
        tid = self.key["topic_id"]
        self.assertTrue(self.cx.call("topic_assign", change(tid, 1, subject="task", assignee="worker"))["ok"])
        args = change(tid, 2, subject="task", next_step="Review", kind="progress")
        self.assertEqual(self.worker.call("topic_checkpoint", dict(args, reference="doc"))["error"], "OWNER_ONLY")
        self.assertTrue(self.worker.call("topic_checkpoint", args)["ok"])
        self.assertTrue(self.cx.call("topic_assign", change(tid, 3, subject="task", assignee="release"))["ok"])
        self.assertTrue(self.cx.call("topic_close", change(tid, 4))["ok"])
        lookup = dict(self.key, receipt_request_id="r-2")
        read = self.worker.call("topic_read", lookup)
        self.assertEqual(read["receipt"], {"found": True, "version": 3})
        self.assertNotIn("request_id", read["events"][2])
        self.assertEqual(self.cx.call("topic_read", lookup)["receipt"], {"found": False})
        self.assertEqual(self.server._client("claude").call("topic_read", lookup)["error"], "NOT_FOUND")
        replay = self.worker.call("topic_checkpoint", args)
        self.assertTrue(replay["replayed"])
        self.assertEqual((replay["version"], replay["current_version"]), (3, 5))
        self.assertEqual(self.worker.call("topic_checkpoint", dict(args, summary="changed"))["error"], "REQUEST_REUSED")

    def test_all_active_assignments_in_view_and_backup(self):
        tid = self.key["topic_id"]
        expected = {f"job-{i}": "worker" for i in range(1, 9)}
        for v, subject in enumerate(expected, 1):
            self.assertTrue(self.cx.call("topic_assign", change(tid, v, subject=subject, assignee="worker"))["ok"])
        self.cx.call("topic_assign", change(tid, 9, subject="job-2", assignee="release"))
        del expected["job-2"]
        info = self.cx.call("topic_read", self.key)
        self.assertEqual(info["state"]["assignments"], expected)
        md = cli._format_topic_markdown(info)
        for subject in expected:
            self.assertIn(f"`{subject}` → `worker`", md)
        self.assertEqual(self.cx.call("topic_close", change(tid, 10))["error"], "ACTIVE_ASSIGNMENTS")
        saved = backup.run_offhost_backup(self.cx, self.server.tmp / "backup")
        self.assertEqual(saved["verified"][tid]["assignments"], expected)
        with mock.patch.object(backup, "assignments_from_history", return_value={}):
            with self.assertRaises(Problem) as ctx:
                backup.verify_backup_dir(Path(saved["path"]))
            self.assertEqual(ctx.exception.body["error"], "BAD_BACKUP")


class FirstInstall(unittest.TestCase):
    def test_system_config_traversable_under_private_umask(self):
        prior = os.umask(0o077)
        self.addCleanup(os.umask, prior)
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "etc"
            with mock.patch.object(cli, "os", wraps=os) as facade, mock.patch("sys.stdout", io.StringIO()):
                facade.getuid.return_value = 0
                cli.main(["init", "--config-dir", str(conf), "--clients", "codex", "--admin", "codex"])
            for path, mode in [(conf, 0o755), (conf / "hub.json", 0o644), (conf / "clients.json", 0o644),
                               (conf / "issued-tokens", 0o700), (conf / "issued-tokens/codex.auth", 0o600)]:
                self.assertEqual(path.stat().st_mode & 0o777, mode)
            conf.chmod(0o700)
            with self.assertRaises(Problem):
                cli._create_config_dir(conf, system=True)
            self.assertEqual(conf.stat().st_mode & 0o777, 0o700)
