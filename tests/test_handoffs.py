"""Regression tests for handoffs across local and remote topic stores."""
import io
import os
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
