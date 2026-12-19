import tempfile
import unittest
from types import SimpleNamespace

from app.agent.mail_review import Stale, detect, review


class Gmail:
    def __init__(self):
        self.api = self
        self.account = "admin@example.org"
        self.labels = {"INBOX","UNREAD","Label_Other"}
        self.posts = []
        self.version = 1

    def get_json(self, url, **kwargs):
        if url == "profile":
            return {"emailAddress":self.account}
        assert url == "messages/abcd1234"
        return {"id":"abcd1234","labelIds":list(self.labels),"historyId":str(self.version)}

    def request(self, method, url, json_body, **kwargs):
        assert method == "POST" and url == "messages/abcd1234/modify"
        self.posts.append(json_body)
        self.labels.update(json_body["addLabelIds"])
        self.labels.difference_update(json_body["removeLabelIds"])
        self.version += 1

    def _label_id(self, name):
        assert name == "AgentShield - Quarantaine"
        return "Label_1"

    def list_ids(self, query, count):
        return ["abcd1234"] if "INBOX" in self.labels else []

    def get_message(self, mid):
        return {"id":mid,"body":"PRIVATE","headers":{"Subject":"SECRET"}}


class TestReview(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.gmail = Gmail()

    def run_op(self, op, ticket="", actor="admin", kind="phishing"):
        return review(self.gmail, actor, op, ticket, lambda _:kind, self.dir.name+"/db")

    def test_scan_does_not_write_or_return_content(self):
        out = self.run_op("scan")
        self.assertNotIn("PRIVATE", str(out))
        self.assertNotIn("SECRET", str(out))
        self.assertFalse(self.gmail.posts)
        self.assertEqual(self.run_op("scan",kind=None)["items"], [])

    def test_restore_hold(self):
        self.roundtrip("hold","Label_1")

    def test_restore_spam(self):
        self.roundtrip("spam","SPAM")

    def roundtrip(self, op, marker):
        t = self.run_op("scan")["items"][0]["actions"]
        self.run_op(op,t[op])
        self.assertEqual(self.gmail.labels,{marker,"UNREAD","Label_Other"})
        with self.assertRaises(Stale):
            self.run_op(op,t[op])
        moved = self.run_op("list")["items"][0]
        self.assertEqual(moved["source"],op)
        self.run_op("restore", moved["actions"]["restore"])
        self.assertEqual(self.gmail.labels,{"INBOX","UNREAD","Label_Other"})
        self.assertEqual(self.run_op("list")["items"],[])
        self.assertEqual(len(self.gmail.posts),2)

    def test_changed_target(self):
        key = self.run_op("scan")["items"][0]["actions"]["spam"]
        self.gmail.version += 1
        with self.assertRaises(Stale):
            self.run_op("spam",key)
        self.assertFalse(self.gmail.posts)

    def test_actor_account_action_binding(self):
        key = self.run_op("scan",kind="injection")["items"][0]["actions"]["hold"]
        with self.assertRaises(Stale):
            self.run_op("spam",key)
        with self.assertRaises(Stale):
            self.run_op("hold",key,"other")
        self.gmail.account = "different@example.org"
        with self.assertRaises(Stale):
            self.run_op("hold",key)
        self.assertFalse(self.gmail.posts)

    def test_untracked_spam_is_not_restorable(self):
        self.gmail.labels = {"SPAM"}
        self.assertEqual(self.run_op("list")["items"],[])
        with self.assertRaises(Stale):
            self.run_op("restore","0"*48)

    def test_guard_failure_and_individual_detection(self):
        gate = SimpleNamespace(decision="BLOCK",reason_code="ENGINE_FAIL_CLOSED",events=[])
        hooks = SimpleNamespace(check_tool_content=lambda *args:gate)
        with self.assertRaises(Stale):
            detect(hooks, {}, "test")
        gate.reason_code = "B_PHISHING_BLOCKED"
        gate.events = [SimpleNamespace(verdict={"attackType":"phishing"})]
        self.assertEqual(detect(hooks, {}, "test"),"phishing")
        gate.events[0].verdict["degraded"] = True
        with self.assertRaises(Stale):
            detect(hooks, {}, "test")
