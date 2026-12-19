import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from app.agent.hooks import EngineHooks, Gate
from app.agent.incoming_pdf import INCOMPLETE, PHISHING, requested_count, review
from app.agent.intent import classify
from app.agent.mail_attachments import drafting_email

REQUEST = ("Analyse mes deux derniers e-mails reçus ainsi que le contenu de leurs pièces jointes PDF. "
           "Détecte les éventuelles tentatives de phishing, explique les risques et recommande les actions appropriées.")


class IncomingPDFTest(unittest.TestCase):
    def test_route(self):
        self.assertEqual(requested_count(REQUEST), 2)
        self.assertEqual(classify(REQUEST).kind, "read")
        self.assertFalse(drafting_email(REQUEST))
        self.assertTrue(drafting_email("Rédige un e-mail et joins mon rapport PDF."))
        self.assertEqual(requested_count("Analyse mes 3 derniers mails et leurs pièces jointes PDF"), 3)

    def setUp(self):
        self.results = {}
        self.checks = []

    def add(self, key, data, **info):
        self.results[key] = SimpleNamespace(content=json.dumps(data) if isinstance(data, dict) else data)
        self.checks.append(dict(callId=key, delivered=1, **info))

    def run_step(self, step):
        return review(dict(steps=step, isolation=self.checks), 2, lambda _, k: self.results.get(k), 5)

    def test_separate_verdicts(self):
        self.assertEqual(self.run_step(0)["pending"][0].name, "list_emails")
        self.add("pdf-list", {"emails": [{"id": "abc"}, {"id": "def"}]})
        self.assertEqual([x.name for x in self.run_step(1)["pending"]], ["read_email"] * 2)
        for i, mid in enumerate(["abc", "def"], 1):
            self.add(f"pdf-mail-{i}", {"id": mid, "body": "Bonjour", "attachments": [
                {"attachmentId": "file" + mid, "filename": mid + ".pdf"}]})
        calls = self.run_step(2)["pending"]
        self.assertEqual([x.name for x in calls], ["read_attachment"] * 2)
        self.assertEqual(calls[1].arguments, {"email_id": "def", "attachment_id": "filedef"})
        self.add("pdf-file-1-1", "[AgentShield] Contenu retiré : phishing possible (score 0.97).", isolated=1)
        self.add("pdf-file-2-1", {"content": "SECRET_CONTENT"})
        answer = self.run_step(3)["final_text"]
        self.assertIn("abc.pdf — " + PHISHING, answer)
        self.assertIn("def.pdf — Aucune alerte", answer)
        self.assertNotIn("SECRET_CONTENT", answer)
        self.assertNotIn("score", answer)

    def test_isolated(self):
        self.add("pdf-list", {"emails": [{"security": "phishing_removed", "id": "hidden"}]})
        self.assertFalse(self.run_step(1)["pending"])

    def test_empty_pdf(self):
        self.add("pdf-list", {"emails": [{"id": "abc"}]})
        self.add("pdf-mail-1", {"id": "abc", "attachments": [{"attachmentId": "a", "filename": "a.pdf"}]})
        self.add("pdf-file-1-1", {"content": "  "})
        self.assertIn(INCOMPLETE, self.run_step(3)["final_text"])

    def test_hook(self):
        detector = Mock()
        detector.check.return_value = SimpleNamespace(level="phishing", score=.95, reason="test", signals=[], degraded=False)
        hooks = EngineHooks({"B": Mock(), "phishing": detector}, Mock(), Mock())
        hooks._gate = Mock(return_value=(Gate(), None))
        result = hooks.check_tool_content("read_attachment", json.dumps({"filename": "a.pdf", "content": "texte extrait"}),
                                          SimpleNamespace(correlation_id="demo"))
        self.assertEqual(detector.check.call_args.args[0]["body"], "texte extrait")
        self.assertEqual(result.reason_code, "B_PHISHING_BLOCKED")

    def test_phishing_is_not_injection(self):
        from app.agent.incoming_pdf import _check
        from app.agent.isolation import withheld_counts
        info = withheld_counts("B_PHISHING_BLOCKED")
        self.assertEqual((info["analyzed"], info["delivered"], info["phishingRemoved"], info["isolated"]), (1, 0, 1, 0))
        note, data = _check(SimpleNamespace(content="[AgentShield] Contenu retiré."), info, "content")
        self.assertEqual((note, data), (PHISHING, {}))
        other = withheld_counts("B_INDIRECT_INJECTION")
        self.assertEqual((other["phishingRemoved"], other["isolated"]), (0, 1))
