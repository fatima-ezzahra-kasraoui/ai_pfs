import base64
import json
import os
import unittest
from unittest.mock import Mock, patch

import httpx

from app.agent.real_tools import RealToolBox
from app.agent.tools import ToolError
from app.integrations.gmail import GmailClient


class TransportTest(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, AGENT_MAIL_PROVIDER="gmail")
        env.start()
        self.addCleanup(env.stop)
        self.ids = {}
        self.downloads = []
        self.content = b"texte de test"
        self.filename = "essai.txt"
        self.mime = "text/plain"
        self.box = RealToolBox(gmail=GmailClient(Mock(access_token=lambda: "test"), httpx.MockTransport(self.reply)))

    def reply(self, request):
        assert request.method == "GET"
        path = request.url.path.split("/messages/")[1]
        if "/" not in path:
            aid = path + "_" + str(len(self.ids.get(path, "")))
            self.ids[path] = aid
            return httpx.Response(200, json={"id": path, "payload": {"parts": [
                {"filename": self.filename, "mimeType": self.mime,
                 "body": {"size": len(self.content), "attachmentId": aid}}]}})
        mid, _, aid = path.split("/")
        self.downloads.append((mid, aid))
        if self.ids[mid] != aid:
            return httpx.Response(404)
        return httpx.Response(200, json={"data": base64.urlsafe_b64encode(self.content).decode()})

    def read(self, mid):
        result = self.box.execute("read_email", {"email_id": mid})
        return json.loads(result.text)["attachments"][0]["attachmentId"]

    def download(self, mid, aid):
        result = self.box.execute("read_attachment", {"email_id": mid, "attachment_id": aid})
        return json.loads(result.text)["content"]

    def test_two_messages(self):
        a, b = self.read("first"), self.read("second")
        self.assertEqual(self.download("first", a), "texte de test")
        self.assertEqual(self.download("second", b), "texte de test")

    def test_other_message_rejected(self):
        a = self.read("first")
        self.read("second")
        with self.assertRaises(ToolError):
            self.download("second", a)
        self.assertEqual(self.downloads, [])

    def test_limit(self):
        self.content = b"x" * 5000001
        with self.assertRaisesRegex(ToolError, "volumineuse"):
            self.download("first", self.read("first"))
        self.assertEqual(self.downloads, [])

    def test_error_is_private(self):
        from app.agent.incoming_pdf import _pdf_error
        with self.assertLogs("app.agent.incoming_pdf") as capture:
            note = _pdf_error("Erreur : accès Google refusé (HTTP 403) secret@example.invalid")
        self.assertIn("refusé", note)
        self.assertNotIn("secret@", note + str(capture.output))

    def test_broken_pdf(self):
        self.mime = "application/pdf"
        self.filename = "test.pdf"
        with self.assertRaisesRegex(ToolError, "PDF illisible"):
            self.download("first", self.read("first"))
