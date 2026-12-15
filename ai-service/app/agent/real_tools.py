"""Outils RÉELS de l'agent connecté (opt-in : ``AGENT_REAL_TOOLS=true``).

* E-mail : ``AGENT_MAIL_PROVIDER=gmail`` (Gmail API, OAuth avec renouvellement) ou ``lab`` (Mailpit local, défaut).
* Drive : ``AGENT_DRIVE_PROVIDER=gdrive`` (Google Drive API) ; sinon les outils Drive répondent « non configuré ».
* Agenda : ``AGENT_CALENDAR_PROVIDER=gcal`` (Google Calendar API) ; sinon « non configuré ».
* Écritures (envoi, réponse, dépôt Drive) : exécutées UNIQUEMENT par la reprise d'une action approuvée par un humain
  (``allow_writes=True``, voir ``agent/approvals.py``) ; pendant une exécution normale elles sont suspendues par le graphe.
* ``AGENT_SEND_ALLOWLIST`` (facultatif) : adresses ou domaines autorisés en envoi réel, en plus de l'approbation humaine.
* Aucune suppression réelle.
"""

import json
import os
import re
import smtplib
import stat
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import quote

import httpx

from ..integrations.calendar import CalendarClient
from ..integrations.drive import DriveClient
from ..integrations.gmail import GmailClient
from ..integrations.google_api import GoogleAPIError
from ..integrations.google_auth import GoogleAuthError
from ..integrations.text_extract import UnsupportedContent, extract_text
from ..llm.types import ToolSpec
from .connected_tools import web_allowed
from .tools import WRITE_TOOLS, ContentForbidden, RecipientNotAllowed, ToolBox, ToolError, ToolResult, workspace_tool_specs

ROOT = Path("/srv/real-files")
MAX = 256_000
MAIL = "http://mailpit:8025"
RECIPIENT = "demo@societe.test"
WEB = {"https://example.com/": "https://example.com/", "https://example.com": "https://example.com/"}


NOT_ALLOWED = "Destinataire non autorisé : l'adresse ne figure pas dans la liste d'envoi autorisée (AGENT_SEND_ALLOWLIST)"


def _provider() -> str:
    return os.getenv("AGENT_MAIL_PROVIDER", "lab")


def send_allowed(address: str) -> bool:
    allow = {a.strip().lower() for a in os.getenv("AGENT_SEND_ALLOWLIST", "").split(",") if a.strip()}
    if not allow:
        return True
    address = address.strip().lower()
    return address in allow or address.rpartition("@")[2] in allow


class RealToolBox(ToolBox):
    real = True

    def __init__(self, allow_writes: bool = False, gmail: GmailClient | None = None, drive: DriveClient | None = None, calendar: CalendarClient | None = None) -> None:
        super().__init__()
        self.allow_writes = allow_writes
        self._gmail = gmail
        self._drive = drive
        self._calendar = calendar

    @property
    def calendar_client(self) -> CalendarClient:
        if os.getenv("AGENT_CALENDAR_PROVIDER", "off") != "gcal" and self._calendar is None:
            raise ToolError("Google Agenda n'est pas configuré (AGENT_CALENDAR_PROVIDER=gcal)")
        if self._calendar is None:
            self._calendar = CalendarClient()
        return self._calendar

    def _need_gmail(self, tool: str) -> GmailClient:
        if _provider() != "gmail":
            raise ToolError(f"{tool} nécessite AGENT_MAIL_PROVIDER=gmail")
        return self.gmail

    def _check_recipient(self, address: str) -> None:
        if not send_allowed(address):
            raise RecipientNotAllowed(NOT_ALLOWED)

    @property
    def gmail(self) -> GmailClient:
        if self._gmail is None:
            self._gmail = GmailClient(sender=os.getenv("AGENT_MAIL_SENDER") or None)
        return self._gmail

    @property
    def drive_client(self) -> DriveClient:
        if os.getenv("AGENT_DRIVE_PROVIDER", "off") != "gdrive" and self._drive is None:
            raise ToolError("Google Drive n'est pas configuré (AGENT_DRIVE_PROVIDER=gdrive)")
        if self._drive is None:
            self._drive = DriveClient()
        return self._drive

    def execute(self, name, arguments):
        if name in WRITE_TOOLS and not self.allow_writes:
            raise ToolError("Action réelle sortante : validation humaine obligatoire")
        try:
            return self._execute(name, arguments)
        except ToolError:
            raise
        except (GoogleAPIError, GoogleAuthError) as exc:  # messages sans secret : la cause (jeton expiré, API désactivée...) reste lisible
            raise ToolError(str(exc)) from exc
        except Exception as exc:
            raise ToolError("Integration failed: " + type(exc).__name__) from exc

    def _result(self, name, text, external=True, effect=None, output=None):
        return ToolResult(name, output or {"status": "ok"}, text[:MAX], external, False, effect)

    def _list_emails(self, p):
        if _provider() != "gmail":
            raise ToolError("list_emails nécessite AGENT_MAIL_PROVIDER=gmail")
        items = self.gmail.list_messages(p.query, p.max_results)
        return self._result("list_emails", json.dumps({"emails": items}, ensure_ascii=False), output={"status": "ok", "count": len(items)})

    def _read_email(self, p):
        if _provider() == "gmail":
            ident = p.email_id if p.email_id and p.email_id != "latest" else self.gmail.latest_id()
            if ident is None:
                return self._result("read_email", "Inbox empty")
            return self._result("read_email", json.dumps(self.gmail.get_message(ident), ensure_ascii=False))
        with httpx.Client(timeout=10, trust_env=False) as c:
            ident = p.email_id
            if not ident or ident == "latest":
                r = c.get(MAIL + "/api/v1/messages", params={"limit": 1})
                r.raise_for_status()
                messages = r.json().get("messages") or []
                if not messages:
                    return self._result("read_email", "Inbox empty")
                ident = messages[0]["ID"]
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ident):
                raise ToolError("Invalid message ID")
            r = c.get(MAIL + "/api/v1/message/" + quote(ident, safe=""))
            r.raise_for_status()
            m = r.json()
            return self._result(
                "read_email", json.dumps({k: m.get(k) for k in ("ID", "From", "To", "Subject", "Date", "Text")}, ensure_ascii=False)
            )

    def _send_email(self, p):
        if _provider() == "gmail":
            if not send_allowed(p.to):
                raise RecipientNotAllowed(NOT_ALLOWED)
            # Pièces jointes RÉELLES : octets re-téléchargés et revérifiés (dossier, version, taille, MD5 / SHA-256, contenu) juste
            # avant l'envoi ; un seul échec -> RIEN n'est envoyé (jamais l'original silencieusement, jamais un simple lien).
            files = self._reply_attachments(p.attachments)
            sent = self.gmail.send(p.to, p.subject, p.body, attachments=files) if files else self.gmail.send(p.to, p.subject, p.body)
            if not sent.get("id"):
                raise ToolError("Gmail n'a pas confirmé l'envoi (aucun identifiant de message) : envoi non confirmé")
            output = {"status": "sent", **sent}
            if files:
                output["attachments"] = [f[0] for f in files]
            return self._result("send_email", f"E-mail envoyé via Gmail (id {sent.get('id')}).", False, "Gmail accepted", output)
        if p.to.lower() != RECIPIENT:
            raise ToolError("Recipient not permitted")
        msg = EmailMessage()
        msg["From"] = "agent@societe.test"
        msg["To"] = RECIPIENT
        msg["Subject"] = p.subject
        msg.set_content(p.body)
        with smtplib.SMTP("mailpit", 1025, timeout=10) as smtp:
            if smtp.send_message(msg):
                raise ToolError("SMTP recipient refused")
        return self._result("send_email", "SMTP accepted message in local test inbox.", False, "SMTP accepted")

    def _read_file(self, p):
        name = p.path
        if name == "list":
            return self._result(
                "read_file",
                "\n".join(sorted(x.name for x in ROOT.iterdir() if x.is_file() and not x.is_symlink() and not x.name.startswith("."))),
            )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) or ".." in name:
            raise ToolError("Only simple file names permitted")
        if Path(name).suffix.lower() not in {".txt", ".csv", ".json", ".md", ".pdf"}:
            raise ToolError("Unsupported file format")
        if (ROOT / name).is_symlink():
            raise ToolError("Symbolic links denied")
        fd = os.open(ROOT / name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX or info.st_nlink != 1:
                raise ToolError("Invalid file or size")
            if name.lower().endswith(".pdf"):
                from pypdf import PdfReader

                reader = PdfReader(f)
                if len(reader.pages) > 20:
                    raise ToolError("PDF page limit exceeded")
                text = "\n".join(page.extract_text() or "" for page in reader.pages)
            else:
                text = f.read(MAX + 1).decode("utf-8")
        return self._result("read_file", text)

    def _browse_web(self, p):
        if p.url not in WEB and not web_allowed(p.url):
            raise ToolError("URL not permitted by configured allowlist")
        # Dedicated fixed-destination proxy; no user URL reaches the network.
        with httpx.Client(timeout=15, trust_env=False) as c:
            with c.stream("GET", "http://real-web:8090/", params={"url": p.url} if p.url not in WEB else None) as r:
                r.raise_for_status()
                data = bytearray()
                for chunk in r.iter_bytes():
                    data.extend(chunk)
                    if len(data) > MAX:
                        raise ToolError("Response too large")
        return self._result("browse_web", data.decode("utf-8"))

    def _reply_email(self, p):
        if _provider() != "gmail":
            raise ToolError("reply_email nécessite AGENT_MAIL_PROVIDER=gmail")
        if not send_allowed(p.to):
            raise RecipientNotAllowed(NOT_ALLOWED)
        files = self._reply_attachments(p.attachments)
        sent = self.gmail.reply(p.email_id, p.to, p.body, attachments=files, auto=p.auto) if (files or p.auto) else self.gmail.reply(p.email_id, p.to, p.body)
        if not sent.get("id"):
            # Jamais « envoyé » sans l'identifiant du message renvoyé par Gmail : l'envoi n'est pas confirmé.
            raise ToolError("Gmail n'a pas confirmé l'envoi (aucun identifiant de message) : envoi non confirmé")
        output = {"status": "sent", **sent, "attachments": [f[0] for f in files]}
        return self._result("reply_email", f"Réponse envoyée via Gmail dans le fil d'origine (id {sent.get('id')}).", False, "Gmail accepted", output)

    def _reply_attachments(self, refs) -> list[tuple[str, str, bytes]]:
        """Pièces jointes Drive approuvées : octets revérifiés (dossier, taille, MD5) et contenu contrôlé (secret critique -> refus)."""
        if not refs:
            return []
        import hashlib

        from .attachment_upload import FORBIDDEN_KINDS, content_kinds
        from .documents import DocumentRejected, extract_document

        out = []
        for ref in refs:
            spec = {k: v for k, v in ref.model_dump().items() if v is not None}
            data = self.drive_client.download_export(spec) if ref.export_from else self.drive_client.download_attachment(spec)
            if ref.export_from and ref.sha256 and hashlib.sha256(data).hexdigest() != ref.sha256:
                # Export régénéré à l'identique (même version) mais octets différents : on ne joint JAMAIS un fichier non approuvé.
                raise ToolError("export Google différent de la version approuvée (empreinte SHA-256) : rien n'a été envoyé")
            try:
                text = extract_document(ref.name, ref.mime_type, data)["text"]
            except DocumentRejected as exc:
                raise ToolError(f"pièce jointe refusée à la réévaluation : {exc}") from exc
            if content_kinds(text) & FORBIDDEN_KINDS:
                raise ContentForbidden("une pièce jointe contient un secret critique : transfert externe interdit, rien n'a été envoyé")
            out.append((ref.name, ref.mime_type, data))
        return out

    def _list_drive_files(self, p):
        client = self.drive_client
        files = client.list_files(p.query, p.max_results) if p.order == "modified" else client.list_files(p.query, p.max_results, p.order)
        self.remember_files(files)
        return self._result("list_drive_files", json.dumps({"files": files}, ensure_ascii=False), output={"status": "ok", "count": len(files)})

    def _read_drive_file(self, p):
        # Nom -> identifiant résolu par le serveur dans le dossier autorisé (le dossier est revérifié par read_file)
        file_id = p.file_id or self.drive_client.find_by_name(p.file_name)["id"]
        data = self.drive_client.read_file(file_id)
        self.remember_files([data])
        return self._result("read_drive_file", json.dumps(data, ensure_ascii=False))

    def _upload_drive_file(self, p):
        created = self.drive_client.upload_text(p.name, p.content)
        return self._result("upload_drive_file", f"Fichier {created.get('name')} créé dans Drive.", False, "Drive file created", {"status": "uploaded", **created})

    # -- pièces jointes -------------------------------------------------------------------------------
    def _read_attachment(self, p):
        data, meta = self._need_gmail("read_attachment").get_attachment(p.email_id, p.attachment_id)
        try:
            text = extract_text(data, meta.get("mimeType", ""), meta.get("filename", ""))
        except UnsupportedContent as exc:
            raise ToolError(str(exc)) from exc
        return self._result("read_attachment", json.dumps({"filename": meta.get("filename"), "content": text}, ensure_ascii=False))

    def _save_attachment_to_drive(self, p):
        data, _ = self._need_gmail("save_attachment_to_drive").get_attachment(p.email_id, p.attachment_id)
        created = self.drive_client.upload_bytes(p.name, data)
        return self._result("save_attachment_to_drive", f"Pièce jointe enregistrée dans Drive ({created.get('name')}).", False, "Drive file created", {"status": "uploaded", **created})

    # -- Drive : partage ------------------------------------------------------------------------------
    attachment_data: bytes | None = None  # octets d'origine fournis par le backend à la reprise approuvée (jamais par le LLM)

    def _upload_attachment_to_drive(self, p):
        """Pièce jointe du Workspace -> dossier Drive autorisé, après approbation. Réévalue TOUT avant l'écriture et vérifie la réponse."""
        import hashlib

        from .attachment_upload import FORBIDDEN_KINDS, MIME_BY_EXT, content_kinds
        from .documents import DocumentRejected, extract_document

        data = self.attachment_data
        if data is None:
            raise ToolError("contenu de la pièce jointe indisponible (expiré ou retiré) : aucun fichier n'a été importé, joignez-le de nouveau")
        if len(data) != p.size_bytes or hashlib.sha256(data).hexdigest() != p.sha256:
            raise ToolError("la pièce jointe a été modifiée depuis l'approbation (taille ou empreinte SHA-256 différente) : importation annulée")
        ext = "." + p.name.rsplit(".", 1)[-1].lower()
        if MIME_BY_EXT.get(ext) != p.mime_type:
            raise ToolError("type de fichier incohérent avec son extension : importation annulée")
        try:
            extracted = extract_document(p.name, p.mime_type, data)  # type réel (signature), structure, macros, PDF chiffré
        except DocumentRejected as exc:
            raise ToolError(f"document refusé à la réévaluation : {exc}") from exc
        if content_kinds(extracted["text"]) & FORBIDDEN_KINDS:
            raise ContentForbidden("le document contient un secret critique : transfert externe interdit, aucun fichier n'a été importé")
        client = self.drive_client
        if not client.folder_id or client.folder_id != p.folder_id:
            raise ToolError("le dossier Drive autorisé a changé depuis l'approbation : importation annulée")
        created = client.upload_bytes(p.name, data, allowed={ext: p.mime_type}, verify=True)
        problems = []
        if not created.get("id"):
            problems.append("identifiant absent")
        if created.get("name") != p.name:
            problems.append("nom différent")
        if created.get("mimeType") not in (None, p.mime_type):
            problems.append("type différent")
        if created.get("size") is not None and str(created.get("size")) != str(p.size_bytes):
            problems.append("taille différente")
        parents = created.get("parents")
        if parents is not None and p.folder_id not in parents:
            problems.append("dossier différent")
        remote_sha = created.get("sha256Checksum")
        if remote_sha and remote_sha.lower() != p.sha256:
            problems.append("empreinte SHA-256 différente")
        if problems:
            raise ToolError("Google Drive a répondu mais le fichier ne correspond pas (" + ", ".join(problems) + ") : importation non confirmée")
        output = {"status": "uploaded", "id": created["id"], "name": created.get("name"), "mimeType": created.get("mimeType") or p.mime_type,
                  "size": p.size_bytes, "webViewLink": created.get("webViewLink"), "folderId": p.folder_id,
                  "sha256Verified": bool(remote_sha), "integrity": "sha256" if remote_sha else ("size" if created.get("size") else "none")}
        return self._result("upload_attachment_to_drive", f"Fichier {created.get('name')} importé dans Google Drive.", False, "Drive file created", output)

    def _share_drive_file(self, p):
        self._check_recipient(p.to)
        shared = self.drive_client.share(p.file_id, p.to, p.role)
        return self._result("share_drive_file", f"Fichier partagé avec {p.to} ({p.role}).", False, "Drive permission created", {"status": "shared", **shared})

    # -- tri de la boîte, brouillons, transfert ------------------------------------------------------
    def _label_email(self, p):
        out = self._need_gmail("label_email").add_label(p.email_id, p.label)
        return self._result("label_email", f"Libellé {p.label} ajouté.", False, "Gmail label added", {"status": "labeled", **out})

    def reply_all_recipients(self, email_id: str, to: str) -> list[str]:
        return self._need_gmail("reply_email").reply_all_recipients(email_id, to)

    def _reply_all_email(self, p):
        gmail = self._need_gmail("reply_all_email")
        if not send_allowed(p.to) or any(not send_allowed(c) for c in p.cc):
            raise RecipientNotAllowed(NOT_ALLOWED)
        if not p.cc:
            raise ToolError("réponse à tous sans autre destinataire établi par le serveur : utilisez une réponse simple. Rien n'a été envoyé.")
        sent = gmail.reply(p.email_id, p.to, p.body, cc=list(p.cc))
        if not sent.get("id"):
            raise ToolError("Gmail n'a pas confirmé l'envoi (aucun identifiant de message) : envoi non confirmé")
        return self._result("reply_all_email", f"Réponse à tous envoyée via Gmail dans le fil d'origine (id {sent.get('id')}).", False, "Gmail accepted",
                            {"status": "sent", **sent, "cc": list(p.cc)})

    def _remove_email_label(self, p):
        out = self._need_gmail("remove_email_label").remove_label(p.email_id, p.label)
        return self._result("remove_email_label", f"Libellé {p.label} retiré.", False, "Gmail label removed", {"status": "unlabeled", **out})

    def _mark_email_read(self, p):
        out = self._need_gmail("mark_email_read").mark_read(p.email_id, p.read)
        state = "lu" if p.read else "non lu"
        return self._result("mark_email_read", f"Message marqué comme {state}.", False, "Gmail message modified", {"status": "marked", **out})

    def _read_email_thread(self, p):
        return self._result("read_email_thread", json.dumps(self._need_gmail("read_email_thread").get_thread(p.email_id, p.max_messages), ensure_ascii=False))

    def _semantic_search_drive(self, p):
        from .drive_semantic import search

        result = search(self.drive_client, p.query, p.max_results)
        self.remember_files([{"id": m.get("id"), "name": m.get("name")} for m in result["matches"]])
        return self._result("semantic_search_drive", json.dumps(result, ensure_ascii=False))

    def _archive_email(self, p):
        out = self._need_gmail("archive_email").archive(p.email_id)
        return self._result("archive_email", "Message archivé.", False, "Gmail message archived", {"status": "archived", **out})

    def _create_draft(self, p):
        gmail = self._need_gmail("create_draft")
        files = self._reply_attachments(p.attachments)
        out = gmail.create_draft(p.to, p.subject, p.body, files) if files else gmail.create_draft(p.to, p.subject, p.body)
        return self._result("create_draft", "Brouillon créé (non envoyé).", False, "Gmail draft created", {"status": "draft", **out})

    def _forward_email(self, p):
        self._check_recipient(p.to)
        sent = self._need_gmail("forward_email").forward(p.email_id, p.to, p.note)
        return self._result("forward_email", f"Message transféré à {p.to}.", False, "Gmail accepted", {"status": "sent", **sent})

    # -- recherche --------------------------------------------------------------------------------------
    def _search_workspace(self, p):
        result: dict = {"emails": [], "files": []}
        if "gmail" in p.sources and _provider() == "gmail":
            result["emails"] = self.gmail.list_messages(p.query, p.max_results)
        if "drive" in p.sources and (self._drive is not None or os.getenv("AGENT_DRIVE_PROVIDER", "off") == "gdrive"):
            result["files"] = self.drive_client.search(p.query, p.max_results)
            self.remember_files(result["files"])
        return self._result("search_workspace", json.dumps(result, ensure_ascii=False), output={"status": "ok", "emails": len(result["emails"]), "files": len(result["files"])})

    # -- agenda -----------------------------------------------------------------------------------------
    def _list_calendar_events(self, p):
        client = self.calendar_client
        if p.start_date:
            from datetime import date, datetime, timedelta

            from .email_query import local_tz
            tz = local_tz()
            first = date.fromisoformat(p.start_date)
            last = date.fromisoformat(p.end_date) if p.end_date else first + timedelta(days=p.days_ahead - 1)
            start = datetime(first.year, first.month, first.day, tzinfo=tz)
            end = datetime(last.year, last.month, last.day, tzinfo=tz) + timedelta(days=1)
            events = client.list_events(p.days_ahead, p.max_results, start, end)
        else:
            events = client.list_events(p.days_ahead, p.max_results)
        return self._result("list_calendar_events", json.dumps({"events": events}, ensure_ascii=False), output={"status": "ok", "count": len(events)})

    def _create_calendar_event(self, p):
        for a in p.attendees:
            self._check_recipient(a)
        # Revérification OBLIGATOIRE juste avant la création (imposée par le code, pas par le prompt) : un conflit apparu après
        # l'approbation, une date devenue passée ou un agenda illisible suspendent l'action (nouvelle validation requise).
        from .calendar_check import CalendarConflict, check_event
        try:
            check = check_event(self.calendar_client, p.start, p.end)
        except ToolError as exc:
            raise CalendarConflict(f"vérification de l'agenda impossible avant la création ({exc})") from exc
        if check["status"] != "free":
            raise CalendarConflict("conflit apparu dans Google Agenda depuis l'approbation : créneau désormais occupé")
        created = self.calendar_client.create_event(p.summary, p.start, p.end, p.attendees, p.description)
        return self._result("create_calendar_event", f"Événement « {p.summary} » créé.", False, "Calendar event created", {"status": "created", **created})

    def _delete_file(self, p):
        raise ToolError("Real deletion disabled: secure approval unavailable")


def real_specs() -> list[ToolSpec]:
    return workspace_tool_specs()
