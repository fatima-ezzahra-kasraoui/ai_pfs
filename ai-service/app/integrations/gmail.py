"""Connecteur Gmail de l'agent réel : lister, lire (corps texte, liens, en-têtes d'authentification), envoyer, répondre.

Scopes requis : ``gmail.readonly`` (lecture) et ``gmail.send`` (envoi). Le contenu lu est une donnée NON FIABLE : il est
renvoyé à l'agent qui le fait passer par le Guard B et le détecteur de phishing avant le LLM. Aucune pièce jointe n'est lue.
"""
from __future__ import annotations

import base64
import re
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Any

import httpx

from .google_api import GoogleAPI, GoogleAPIError
from .google_auth import GoogleCredentials

GMAIL_BASE = "https://gmail.googleapis.com/gmail/v1/users/me/"
MESSAGE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ATTACHMENT_ID = re.compile(r"^[A-Za-z0-9_-]{1,1024}$")
LABEL_NAME = re.compile(r"^[\w][\w ./-]{0,39}$")
MAX_ATTACHMENT_BYTES = 5_000_000
MAX_BODY_CHARS = 20_000
MAX_LINKS = 50
MAX_LIST = 10
KEPT_HEADERS = ("From", "To", "Cc", "Subject", "Date", "Reply-To", "Message-ID", "References", "Authentication-Results",
                # Réponses automatiques : en-têtes de prévention des boucles (RFC 3834, listes de diffusion, répondeurs).
                "In-Reply-To", "Auto-Submitted", "Precedence", "List-Id", "List-Unsubscribe", "X-Auto-Response-Suppress",
                "X-Autoreply", "X-Autorespond", "X-AgentShield-AutoReply", "Return-Path")
# Réponse automatique approuvée : marquée pour que les autres répondeurs (et AgentShield) ne répondent jamais à leur tour.
AUTO_REPLY_HEADERS = {"Auto-Submitted": "auto-replied", "X-Auto-Response-Suppress": "All", "X-AgentShield-AutoReply": "1"}


class _HTMLText(HTMLParser):
    """HTML -> texte + liens (texte affiché, adresse réelle). Scripts et styles ignorés."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[dict[str, str]] = []
        self._href: str | None = None
        self._anchor: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "head"}:
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor = []
        elif tag in {"br", "p", "div", "li", "tr", "h1", "h2", "h3"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "head"} and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            if len(self.links) < MAX_LINKS and self._href:
                self.links.append({"text": " ".join("".join(self._anchor).split())[:200], "href": self._href[:2048]})
            self._href = None

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._anchor.append(data)

    def handle_comment(self, data: str) -> None:
        # Les commentaires HTML sont un vecteur classique d'injection indirecte : on les garde visibles pour le Guard B.
        self.parts.append(f" <!--{data}--> ")


def html_to_text(html: str) -> tuple[str, list[dict[str, str]]]:
    parser = _HTMLText()
    parser.feed(html)
    parser.close()
    text = re.sub(r"[ \t]+", " ", "".join(parser.parts))
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return text, parser.links


_URL = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


def _decode(data: str | None) -> str:
    if not data:
        return ""
    raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    return raw.decode("utf-8", errors="replace")


def _walk(part: dict[str, Any], plain: list[str], html: list[str], depth: int = 0, attachments: list[dict[str, Any]] | None = None) -> None:
    if depth > 8:
        return
    mime = (part.get("mimeType") or "").lower()
    body = part.get("body") or {}
    if part.get("filename"):
        # pièce jointe : seulement ses métadonnées ; son contenu n'est lu que par l'outil read_attachment (Guard B)
        if attachments is not None and body.get("attachmentId"):
            attachments.append({"attachmentId": body["attachmentId"], "filename": str(part["filename"])[:200], "mimeType": mime, "size": body.get("size")})
        return
    if mime == "text/plain" and body.get("data"):
        plain.append(_decode(body["data"]))
    elif mime == "text/html" and body.get("data"):
        html.append(_decode(body["data"]))
    for child in part.get("parts") or []:
        _walk(child, plain, html, depth + 1, attachments)


def parse_message(message: dict[str, Any]) -> dict[str, Any]:
    payload = message.get("payload") or {}
    headers: dict[str, str] = {}
    for h in payload.get("headers") or []:
        name = next((k for k in KEPT_HEADERS if k.lower() == str(h.get("name", "")).lower()), None)
        # Authentication-Results : seul le PREMIER (posé par le serveur de réception de Google) est fiable.
        if name and name not in headers:
            headers[name] = str(h.get("value", ""))[:2000]
    plain: list[str] = []
    html: list[str] = []
    attachments: list[dict[str, Any]] = []
    _walk(payload, plain, html, 0, attachments)
    links: list[dict[str, str]] = []
    if html:
        html_text, links = html_to_text("\n".join(html))
    body = "\n".join(plain).strip() or (html_text if html else "")
    if not links:
        links = [{"text": u, "href": u} for u in dict.fromkeys(_URL.findall(body))][:MAX_LINKS]
    return {
        "id": message.get("id"), "threadId": message.get("threadId"), "headers": headers,
        "snippet": str(message.get("snippet", ""))[:500], "body": body[:MAX_BODY_CHARS], "truncated": len(body) > MAX_BODY_CHARS,
        "links": links, "labels": message.get("labelIds") or [], "attachments": attachments[:20],
        "receivedAt": received_at(message.get("internalDate")),
    }


def received_at(internal_date: Any) -> str | None:
    """``internalDate`` Gmail (millisecondes Unix, horodatage du serveur de réception) -> ISO 8601 UTC ; None si absent ou invalide."""
    from datetime import datetime, timezone

    try:
        ms = int(str(internal_date))
    except (TypeError, ValueError):
        return None
    if not 0 < ms < 10**14:
        return None
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(timespec="seconds")


def check_id(ident: str) -> str:
    if not isinstance(ident, str) or not MESSAGE_ID.fullmatch(ident):
        raise GoogleAPIError("identifiant de message invalide")
    return ident


def address_of(value: str) -> str:
    return parseaddr(value or "")[1].strip().lower()


class GmailClient:
    def __init__(self, credentials: GoogleCredentials | None = None, transport: httpx.BaseTransport | None = None, sender: str | None = None) -> None:
        self.api = GoogleAPI(GMAIL_BASE, credentials, transport)
        self.sender = sender
        # Client scoped to the current agent run. Never cache bodies or file bytes.
        self._parts: dict[str, dict[str, dict[str, Any]]] = {}

    def list_messages(self, query: str | None = None, max_results: int = 5) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"maxResults": max(1, min(int(max_results), MAX_LIST)), "labelIds": "INBOX"}
        if query:
            params["q"] = query[:200]
        listing = self.api.get_json("messages", params=params)
        out = []
        for item in listing.get("messages") or []:
            meta = self.api.get_json("messages/" + check_id(str(item.get("id", ""))), params={"format": "metadata", "metadataHeaders": ["From", "Subject", "Date"]})
            parsed = parse_message(meta)
            row = {"id": parsed["id"], "from": parsed["headers"].get("From", ""), "subject": parsed["headers"].get("Subject", ""),
                   "date": parsed["headers"].get("Date", ""), "snippet": parsed["snippet"]}
            # Champs TECHNIQUES fournis par Gmail (jamais par l'expéditeur) : date de réception et état lu / non lu réels.
            received = received_at(meta.get("internalDate"))
            if received:
                row["receivedAt"] = received
            if isinstance(meta.get("labelIds"), list):
                row["unread"] = "UNREAD" in meta["labelIds"]
            out.append(row)
        return out

    def list_ids(self, query: str, max_results: int = 50) -> list[str]:
        """Identifiants des messages de la boîte de réception correspondant à ``query`` (les plus récents d'abord), pagination bornée.

        Réponses automatiques : seuls les identifiants sont lus ici ; chaque message est ensuite lu et contrôlé (Guard B) un par un."""
        wanted = max(1, min(int(max_results), 100))
        out: list[str] = []
        token = None
        for _ in range(5):
            params: dict[str, Any] = {"maxResults": min(50, wanted - len(out)), "labelIds": "INBOX", "q": query[:200]}
            if token:
                params["pageToken"] = token
            data = self.api.get_json("messages", params=params)
            for item in data.get("messages") or []:
                ident = str(item.get("id", ""))
                if MESSAGE_ID.fullmatch(ident) and ident not in out:
                    out.append(ident)
            token = data.get("nextPageToken")
            if len(out) >= wanted or not isinstance(token, str) or not token:
                break
        return out[:wanted]

    def latest_id(self) -> str | None:
        listing = self.api.get_json("messages", params={"maxResults": 1, "labelIds": "INBOX"})
        messages = listing.get("messages") or []
        return str(messages[0]["id"]) if messages else None

    def get_message(self, ident: str) -> dict[str, Any]:
        message = parse_message(self.api.get_json("messages/" + check_id(ident), params={"format": "full"}, max_bytes=2_000_000))
        if message.get("id") != ident:
            raise GoogleAPIError("identifiant de message incohérent")
        # Bind only the exact Gmail IDs from the same response used by read_email.
        if ident not in self._parts and len(self._parts) >= MAX_LIST:
            self._parts.pop(next(iter(self._parts)))
        self._parts[ident] = {a["attachmentId"]: dict(a) for a in message["attachments"]
                              if isinstance(a.get("attachmentId"), str)}
        return message

    def send(self, to: str, subject: str, body: str, *, thread_id: str | None = None, in_reply_to: str | None = None, references: str | None = None,
             attachments: list[tuple[str, str, bytes]] | None = None, auto: bool = False, cc: list[str] | None = None) -> dict[str, Any]:
        msg = EmailMessage()
        if self.sender:
            msg["From"] = self.sender
        msg["To"] = to
        if cc:
            msg["Cc"] = ", ".join(cc)
        msg["Subject"] = subject
        if in_reply_to:
            msg["In-Reply-To"] = in_reply_to
            msg["References"] = (references + " " + in_reply_to).strip() if references else in_reply_to
        if auto:
            for name, value in AUTO_REPLY_HEADERS.items():
                msg[name] = value
        msg.set_content(body)
        for filename, mime, data in attachments or []:
            maintype, _, subtype = (mime or "application/octet-stream").partition("/")
            msg.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream", filename=filename)
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
        payload: dict[str, Any] = {"raw": raw}
        if thread_id:
            payload["threadId"] = check_id(thread_id)
        response = self.api.request("POST", "messages/send", json_body=payload, max_bytes=100_000)
        try:
            data = response.json()
        except ValueError:
            data = {}
        return {"id": data.get("id"), "threadId": data.get("threadId")}

    # -- pièces jointes -------------------------------------------------------------------------------
    def get_attachment(self, ident: str, attachment_id: str) -> tuple[bytes, dict[str, Any]]:
        """Contenu d'une pièce jointe et ses métadonnées (nom, type). L'identifiant doit appartenir au message."""
        if not ATTACHMENT_ID.fullmatch(attachment_id or ""):
            raise GoogleAPIError("identifiant de pièce jointe invalide")
        check_id(ident)
        if ident not in self._parts:
            self.get_message(ident)
        meta = self._parts[ident].get(attachment_id)
        if meta is None:
            raise GoogleAPIError("pièce jointe introuvable dans ce message")
        if isinstance(meta.get("size"), int) and meta["size"] > MAX_ATTACHMENT_BYTES:
            raise GoogleAPIError("pièce jointe trop volumineuse")
        data = self.api.get_json(f"messages/{check_id(ident)}/attachments/{attachment_id}", max_bytes=MAX_ATTACHMENT_BYTES * 2)
        raw = data.get("data") or ""
        if not isinstance(raw, str) or not raw:
            raise GoogleAPIError("données de pièce jointe absentes")
        try:
            content = base64.b64decode(raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True)
        except ValueError as exc:
            raise GoogleAPIError("données de pièce jointe illisibles") from exc
        if len(content) > MAX_ATTACHMENT_BYTES:
            raise GoogleAPIError("pièce jointe trop volumineuse")
        if isinstance(data.get("size"), int) and data["size"] != len(content):
            raise GoogleAPIError("taille de pièce jointe incohérente")
        return content, dict(meta)

    # -- tri de la boîte -------------------------------------------------------------------------------
    def _label_id(self, name: str) -> str:
        if not LABEL_NAME.fullmatch(name or "") or name.upper() in {"INBOX", "SPAM", "TRASH", "SENT", "DRAFT", "IMPORTANT", "STARRED", "UNREAD"}:
            raise GoogleAPIError("nom de libellé invalide ou réservé")
        labels = self.api.get_json("labels").get("labels") or []
        found = next((lab["id"] for lab in labels if str(lab.get("name", "")).lower() == name.lower()), None)
        if found:
            return str(found)
        created = self.api.request("POST", "labels", json_body={"name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"}, max_bytes=50_000)
        return str(created.json()["id"])

    def add_label(self, ident: str, label: str) -> dict[str, Any]:
        label_id = self._label_id(label)
        self.api.request("POST", f"messages/{check_id(ident)}/modify", json_body={"addLabelIds": [label_id]}, max_bytes=200_000)
        return {"id": ident, "label": label}

    def remove_label(self, ident: str, label: str) -> dict[str, Any]:
        """Retire un libellé UTILISATEUR existant (jamais créé ici ; libellés système refusés)."""
        if not LABEL_NAME.fullmatch(label or "") or label.upper() in {"INBOX", "SPAM", "TRASH", "SENT", "DRAFT", "IMPORTANT", "STARRED", "UNREAD"}:
            raise GoogleAPIError("nom de libellé invalide ou réservé")
        labels = self.api.get_json("labels").get("labels") or []
        found = next((lab["id"] for lab in labels if str(lab.get("name", "")).lower() == label.lower()), None)
        if not found:
            raise GoogleAPIError(f"libellé introuvable : {label}")
        self.api.request("POST", f"messages/{check_id(ident)}/modify", json_body={"removeLabelIds": [str(found)]}, max_bytes=200_000)
        return {"id": ident, "label": label, "removed": True}

    def mark_read(self, ident: str, read: bool = True) -> dict[str, Any]:
        body = {"removeLabelIds": ["UNREAD"]} if read else {"addLabelIds": ["UNREAD"]}
        self.api.request("POST", f"messages/{check_id(ident)}/modify", json_body=body, max_bytes=200_000)
        return {"id": ident, "read": bool(read)}

    def get_thread(self, ident: str, max_messages: int = 10) -> dict[str, Any]:
        """Fil complet d'un message (du plus ancien au plus récent), borné ; chaque message est analysé comme ``get_message``."""
        thread_id = self.get_message(ident).get("threadId") or ident
        data = self.api.get_json("threads/" + check_id(str(thread_id)), params={"format": "full"}, max_bytes=4_000_000)
        messages = [parse_message(m) for m in (data.get("messages") or [])][: max(1, min(int(max_messages), 20))]
        return {"threadId": thread_id, "messages": messages}

    def own_address(self) -> str:
        if self.sender:
            return address_of(self.sender)
        if not hasattr(self, "_own"):
            self._own = str(self.api.get_json("profile").get("emailAddress") or "").lower()
        return self._own

    def reply_all_recipients(self, ident: str, to: str) -> list[str]:
        """Copie d'une « réponse à tous » : destinataires To + Cc du message d'origine, sans soi-même ni le destinataire principal.

        Calculée par le SERVEUR à partir des en-têtes Gmail (jamais proposée par le LLM) ; bornée à 20 adresses."""
        headers = self.get_message(ident)["headers"]
        own, main = self.own_address(), address_of(to)
        out: list[str] = []
        for _, addr in getaddresses([headers.get("To", ""), headers.get("Cc", "")]):
            a = addr.strip().lower()
            if a and "@" in a and a not in (own, main) and a not in out:
                out.append(a)
        return out[:20]

    def archive(self, ident: str) -> dict[str, Any]:
        self.api.request("POST", f"messages/{check_id(ident)}/modify", json_body={"removeLabelIds": ["INBOX"]}, max_bytes=200_000)
        return {"id": ident, "archived": True}

    # -- brouillons et transfert ----------------------------------------------------------------------
    @staticmethod
    def _raw(to: str, subject: str, body: str, sender: str | None, attachments: list[tuple[str, str, bytes]] | None = None) -> str:
        msg = EmailMessage()
        if sender:
            msg["From"] = sender
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        for filename, mime, data in attachments or []:  # MIME multipart RÉEL (jamais un lien Drive à la place du fichier)
            maintype, _, subtype = (mime or "application/octet-stream").partition("/")
            msg.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream", filename=filename)
        return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")

    def create_draft(self, to: str, subject: str, body: str, attachments: list[tuple[str, str, bytes]] | None = None) -> dict[str, Any]:
        raw = self._raw(to, subject, body, self.sender, attachments)
        response = self.api.request("POST", "drafts", json_body={"message": {"raw": raw}}, max_bytes=100_000)
        data = response.json()
        return {"draftId": data.get("id")}

    def forward(self, ident: str, to: str, note: str = "") -> dict[str, Any]:
        """Transfère le texte d'un message (sans ses pièces jointes)."""
        original = self.get_message(ident)
        h = original["headers"]
        subject = h.get("Subject", "")
        subject = subject if subject.lower().startswith(("fwd:", "tr:")) else "Fwd: " + subject
        quoted = (f"{note}\n\n---------- Message transféré ----------\nDe : {h.get('From', '')}\nDate : {h.get('Date', '')}\n"
                  f"Objet : {h.get('Subject', '')}\n\n{original['body']}")
        return self.send(to, subject[:200], quoted, thread_id=original.get("threadId"))

    def reply(self, ident: str, to: str, body: str, *, attachments: list[tuple[str, str, bytes]] | None = None, auto: bool = False,
              cc: list[str] | None = None) -> dict[str, Any]:
        """Répond dans le fil d'un message. ``to`` doit être l'expéditeur (ou son Reply-To) : jamais une autre adresse."""
        original = self.get_message(ident)
        headers = original["headers"]
        allowed = {address_of(headers.get("From", "")), address_of(headers.get("Reply-To", ""))} - {""}
        allowed |= {a.lower() for _, a in getaddresses([headers.get("Reply-To", "")]) if a}
        if address_of(to) not in allowed:
            raise GoogleAPIError("le destinataire de la réponse doit être l'expéditeur du message (ou son Reply-To)")
        if cc:
            # Revérification à l'exécution : la copie ne peut contenir QUE des destinataires du message d'origine.
            original_rcpts = {a.strip().lower() for _, a in getaddresses([headers.get("To", ""), headers.get("Cc", "")]) if a}
            if any(address_of(c) not in original_rcpts for c in cc):
                raise GoogleAPIError("la copie d'une réponse à tous ne peut contenir que les destinataires du message d'origine")
        return self.send(to, reply_subject(headers.get("Subject", "")), body, thread_id=original.get("threadId"), in_reply_to=headers.get("Message-ID"),
                         references=headers.get("References"), attachments=attachments, auto=auto, cc=cc)


def reply_subject(subject: str) -> str:
    """Objet d'une réponse dans le fil : « Re: » + objet d'origine (jamais modifié par le LLM ni par l'utilisateur, fil conservé)."""
    subject = " ".join((subject or "").split())
    if not subject.lower().startswith(("re:", "re :")):
        subject = "Re: " + subject
    return subject[:200]
