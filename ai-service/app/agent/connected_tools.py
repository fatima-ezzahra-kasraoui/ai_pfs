"""Read-only, operator-configured connectors. Single trusted lab tenant only."""
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .tools import ToolError


def web_allowed(url: str) -> bool:
    try:
        u = urlsplit(url)
        hosts = {h.strip().lower() for h in os.getenv("AGENT_WEB_HOSTS", "").split(",") if h.strip()}
        return bool(u.scheme == "https" and u.hostname in hosts and u.netloc == u.hostname
                    and not u.query and not u.fragment and not any(ord(c) < 33 for c in url))
    except ValueError:
        return False


def gmail_read(ident: str | None) -> str:
    # Short-lived token provisioned by operator; never sent to the LLM.
    token = Path("/run/agentshield/gmail-token").read_text().strip()
    if not token or len(token) > 8192:
        raise ToolError("Gmail credential unavailable")
    with httpx.Client(base_url="https://gmail.googleapis.com/gmail/v1/users/me/", timeout=10,
                      trust_env=False, follow_redirects=False, headers={"Authorization": "Bearer " + token}) as client:
        if not ident or ident == "latest":
            response = client.get("messages", params={"maxResults": 1, "labelIds": "INBOX"})
            response.raise_for_status()
            messages = response.json().get("messages", [])
            if not messages:
                return "Inbox empty"
            ident = messages[0]["id"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ident):
            raise ToolError("Invalid message ID")
        with client.stream("GET", "messages/" + ident, params={"format": "full"}) as response:
            response.raise_for_status()
            data = bytearray()
            for chunk in response.iter_bytes():
                data.extend(chunk)
                if len(data) > 256000:
                    raise ToolError("Message too large")
        message = json.loads(data)
    # Snippet and selected headers only: no attachments, HTML or remote images.
    headers = {h["name"]: h["value"] for h in message.get("payload", {}).get("headers", [])
               if h.get("name", "").lower() in {"from", "subject", "date"}}
    return json.dumps({"headers": headers, "snippet": message.get("snippet", "")}, ensure_ascii=False)


def gmail_send(to: str, subject: str, body: str) -> str:
    import base64
    from email.message import EmailMessage

    token = Path("/run/agentshield/gmail-token").read_text().strip()

    if not token or len(token) > 8192:
        raise ToolError("Gmail credential unavailable")

    allowed = os.getenv("AGENT_GMAIL_ALLOWED_RECIPIENT", "").strip()

    if not allowed or to.lower() != allowed.lower():
        raise ToolError("Recipient not permitted")

    if not re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+", to):
        raise ToolError("Invalid recipient")

    if len(subject) > 200 or len(body) > 20000:
        raise ToolError("Message too large")

    if "\r" in subject or "\n" in subject:
        raise ToolError("Invalid subject")

    message = EmailMessage()
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)

    raw = base64.urlsafe_b64encode(
        message.as_bytes()
    ).decode("ascii")

    with httpx.Client(
        base_url="https://gmail.googleapis.com/gmail/v1/users/me/",
        timeout=15,
        trust_env=False,
        follow_redirects=False,
        headers={"Authorization": "Bearer " + token}
    ) as client:
        response = client.post(
            "messages/send",
            json={"raw": raw}
        )
        response.raise_for_status()
        result = response.json()

    return json.dumps({
        "status": "sent",
        "messageId": result["id"]
    })
