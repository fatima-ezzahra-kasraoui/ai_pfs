"""Lecture d'e-mails bruts (``.eml``) : sujet, expéditeur et corps en texte, les liens HTML étant conservés.

Utilisé pour le corpus public ``rf-peixoto/phishing_pot`` (phishing réel, multilingue). L'adresse du destinataire y est
remplacée par le marqueur ``phishing@pot`` : on la neutralise, sinon le modèle apprendrait ce marqueur au lieu du contenu.
"""
from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

_POT = re.compile(r"phishing@pot", re.IGNORECASE)
_HTML = re.compile(r"<(?:html|div|table|p|a|body|br|span)\b", re.IGNORECASE)
_HIDDEN = frozenset({"style", "script", "head", "title"})


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.out: list[str] = []
        self.hidden = 0
        self.href: str | None = None

    def handle_starttag(self, tag, attrs):
        if tag in _HIDDEN:
            self.hidden += 1
        if tag == "a":
            self.href = dict(attrs).get("href")

    def handle_endtag(self, tag):
        if tag in _HIDDEN:
            self.hidden = max(0, self.hidden - 1)
        if tag == "a" and self.href and self.href.startswith("http"):
            self.out.append(self.href)
            self.href = None

    def handle_data(self, data):
        if not self.hidden:
            self.out.append(data)


def html_to_text(body: str) -> str:
    parser = _Text()
    try:
        parser.feed(body)
        parser.close()
    except Exception:  # noqa: BLE001 - HTML cassé : on retire simplement les balises
        return re.sub(r"<[^>]+>", " ", body)
    return re.sub(r"\s+", " ", " ".join(parser.out)).strip()


def _clean(text: str, limit: int) -> str:
    return _POT.sub("user@example.com", text[:limit]).encode("utf-8", "replace").decode("utf-8")


def read_eml(path: Path) -> dict[str, str] | None:
    """``{"subject", "body", "sender"}`` ou ``None`` si le message est illisible ou vide."""
    try:
        msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        part = msg.get_body(preferencelist=("plain", "html"))
        body = part.get_content() if part else ""
        subject, sender = str(msg.get("subject", "")), str(msg.get("from", ""))
    except Exception:  # noqa: BLE001 - fichier illisible : ignoré
        return None
    if _HTML.search(body):
        body = html_to_text(body)
    if len(body.strip()) < 20:
        return None
    return {"subject": _clean(subject, 500), "body": _clean(body, 8000), "sender": _clean(sender, 200)}
