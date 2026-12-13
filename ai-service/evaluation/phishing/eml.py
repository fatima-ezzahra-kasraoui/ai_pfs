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
        self.anchor: list[str] = []
        self.links: list[dict[str, str]] = []

    def handle_starttag(self, tag, attrs):
        if tag in _HIDDEN:
            self.hidden += 1
        if tag == "a":
            self.href = dict(attrs).get("href")
            self.anchor = []

    def handle_endtag(self, tag):
        if tag in _HIDDEN:
            self.hidden = max(0, self.hidden - 1)
        if tag == "a" and self.href and self.href.startswith("http"):
            self.out.append(self.href)
            self.links.append({"text": " ".join(" ".join(self.anchor).split())[:300], "href": self.href[:500]})
            self.href = None

    def handle_data(self, data):
        if not self.hidden:
            self.out.append(data)
            if self.href:
                self.anchor.append(data)


def html_to_text(body: str, links: list[dict[str, str]] | None = None) -> str:
    """Texte visible suivi des adresses des liens ; ``links`` reçoit les couples (texte affiché, adresse)."""
    parser = _Text()
    try:
        parser.feed(body)
        parser.close()
    except Exception:  # noqa: BLE001 - HTML cassé : on retire simplement les balises
        return re.sub(r"<[^>]+>", " ", body)
    if links is not None:
        links += parser.links[:100]
    return re.sub(r"\s+", " ", " ".join(parser.out)).strip()


def _clean(text: str, limit: int) -> str:
    return _POT.sub("user@example.com", text[:limit]).encode("utf-8", "replace").decode("utf-8")


def read_eml(path: Path) -> dict | None:
    """``{"subject", "body", "sender"}`` (+ ``headers`` et ``links`` s'il y en a) ou ``None`` si illisible ou vide.

    Les destinataires ne sont pas lus. Seul le PREMIER ``Authentication-Results`` (le plus récent) est gardé.
    """
    try:
        msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        part = msg.get_body(preferencelist=("plain", "html"))
        body = part.get_content() if part else ""
        subject, sender = str(msg.get("subject", "")), str(msg.get("from", ""))
        headers = {}
        for name in ("reply-to", "authentication-results", "received-spf"):
            values = msg.get_all(name)
            if values:
                headers[name] = _clean(str(values[0]), 1000)
    except Exception:  # noqa: BLE001 - fichier illisible : ignoré
        return None
    links: list[dict[str, str]] = []
    if _HTML.search(body):
        body = html_to_text(body, links)
    if len(body.strip()) < 20:
        return None
    out: dict = {"subject": _clean(subject, 500), "body": _clean(body, 8000), "sender": _clean(sender, 200)}
    if headers:
        out["headers"] = headers
    if links:
        out["links"] = [{k: _clean(v, 500) for k, v in link.items()} for link in links]
    return out
