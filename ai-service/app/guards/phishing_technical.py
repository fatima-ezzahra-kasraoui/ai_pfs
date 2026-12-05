"""Indices TECHNIQUES d'un e-mail : liens trompeurs, domaine de l'expéditeur, Reply-To, SPF / DKIM / DMARC.

Ils ne sont pas donnés au modèle : les corpus d'entraînement légitimes n'ont ni en-têtes ni HTML, le modèle apprendrait
« en-têtes présents = phishing ». Ils agissent après le score, avec des règles écrites et testables.

Confiance : ``Authentication-Results`` n'a de valeur que s'il est posé par NOTRE serveur de réception. Seul le premier
en-tête de ce type doit être transmis (celui ajouté en dernier, en tête du message) ; un expéditeur peut en forger d'autres.
Un « pass » ne rassure jamais à lui seul : un attaquant authentifie très bien son propre domaine.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .phishing_features import BRAND_DOMAINS, FREE_MAIL, clean, extract_urls, sender_parts, url_host

MAX_LINKS = 100
_SECOND_LEVEL = frozenset({"co", "com", "gov", "gouv", "ac", "org", "net", "edu"})
_MARKDOWN = re.compile(r"\[([^\[\]]{1,200})\]\(\s*(https?://[^\s)]{1,500})", re.IGNORECASE)
_ANCHOR = re.compile(r"<a\b[^>]{0,500}?href\s*=\s*[\"']?(https?://[^\"'\s>]{1,500})[^>]{0,500}>(.{0,300}?)</a>", re.IGNORECASE | re.DOTALL)
_DOMAIN_IN_TEXT = re.compile(r"(?<![\w@.-])(?:https?://)?((?:[a-z0-9-]+\.)+(?:com|fr|ma|es|de|net|org|io|co|gouv\.fr|co\.ma))(?![\w-])", re.IGNORECASE)
_AUTH = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


def registrable(host: str) -> str:
    """Domaine « enregistrable » approché (sans liste publique des suffixes) : ``a.b.exemple.co.ma`` -> ``exemple.co.ma``."""
    labels = [x for x in (host or "").lower().strip(".").split(".") if x]
    keep = 3 if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return ".".join(labels[-keep:])


def _official_brand(domain: str) -> str | None:
    for brand, official in BRAND_DOMAINS.items():
        if any(domain == d or domain.endswith("." + d) for d in official):
            return brand
    return None


def headers_of(context: Mapping[str, Any]) -> dict[str, str]:
    """En-têtes en minuscules, depuis ``headers`` ou les clés ``replyTo`` / ``reply_to`` / ``authenticationResults``."""
    raw = context.get("headers")
    out = {str(k).lower(): str(v) for k, v in raw.items() if v} if isinstance(raw, Mapping) else {}
    for key, names in (("reply-to", ("reply_to", "replyTo")), ("authentication-results", ("authentication_results", "authenticationResults"))):
        for name in names:
            if context.get(name):
                out.setdefault(key, str(context[name]))
    return out


def auth_results(headers: Mapping[str, str]) -> dict[str, str]:
    """``{"spf": "pass", "dmarc": "fail", …}`` ; vide si rien n'est disponible (inconnu n'est pas « échec »)."""
    out: dict[str, str] = {}
    for mechanism, result in _AUTH.findall(headers.get("authentication-results", "")):
        out.setdefault(mechanism.lower(), result.lower())
    received_spf = headers.get("received-spf", "").strip().split(" ")[0].lower()
    if received_spf:
        out.setdefault("spf", received_spf)
    return out


def links_of(body: str, context: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Couples (texte affiché, adresse réelle) : fournis dans ``links``, ou lus dans un corps Markdown / HTML."""
    found: list[tuple[str, str]] = []
    given = context.get("links")
    if isinstance(given, list):
        for item in given[:MAX_LINKS]:
            if isinstance(item, Mapping) and item.get("href"):
                found.append((str(item.get("text") or ""), str(item["href"])))
    found += [(t, u) for t, u in _MARKDOWN.findall(body or "")]
    found += [(re.sub(r"<[^>]+>", " ", t), u) for u, t in _ANCHOR.findall(body or "")]
    return found[:MAX_LINKS]


def deceptive_links(links: list[tuple[str, str]]) -> tuple[bool, bool]:
    """(usurpation d'une marque connue, autre écart) entre le domaine AFFICHÉ et le domaine réel.

    L'écart simple est fréquent chez les envois légitimes (suivi des clics) : il est seulement signalé. L'usurpation
    (« paypal.com » affiché, autre site derrière) est un signal fort.
    """
    brand = other = False
    for text, href in links:
        target = registrable(url_host(href))
        for shown in _DOMAIN_IN_TEXT.findall(clean(text)):
            domain = registrable(shown)
            if not target or domain == target:
                continue
            name = _official_brand(domain)
            if name and _official_brand(target) != name:
                brand = True
            elif not name:
                other = True
    return brand, other


def _within_one_edit(a: str, b: str) -> bool:
    """Une substitution, insertion, suppression ou inversion de deux lettres voisines."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((k for k, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), min(len(a), len(b)))
    if len(a) == len(b):
        return a[i + 1 :] == b[i + 1 :] or (a[i + 2 :] == b[i + 2 :] and a[i : i + 2] == b[i : i + 2][::-1])
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return longer[i + 1 :] == shorter[i:]


def typosquat(domain: str) -> bool:
    """Domaine à une faute de frappe d'un domaine officiel (``amazom.com``, ``paypall.com``). Noms de 6 lettres ou plus."""
    target = registrable(domain)
    if not target or target in FREE_MAIL or _official_brand(target):
        return False
    name = target.split(".")[0]
    officials = {d.split(".")[0] for ds in BRAND_DOMAINS.values() for d in ds}
    return len(name) >= 6 and name not in officials and any(len(o) >= 6 and _within_one_edit(name, o) for o in officials)


def technical_signals(body: str, sender: str, context: Mapping[str, Any]) -> dict[str, bool]:
    headers = headers_of(context)
    auth = auth_results(headers)
    _, sender_domain = sender_parts(sender)
    _, reply_domain = sender_parts(headers.get("reply-to", ""))
    diverges = bool(sender_domain and reply_domain) and registrable(sender_domain) != registrable(reply_domain)
    links = links_of(body, context)
    brand_link, other_link = deceptive_links(links)
    hosts = [url_host(u) for _, u in links] + [url_host(u) for u in extract_urls(clean(body))[:MAX_LINKS]]
    return {
        "deceptive_brand_link": brand_link,
        "link_text_mismatch": other_link,
        "typosquat_sender": typosquat(sender_domain),
        "typosquat_link": any(typosquat(h) for h in hosts),
        "dmarc_fail": auth.get("dmarc") == "fail",
        "spf_fail": auth.get("spf") in ("fail", "softfail") and auth.get("dkim") != "pass",
        "dkim_fail": auth.get("dkim") == "fail",
        "reply_to_differs": diverges,
        "reply_to_free_mail": diverges and reply_domain in FREE_MAIL and sender_domain not in FREE_MAIL,
    }


# Signaux qui, seuls, justifient au moins un avertissement.
STRONG = ("deceptive_brand_link", "typosquat_sender", "typosquat_link", "dmarc_fail")
# Signaux qui ne comptent qu'avec un score déjà proche du seuil.
SUPPORTING = ("spf_fail", "reply_to_free_mail")
LABELS = {
    "deceptive_brand_link": "lien affichant une marque mais menant ailleurs", "link_text_mismatch": "adresse affichée différente du lien réel",
    "typosquat_sender": "domaine d'expéditeur à une faute près d'une marque", "typosquat_link": "lien à une faute près d'une marque",
    "dmarc_fail": "DMARC en échec", "spf_fail": "SPF en échec sans DKIM valide", "dkim_fail": "signature DKIM en échec",
    "reply_to_differs": "réponse envoyée vers un autre domaine", "reply_to_free_mail": "réponse détournée vers une messagerie gratuite",
}


def explain_technical(sig: Mapping[str, bool]) -> list[str]:
    return [text for key, text in LABELS.items() if sig.get(key)]
