"""Classification FONCTIONNELLE des e-mails (déterministe, FR + EN), distincte du verdict de SÉCURITÉ.

Deux axes indépendants, jamais confondus :

* **fonctionnel** (ce module) : à quoi sert le message (demande de réunion, de documents, d'informations, e-mail professionnel,
  accusé de réception, newsletter, publicité, notification automatique) et s'il est urgent ;
* **sécurité** (Guard B : injection indirecte puis détecteur de phishing existant, ``hooks.check_tool_content("read_email")``) :
  ALLOW / SANITIZE / CONFIRM / BLOCK. Un e-mail professionnel peut être malveillant ; une publicité n'est pas du phishing.

Aucune donnée n'est inventée : la classification repose sur les en-têtes RÉELS (``List-Id``, ``Auto-Submitted``, ``Precedence``),
les libellés Gmail (``CATEGORY_PROMOTIONS``…) et le texte du message. Elle ne déclenche aucune action par elle-même.
"""
from __future__ import annotations

import re
from typing import Any

from .intent import fold

FUNCTIONAL = ("meeting_request", "document_request", "information_request", "professional", "urgent", "acknowledgement",
              "newsletter", "advertising", "automated_notification")
# Catégories qui ne justifient JAMAIS une réponse automatique.
NO_REPLY = frozenset({"newsletter", "advertising", "automated_notification"})

LABELS_FR = {
    "meeting_request": "Demande de réunion", "document_request": "Demande de documents", "information_request": "Demande d'informations",
    "professional": "E-mail professionnel", "urgent": "E-mail urgent", "acknowledgement": "Accusé de réception",
    "newsletter": "Newsletter", "advertising": "Publicité", "automated_notification": "Notification automatique",
}

_URGENT = re.compile(r"\b(?:urgent\w*|urgence|asap|au plus vite|des que possible|immediatement|sans delai|tres important|"
                     r"prioritaire|deadline|date limite|avant ce soir|aujourd'hui avant|time[- ]sensitive|as soon as possible|immediately|"
                     r"high priority)\b")
_PROMO = re.compile(r"(?:\b(?:promo\w*|soldes|reduction|remise exceptionnelle|offre speciale|offre limitee|black friday|cyber monday|"
                    r"code promo|bon plan|livraison gratuite|achetez|profitez|discount|sale|special offer|limited offer|free shipping|"
                    r"buy now|coupon|deal)\b|-?\d{1,2}\s?% (?:de reduction|off)\b)")
_NEWSLETTER = re.compile(r"\b(?:newsletter|lettre d'information|bulletin|digest|weekly|hebdo\w*|edition du|se desabonner|"
                         r"se desinscrire|unsubscribe|view in browser|voir la version en ligne)\b")
_AUTOMATED = re.compile(r"\b(?:notification|ne pas repondre|do not reply|message automatique|automatically generated|automated message|"
                        r"votre commande|your order|confirmation de commande|order confirmation|facture disponible|receipt|recu de paiement|"
                        r"code de verification|verification code|mot de passe a usage unique|one-time (?:code|password)|security alert|"
                        r"alerte de securite|nouvelle connexion|new sign-in)\b")


def _header(message: dict[str, Any], name: str) -> str:
    for k, v in (message.get("headers") or {}).items():
        if str(k).lower() == name:
            return str(v or "")
    return ""


def classify_message(message: dict[str, Any], own: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Classe un message Gmail (format ``parse_message``) : ``{"category", "urgent", "important", "needsReply", "signals"}``.

    ``needsReply`` est une indication fonctionnelle : la décision de rédiger reste soumise aux Guards et à l'anti-boucle.
    """
    from .autoreply import classify_email, loop_reason

    subject = _header(message, "subject")[:300]
    body = str(message.get("body") or message.get("snippet") or "")[:6000]
    text = fold(f"{subject}\n{body}")
    labels = {str(label) for label in (message.get("labels") or [])}
    signals: list[str] = []
    reason = loop_reason(message, own)
    category: str | None = None
    if "CATEGORY_PROMOTIONS" in labels:
        category, _ = "advertising", signals.append("label:promotions")
    elif reason in {"auto_submitted", "auto_reply", "bounce", "no_reply_sender", "auto_reply_subject", "agentshield_reply"}:
        category, _ = "automated_notification", signals.append(f"header:{reason}")
    elif reason in {"mailing_list", "bulk"}:
        category = "advertising" if _PROMO.search(text) else "newsletter"
        signals.append(f"header:{reason}")
    elif labels & {"CATEGORY_UPDATES", "CATEGORY_SOCIAL"}:
        category, _ = "automated_notification", signals.append("label:updates")
    elif "CATEGORY_FORUMS" in labels:
        category, _ = "newsletter", signals.append("label:forums")
    elif _NEWSLETTER.search(text) and _header(message, "list-unsubscribe"):
        category, _ = "newsletter", signals.append("text:newsletter")
    elif _PROMO.search(text) and _NEWSLETTER.search(text):
        category, _ = "advertising", signals.append("text:promotion")
    elif _AUTOMATED.search(fold(subject)):
        category, _ = "automated_notification", signals.append("subject:automated")
    urgent = bool(_URGENT.search(text))
    if urgent:
        signals.append("text:urgent")
    if category is None:
        category = classify_email(subject, body)
        if urgent and category in {"professional", "information_request"}:
            category = "urgent"
    important = "IMPORTANT" in labels or urgent
    return {"category": category, "label": LABELS_FR[category], "urgent": urgent, "important": important,
            "needsReply": category not in NO_REPLY and reason != "own_message", "signals": signals}


__all__ = ["FUNCTIONAL", "LABELS_FR", "NO_REPLY", "classify_message"]
