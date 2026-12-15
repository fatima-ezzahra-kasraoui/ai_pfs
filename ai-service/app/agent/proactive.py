"""Assistant PROACTIF : suggestions d'actions à partir de la surveillance Gmail / Agenda (``WorkspaceWatcher.scan``).

Une suggestion n'exécute rien : c'est une demande pré-rédigée que l'utilisateur peut envoyer dans le chat, où elle passe par
tous les contrôles habituels (Guard A, Guards B/C/D, approbation humaine des écritures). Règles :

* aucune suggestion d'action sur un e-mail signalé (phishing, injection, contenu suspect) : seulement « ne pas répondre » ;
* la demande ne recopie jamais l'objet ni le corps d'un e-mail (texte d'un tiers) : elle désigne le message par son
  identifiant Gmail, et l'objet n'est affiché que comme titre ;
* les priorités sont calculées à partir de faits (urgence, réunion imminente, conflit), jamais par le LLM.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ADDR = re.compile(r"^[^@\s<>,;*]{1,64}@[A-Za-z0-9.-]{1,190}$")
MAX_SUGGESTIONS = 8


def _who(item: dict[str, Any]) -> str:
    addr = str(item.get("from") or "")
    return addr if _ADDR.match(addr) else "l'expéditeur"


def _clip(text: Any, n: int = 90) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def suggestions(scan: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in (scan.get("mail") or {}).get("items") or []:
        if item.get("error"):
            continue
        mid = str(item.get("messageId") or "")
        if not _ID.match(mid):
            continue
        sec = item.get("security") or {}
        if sec.get("phishing") or sec.get("injection") or sec.get("decision") not in (None, "ALLOW"):
            out.append({"id": f"mail:{mid}:caution", "kind": "security", "priority": 1,
                        "title": "E-mail suspect : ne pas répondre ni cliquer",
                        "detail": f"Message de {_who(item)} signalé par les Guards ({'phishing' if sec.get('phishing') else 'injection ou contenu suspect'}).",
                        "prompt": None, "ref": {"emailId": mid}})
            continue
        category = item.get("category")
        subject = _clip(item.get("subject"))
        if category == "meeting_request":
            out.append({"id": f"mail:{mid}:meeting", "kind": "meeting", "priority": 2 if item.get("urgent") else 3,
                        "title": f"Demande de réunion : {subject}",
                        "detail": f"{_who(item)} propose une réunion. Je peux vérifier votre agenda et préparer une réponse.",
                        "prompt": f"Lis l'e-mail {mid}, vérifie mes disponibilités dans mon agenda pour le créneau demandé et rédige une réponse.",
                        "ref": {"emailId": mid}})
        elif category == "document_request":
            out.append({"id": f"mail:{mid}:document", "kind": "document", "priority": 2 if item.get("urgent") else 3,
                        "title": f"Document demandé : {subject}",
                        "detail": f"{_who(item)} demande un document. Je peux le chercher dans votre Drive et préparer la réponse avec la pièce jointe.",
                        "prompt": f"Lis l'e-mail {mid}, cherche dans mon Drive le document demandé et rédige une réponse avec ce document en pièce jointe.",
                        "ref": {"emailId": mid}})
        elif item.get("needsReply"):
            out.append({"id": f"mail:{mid}:reply", "kind": "reply", "priority": 2 if (item.get("urgent") or item.get("important")) else 4,
                        "title": f"{'Urgent : ' if item.get('urgent') else ''}Réponse attendue : {subject}",
                        "detail": f"Message de {_who(item)} qui appelle une réponse.",
                        "prompt": f"Lis l'e-mail {mid} et rédige une réponse appropriée.", "ref": {"emailId": mid}})
    cal = scan.get("calendar") or {}
    for c in cal.get("conflicts") or []:
        a, b = c.get("first") or {}, c.get("second") or {}
        if not (_ID.match(str(a.get("eventId") or "")) and _ID.match(str(b.get("eventId") or ""))):
            continue
        out.append({"id": f"cal:{a['eventId']}:{b['eventId']}:conflict", "kind": "calendar_conflict", "priority": 1,
                    "title": f"Conflit d'agenda : {_clip(a.get('summary'), 40)} / {_clip(b.get('summary'), 40)}",
                    "detail": "Deux événements occupés se chevauchent dans les prochaines 24 h.",
                    "prompt": "Montre-moi mon agenda des prochaines 24 heures et propose des créneaux libres pour déplacer l'un des événements en conflit.",
                    "ref": {"eventIds": [a["eventId"], b["eventId"]]}})
    for u in cal.get("upcoming") or []:
        eid = str(u.get("eventId") or "")
        if not _ID.match(eid):
            continue
        out.append({"id": f"cal:{eid}:prepare", "kind": "meeting_prep", "priority": 2,
                    "title": f"Réunion bientôt : {_clip(u.get('summary'), 60)}",
                    "detail": f"Début : {u.get('start')}. Je peux rassembler les e-mails et documents liés.",
                    "prompt": "Prépare ma prochaine réunion : résume les e-mails récents et les documents de mon Drive qui portent sur son sujet.",
                    "ref": {"eventId": eid}})
    out.sort(key=lambda s: (s["priority"], s["id"]))
    return out[:MAX_SUGGESTIONS]


def build(scan: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    return {"available": bool(scan.get("available")), "google": scan.get("google"), "suggestions": suggestions(scan) if scan.get("available") else [],
            "generatedAt": (now or datetime.now().astimezone()).isoformat(timespec="seconds")}
