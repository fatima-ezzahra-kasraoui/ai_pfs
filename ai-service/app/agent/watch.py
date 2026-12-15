"""Surveillance Gmail + Agenda pour le centre de notifications (INDÉPENDANTE des réponses automatiques).

``WorkspaceWatcher.scan`` renvoie des FAITS, jamais une notification inventée :

* **mail** : nouveaux messages de la boîte de réception (absents de ``exclude``), avec en-têtes utiles (expéditeur, objet, date, lu /
  non lu, important), classification FONCTIONNELLE (``mail_classify``) et verdict de SÉCURITÉ du Guard B (injection indirecte puis
  détecteur de phishing existant, exactement comme ``read_email`` : aucun second détecteur). Le corps n'est jamais renvoyé ;
* **calendar** : prochaines réunions (fenêtre ``upcomingMinutes``) et chevauchements d'événements occupés dans les 24 h ;
* **google** : état de la connexion (``ok`` | ``not_configured`` | ``auth_error`` | ``error``), pour notifier un problème réel.

Rien n'est rédigé, envoyé, modifié ni marqué comme lu : la surveillance est en LECTURE SEULE. Le backend déduplique (identifiant Gmail
/ identifiant d'événement) et crée les notifications selon le RBAC.
"""
from __future__ import annotations

import json
import logging
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import parseaddr
from typing import Any

from .hooks import HookContext
from .mail_classify import classify_message

log = logging.getLogger("agentshield.watch")

MAX_IDS = 50
MAX_MESSAGES = 20


def _google_status(exc: Exception) -> str:
    name = type(exc).__name__
    text = str(exc).lower()
    if "GoogleAuthError" in name or "oauth" in text or "token" in text or "401" in text or "invalid_grant" in text or "non connect" in text:
        return "auth_error"
    return "error"


class WorkspaceWatcher:
    def __init__(self, agent: Any, toolbox: Any | None = None, clock=lambda: datetime.now(timezone.utc)) -> None:
        self.agent = agent
        self._toolbox = toolbox
        self._clock = clock

    def _box(self):
        if self._toolbox is None:
            from .real_tools import RealToolBox

            self._toolbox = RealToolBox()
        return self._toolbox

    @staticmethod
    def account() -> str | None:
        try:
            from ..integrations.google_auth import shared_credentials

            info = shared_credentials().account() or {}
            return str(info["email"]).strip().lower() if info.get("email") else None
        except Exception:  # noqa: BLE001 - compte illisible : l'état Google est signalé par l'appel Gmail lui-même
            return None

    def scan(self, exclude: frozenset[str], *, lookback_hours: int = 24, max_messages: int = 10, upcoming_minutes: int = 60,
             correlation_id: str | None = None, calendar: bool = True) -> dict[str, Any]:
        correlation = correlation_id or uuid.uuid4().hex
        started = time.perf_counter()
        out: dict[str, Any] = {"available": True, "correlationId": correlation, "account": self.account(),
                               "google": {"status": "ok"}, "mail": {"status": "not_configured", "items": []},
                               "calendar": {"status": "not_configured", "upcoming": [], "conflicts": []}}
        if os.getenv("AGENT_REAL_TOOLS") != "true":
            out |= {"available": False, "reason": "outils réels désactivés (AGENT_REAL_TOOLS)"}
            out["google"] = {"status": "not_configured"}
            return out
        if os.getenv("AGENT_MAIL_PROVIDER", "lab") == "gmail":
            out["mail"] = self._mail(exclude, lookback_hours, max_messages, correlation, out)
        if calendar and os.getenv("AGENT_CALENDAR_PROVIDER", "off") == "gcal":
            out["calendar"] = self._calendar(upcoming_minutes, out)
        log.info("watch.scan correlation_id=%s mail=%s new=%d calendar=%s ms=%.1f", correlation, out["mail"]["status"],
                 len(out["mail"].get("items", [])), out["calendar"]["status"], (time.perf_counter() - started) * 1000)
        return out

    # -- Gmail ---------------------------------------------------------------------------------------------------------------
    def _mail(self, exclude: frozenset[str], lookback_hours: int, max_messages: int, correlation: str, out: dict[str, Any]) -> dict[str, Any]:
        from .autoreply import AutoReplyEngine

        try:
            gmail = self._box().gmail
            days = max(1, min(7, (int(lookback_hours) + 23) // 24))
            ids = gmail.list_ids(f"in:inbox newer_than:{days}d -in:chats", MAX_IDS)
        except Exception as exc:  # noqa: BLE001 - erreur Google réelle : signalée, jamais « boîte vide »
            status = _google_status(exc)
            out["google"] = {"status": status, "reason": type(exc).__name__}
            return {"status": "error", "items": [], "reason": "Gmail inaccessible (" + type(exc).__name__ + ")"}
        fresh = [i for i in ids if i not in exclude][: max(1, min(int(max_messages), MAX_MESSAGES))]
        hooks = self.agent._hooks("e3")  # protection complète : mêmes Guards que la lecture par l'agent
        own = AutoReplyEngine.own_addresses()
        items = []
        for n, ident in enumerate(reversed(fresh), 1):  # ordre d'arrivée
            try:
                items.append(self._item(gmail.get_message(ident), hooks, own, f"{correlation}-w{n}"))
            except Exception as exc:  # noqa: BLE001 - un message illisible n'arrête pas la surveillance
                log.warning("watch.item message_id=%s error=%s", ident, type(exc).__name__)
                items.append({"messageId": ident, "error": type(exc).__name__})
        return {"status": "ok", "items": items, "listed": len(ids), "pendingNew": max(0, len([i for i in ids if i not in exclude]) - len(fresh))}

    def _item(self, message: dict[str, Any], hooks, own: frozenset[str], correlation: str) -> dict[str, Any]:
        headers = message.get("headers") or {}
        sender_name, sender = parseaddr(str(headers.get("From", "")))
        labels = [str(label) for label in message.get("labels") or []]
        functional = classify_message(message, own)
        gate = hooks.check_tool_content("read_email", json.dumps(message, ensure_ascii=False), HookContext(correlation, "Surveille les nouveaux e-mails"))
        verdicts = [e.verdict for e in gate.events if e.verdict]
        # Un verdict « phishing » n'existe que si le détecteur EXISTANT (V4 de l'équipe) a signalé le message (avertissement ou blocage).
        phishing = any(v.get("attackType") == "phishing" for v in verdicts)
        injection = gate.decision != "ALLOW" and any(v.get("attackType") == "indirect_injection" for v in verdicts)
        if gate.decision != "ALLOW" and not phishing and not injection:
            injection = (gate.reason_code or "").startswith("B_INDIRECT") or gate.decision == "BLOCK"
        order = ["low", "medium", "high"]
        security = {"decision": gate.decision, "reasonCode": gate.reason_code, "phishing": phishing, "injection": injection,
                    "riskLevel": max((v.get("riskLevel", "low") for v in verdicts if v.get("riskLevel") in order), key=order.index, default="low"),
                    "reason": (gate.reason or "")[:300]}
        return {"messageId": message.get("id"), "threadId": message.get("threadId"), "from": sender.strip().lower()[:254],
                "fromName": sender_name[:100] or None, "subject": str(headers.get("Subject", ""))[:200],
                "receivedAt": message.get("receivedAt"), "unread": "UNREAD" in labels, "important": "IMPORTANT" in labels or functional["important"],
                "attachments": len(message.get("attachments") or []), "category": functional["category"], "categoryLabel": functional["label"],
                "urgent": functional["urgent"], "needsReply": functional["needsReply"], "security": security,
                "events": [e.to_dict() for e in gate.events], "correlationId": correlation}

    # -- Google Agenda -------------------------------------------------------------------------------------------------------
    def _calendar(self, upcoming_minutes: int, out: dict[str, Any]) -> dict[str, Any]:
        from .autoreply import _parse
        from .calendar_check import _tz

        tz = _tz()
        now = self._clock()
        try:
            events = self._box().calendar_client.list_events(time_min=now, time_max=now + timedelta(hours=24), max_results=20)
        except Exception as exc:  # noqa: BLE001
            if out["google"]["status"] == "ok":
                out["google"] = {"status": _google_status(exc), "reason": type(exc).__name__}
            return {"status": "error", "upcoming": [], "conflicts": [], "reason": "Google Agenda inaccessible (" + type(exc).__name__ + ")"}
        horizon = now + timedelta(minutes=max(5, min(int(upcoming_minutes), 24 * 60)))
        timed = []
        for e in events:
            s, f = _parse(e.get("start"), tz), _parse(e.get("end"), tz)
            if not s or not f or e.get("status") == "cancelled":
                continue
            timed.append((s, f, e))
        upcoming = [{"eventId": e.get("id"), "summary": str(e.get("summary") or "")[:200], "start": e.get("start"), "end": e.get("end"),
                     "allDay": bool(e.get("allDay")), "recurring": bool(e.get("recurring"))}
                    for s, f, e in timed if not e.get("allDay") and now <= s <= horizon]
        busy = sorted([(s, f, e) for s, f, e in timed if e.get("busy") is not False and not e.get("allDay")], key=lambda t: t[0])
        conflicts = []
        for i, (_s1, f1, e1) in enumerate(busy):
            for s2, _f2, e2 in busy[i + 1:]:
                if s2 >= f1:
                    break
                conflicts.append({"first": {"eventId": e1.get("id"), "summary": str(e1.get("summary") or "")[:120], "start": e1.get("start"), "end": e1.get("end")},
                                  "second": {"eventId": e2.get("id"), "summary": str(e2.get("summary") or "")[:120], "start": e2.get("start"), "end": e2.get("end")}})
        return {"status": "ok", "upcoming": upcoming, "conflicts": conflicts[:10]}


__all__ = ["WorkspaceWatcher"]
