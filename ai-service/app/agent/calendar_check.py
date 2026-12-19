"""Vérification OBLIGATOIRE de Google Agenda avant toute création d'événement (imposée par le workflow, pas par un prompt).

* à la PRÉPARATION (``precheck``) : date passée refusée, agenda consulté, chevauchements détectés, créneaux alternatifs
  proposés en cas de conflit ; sans agenda consultable, aucune disponibilité n'est affirmée et aucune approbation n'est créée ;
* à l'EXÉCUTION, juste avant la création (``RealToolBox._create_calendar_event``) : nouvelle vérification ; un conflit apparu après
  l'approbation suspend l'action (``CalendarConflict``) et une nouvelle validation est nécessaire.

Règles : seules les heures des événements OCCUPÉS de l'agenda principal sont prises en compte (``busy``) ; les événements annulés
et les événements « disponible » (transparents, souvent les journées entières) n'en sont pas ; les événements récurrents sont
développés par l'API (``singleEvents=true``). Les disponibilités des AUTRES participants ne sont jamais affirmées : leurs agendas
ne sont pas accessibles.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any

from .tools import ToolError

MAX_EVENTS = 20


class CalendarConflict(ToolError):
    """Créneau devenu indisponible (ou invérifiable) au moment de l'exécution : refus de POLITIQUE, nouvelle validation requise."""


def work_hours() -> tuple[int, int]:
    """Heures ouvrées configurables (``AGENT_WORK_HOURS=09-18``) ; 9 h - 18 h par défaut."""
    raw = os.getenv("AGENT_WORK_HOURS", "09-18")
    try:
        a, b = (int(x) for x in raw.replace(":00", "").split("-", 1))
        if 0 <= a < b <= 24:
            return a, b
    except ValueError:
        pass
    return 9, 18


def _tz():
    from zoneinfo import ZoneInfo

    from .email_query import tz_name

    return ZoneInfo(tz_name())


def _parse(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("date sans fuseau horaire")
    return parsed


def availability(calendar: Any, start: datetime, end: datetime, *, now: datetime | None = None, alternatives: int = 3) -> dict[str, Any]:
    """Disponibilité RÉELLE de l'utilisateur sur ``[start, end[`` : ``{"status": "free" | "conflict", "conflicts", "alternatives"}``.

    Lève ``ToolError`` si l'agenda n'est pas consultable (jamais « libre » par défaut) ou si la date est passée.
    """
    from .autoreply import busy_periods, free_slots, label_slot

    tz = _tz()
    now = now or datetime.now(timezone.utc)
    if end <= start:
        raise ToolError("plage horaire invalide : la fin doit suivre le début")
    if start < now - timedelta(minutes=1):
        raise ToolError("date passée : impossible de planifier un événement avant l'heure actuelle")
    try:
        events = calendar.list_events(time_min=start, time_max=end, max_results=MAX_EVENTS)
    except Exception as exc:  # noqa: BLE001 - toute erreur Google : disponibilité INCONNUE, jamais « libre »
        raise ToolError("Google Agenda indisponible : disponibilité non vérifiée") from exc
    from .autoreply import _parse as parse_event_time

    if len(events) >= MAX_EVENTS:
        raise ToolError("Agenda potentiellement incomplet : disponibilité non vérifiée")
    conflicts = []
    for e in events:
        if e.get("busy") is False or e.get("status") == "cancelled":
            continue
        s, f = parse_event_time(e.get("start"), tz), parse_event_time(e.get("end"), tz)
        if not s or not f or f <= s:
            raise ToolError("Horaires d’un événement invalides : disponibilité non vérifiée")
        if s < end and start < f:
            conflicts.append({"start": e.get("start"), "end": e.get("end"), "allDay": bool(e.get("allDay")),
                              "recurring": bool(e.get("recurring"))})
    out: dict[str, Any] = {"status": "conflict" if conflicts else "free", "conflicts": conflicts, "alternatives": [],
                           "timeZone": str(tz), "checkedAt": now.isoformat(), "otherAttendeesChecked": False}
    if conflicts and alternatives:
        minutes = max(15, int((end - start).total_seconds() // 60))
        horizon_start = max(now, start.replace(hour=0, minute=0, second=0, microsecond=0))
        try:
            window = calendar.list_events(time_min=horizon_start, time_max=horizon_start + timedelta(days=7), max_results=MAX_EVENTS)
            if len(window) >= MAX_EVENTS:
                raise ToolError("Agenda potentiellement incomplet")
            slots = free_slots(busy_periods(window, tz), horizon_start, tz, count=alternatives, days=7, minutes=minutes, hours=work_hours())
            out["alternatives"] = [{"start": s.isoformat(), "end": f.isoformat(), "label": label_slot(s, f, "fr")} for s, f in slots]
        except Exception:  # noqa: BLE001 - alternatives facultatives : le conflit reste signalé
            out["alternatives"] = []
    return out


def check_event(calendar: Any, start: str, end: str, *, now: datetime | None = None) -> dict[str, Any]:
    """Version « arguments d'outil » (chaînes ISO 8601 avec fuseau)."""
    try:
        s, f = _parse(start), _parse(end)
    except ValueError as exc:
        raise ToolError("date ou heure invalide (ISO 8601 avec fuseau requis)") from exc
    return availability(calendar, s, f, now=now)


def conflict_text(result: dict[str, Any]) -> str:
    """Message utilisateur (sans titre d'événement : seules les heures sont citées)."""
    lines = ["Le créneau demandé chevauche un événement existant de votre Google Agenda : la réunion n'a pas été préparée."]
    for c in result.get("conflicts", [])[:3]:
        lines.append(f"- occupé : {c['start']} → {c['end']}" + (" (journée entière)" if c.get("allDay") else ""))
    if result.get("alternatives"):
        lines.append("Créneaux libres vérifiés dans votre agenda :")
        lines += [f"- {a['label']}" for a in result["alternatives"]]
        lines.append("Indiquez le créneau souhaité pour que je prépare la réunion.")
    else:
        lines.append("Aucun créneau libre n'a été trouvé dans les 7 prochains jours ouvrés.")
    return "\n".join(lines)


__all__ = ["CalendarConflict", "availability", "check_event", "conflict_text", "work_hours"]
