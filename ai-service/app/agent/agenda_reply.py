"""Deterministic helpers for a guarded Gmail + Calendar reply."""
import re
import unicodedata
from datetime import datetime, time, timedelta


def fold(text):
    return "".join(c for c in unicodedata.normalize("NFKD", text.lower()) if not unicodedata.combining(c))


def is_agenda_reply(text):
    t = fold(text)
    t = re.sub(r"\bsans (?:l['’])?envoyer\b", "", t)
    return bool((re.match(r"^(?:reponds|repondez|repondre)\b", t) or re.match(r"^(?:recherche|cherche|trouve)\b.*\b(?:prepare|redige) une reponse\b", t)) and
                re.search(r"\b(?:dernier|derniere)\s+(?:e-?mail|mail|message|courriel)\b", t) and
                re.search(r"\b(?:agenda|calendrier|calendar|disponibilites)\b", t) and
                not re.search(r"\b(?:sans|ne pas|brouillon|tous|joindre|jointes?|rapport)\b", t))


def draft_only(text):
    return bool(re.search(r"\b(?:prepare|redige) une reponse\b|\bsans (?:l['’])?envoyer\b", fold(text)))


def target_query(text):
    addresses = re.findall(r"[A-Za-z0-9.+_-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    if len(addresses) == 1:
        return "from:" + addresses[0]
    if addresses:
        return None
    t = fold(text)
    if re.search(r"\b(?:dernier|derniere)\s+(?:e-?mail|mail|message|courriel)\s+(?:de\b|du\b|d['’]|envoye par\b|provenant de\b)", t):
        return None
    return '-from:me {réunion meeting rendez-vous}' if re.search(r"\bconcernant une reunion\b", t) else "-from:me"


def checked_slots(events, start, end, tz, *, alternatives_only=False):
    # The existing Calendar API caps results at 20. Fail closed on a full page.
    if not isinstance(events, list) or len(events) >= 20:
        return None
    busy = []
    for event in events:
        if not isinstance(event, dict):
            return None
        if event.get("busy") is False or event.get("status") == "cancelled":
            continue
        try:
            pair = []
            for key in ("start", "end"):
                value = event[key]
                dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    if len(value) != 10:
                        return None
                    dt = dt.replace(tzinfo=tz)
                pair.append(dt)
            if pair[1] <= pair[0]:
                return None
            busy.append(tuple(pair))
        except (KeyError, TypeError, ValueError, AttributeError):
            return None
    def free(a, b):
        return not any(s < b and a < e for s, e in busy)
    if not alternatives_only and free(start, end):
        return True, []
    duration = end - start
    alternatives = []
    for offset in range(7):
        day = start.date() + timedelta(days=offset)
        if day.weekday() >= 5:
            continue
        for hour in range(9, 18):
            a = datetime.combine(day, time(hour), tzinfo=tz)
            b = a + duration
            if a >= (start if alternatives_only else end) and b <= datetime.combine(day, time(18), tzinfo=tz) and free(a, b):
                alternatives.append((a, b))
                if len(alternatives) == 3:
                    return False, alternatives
    return False, alternatives


def calendar_form_args(text):
    """Recognize only the exact Smart Agenda form, not arbitrary instructions."""
    from .email_query import local_tz
    match = re.fullmatch(r"(?:Crée un événement dans|Prépare la création dans) mon agenda Google principal : (Événement|Réunion|Rendez-vous|Formation|Travail personnel|Échéance) — ([^\r\n]{1,160}), le (\d{4}-\d{2}-\d{2}), de (\d{2}:\d{2}) à (\d{2}:\d{2})(?: \([A-Za-z0-9_+/-]+\))?\. Vérifie les conflits(?: avant toute création| et demande mon approbation avant toute création)\.", text)
    if not match:
        return None
    kind, title, day, start, end = match.groups()
    try:
        tz = local_tz()
        a = datetime.fromisoformat(day + "T" + start).replace(tzinfo=tz)
        b = datetime.fromisoformat(day + "T" + end).replace(tzinfo=tz)
        if b <= a or not title.strip():
            return None
        return {"summary": kind + " — " + title.strip(), "start": a.isoformat(), "end": b.isoformat(), "attendees": [], "description": ""}
    except ValueError:
        return None


def calendar_create_request(text):
    return bool(re.match(r"^(?:cree|prepare la creation|planifie|programme)\b", fold(text)) and re.search(r"\b(?:agenda|calendar|calendrier|evenement|reunion|rendez-vous)\b", fold(text)))


def calendar_create_args(text):
    from .email_query import local_tz
    from .periods import parse_period
    form = calendar_form_args(text)
    if form is not None:
        return form
    match = re.fullmatch(r"Crée un événement intitulé ([^\r\n]{1,160}?) le (.+?) de (\d{1,2})(?:h(\d{2})?|:(\d{2})) à (\d{1,2})(?:h(\d{2})?|:(\d{2})) dans mon agenda Google principal\.?", text, re.IGNORECASE)
    if not match:
        return None
    title, day, h1, m1, m2, h2, m3, m4 = match.groups()
    tz = local_tz()
    try:
        period = parse_period(day, datetime.now(tz).date())
        if period is None or period.first != period.last:
            return None
        a = datetime.combine(period.first, time(int(h1), int(m1 or m2 or 0)), tzinfo=tz)
        b = datetime.combine(period.first, time(int(h2), int(m3 or m4 or 0)), tzinfo=tz)
        if b <= a or not title.strip():
            return None
        return {"summary": title.strip(), "start": a.isoformat(), "end": b.isoformat(), "attendees": [], "description": ""}
    except ValueError:
        return None


def verified_draft_recipient(headers):
    """Conservative single From address; differing Reply-To requires manual review."""
    from email.utils import getaddresses

    from .composition import EMAIL
    if not isinstance(headers, dict):
        return None
    def single(value):
        if not isinstance(value, str) or not value or any(c in value for c in "\r\n"):
            return None
        pairs = getaddresses([value])
        if len(pairs) != 1 or not EMAIL.fullmatch(pairs[0][1]) or len(pairs[0][1]) > 254:
            return None
        return pairs[0][1]
    sender = single(headers.get("From"))
    if not sender:
        return None
    if headers.get("Reply-To") and (single(headers["Reply-To"]) or "").casefold() != sender.casefold():
        return None
    return sender
