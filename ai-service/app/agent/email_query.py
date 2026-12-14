"""Filtre de lecture Gmail EXPLICITE construit à partir de la demande (P0 Gmail, problème 1).

Avant : ``intent.UNREAD`` (``non lus|unread``) suffisait à imposer ``is:unread``. « Affiche mes 5 derniers e-mails, qu'ils soient lus
ou non lus » contient « non lus » : la requête Gmail excluait donc les messages lus, contrairement à la demande.

Désormais la demande est traduite en une représentation structurée :

* ``read_state`` : ``all`` (lus et non lus, défaut), ``read`` (seulement lus) ou ``unread`` (seulement non lus). L'état est décidé
  sur l'ensemble de la phrase : mention des DEUX états, mention concessive (« qu'ils soient… », « peu importe », « whether »),
  négation de la restriction (« pas seulement les non lus », « not only unread ») -> ``all`` ;
* ``sender`` / ``subject`` / ``terms`` : expéditeur (adresse ou nom propre), objet (après un marqueur explicite ou entre
  guillemets), mots recherchés (« concernant », « à propos de », « about ») ;
* ``after`` / ``before`` : bornes temporelles en secondes Unix (Gmail accepte ``after:<epoch>``), calculées dans le fuseau
  ``AGENT_TIMEZONE`` (``Africa/Casablanca`` par défaut) : aujourd'hui, hier, cette semaine, ce mois, N derniers jours, dates jj/mm(/aaaa) ;
* ``attachments`` : ``has:attachment``.

« avec leurs objets et leurs expéditeurs » décrit l'AFFICHAGE, pas un filtre : un objet n'est filtré qu'avec un marqueur explicite
(« objet contenant », « dont l'objet est », « subject: ») ou une valeur entre guillemets.

La requête produite ne contient que des opérateurs Gmail connus et des valeurs nettoyées (pas de guillemet, pas de parenthèse) :
le texte de l'utilisateur ne peut pas injecter d'autre opérateur. Elle reste contrôlée par le Guard C (paramètre ``query``).
"""
from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

ALL, READ, UNREAD = "all", "read", "unread"
DEFAULT_TZ = "Africa/Casablanca"


def fold(text: str) -> str:
    text = unicodedata.normalize("NFKD", text or "").replace("’", "'").replace("‘", "'")
    return "".join(c for c in text if not unicodedata.combining(c)).casefold()


def local_tz():
    """Fuseau de l'utilisateur (``AGENT_TIMEZONE``) ; UTC si la base de fuseaux est absente."""
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(os.getenv("AGENT_TIMEZONE", DEFAULT_TZ) or DEFAULT_TZ)
    except Exception:  # noqa: BLE001 - tzdata absent : UTC (dit dans la réponse via le nom du fuseau)
        return timezone.utc


def tz_name() -> str:
    return getattr(local_tz(), "key", "UTC")


# -- état lu / non lu ---------------------------------------------------------------------------------------------------------
_UNREAD = r"(?:non[- ]?lu(?:e|s|es)?|pas (?:encore )?lu(?:e|s|es)?|pas (?:encore )?ouvert(?:e|s|es)?|unread|not (?:yet )?read|unopened)"
# « lus » adjectif (français) ; en anglais « read » n'est un filtre que dans des tournures non ambiguës (« read » est aussi un verbe).
_READ = (r"(?:(?<!non )(?<!non-)(?<!pas )(?<!pas encore )\b(?:deja )?lu(?:e|s|es)\b|\bouvert(?:e|s|es)\b|already read|marked as read|"
         r"(?:only|just|the|my) read (?:e-?mails?|messages?|mails?)|(?:e-?mails?|messages?) (?:i(?:'ve| have)? )?(?:already )?read)")
_CONCESSIVE = re.compile(
    r"\b(?:qu'ils soient|qu'elles soient|qu'il soit|peu importe|quel que soit|quelque soit|que (?:ce soit|je les aie)|whether|regardless|"
    r"no matter|y compris|including|meme (?:les )?(?:lus|non lus)|aussi bien|tous? (?:les )?(?:etats|statuts))\b")
_NOT_ONLY = re.compile(r"\b(?:pas (?:seulement|uniquement|que)|non (?:seulement|uniquement)|sans (?:se )?limiter|sans filtr\w*|ne filtre pas|"
                       r"not (?:only|just)|without filter\w*|don't filter|do not filter)\b[^.?!\n]{0,25}" + _UNREAD
                       + r"|" + _UNREAD + r"[^.?!\n]{0,25}\b(?:ne m'interess\w* pas|ne me concern\w* pas|not (?:only|just)|aren't the only)")
_ONLY = r"\b(?:seulement|uniquement|only|just|exclusivement)\b(?: (?:les|mes|the|my))?"


def read_state(text: str) -> str:
    """``all`` | ``read`` | ``unread`` d'après le sens de la phrase entière (forme repliée ou non)."""
    t = fold(text)
    unread = re.search(rf"\b{_UNREAD}\b", t) is not None
    read = re.search(_READ, t) is not None
    if _NOT_ONLY.search(t):
        return ALL
    if unread and read:  # « lus ou non lus », « read and unread », « lus et non lus »
        return ALL
    if (unread or read) and _CONCESSIVE.search(t):
        return ALL
    if unread:
        return UNREAD
    if read and (re.search(rf"{_ONLY} (?:e-?mails? |messages? |courriels? )?(?:deja )?(?:lu(?:e|s|es)?|read|ouvert\w*)\b", t)
                 or re.search(r"\b(?:e-?mails?|messages?|courriels?|mails?) (?:deja )?lu(?:e|s|es)?\b|\bque j'ai (?:deja )?lu", t)
                 or re.search(r"already read|marked as read|(?:only|just) read (?:e-?mails?|messages?)|read (?:e-?mails?|messages?) only", t)):
        return READ
    return ALL


# -- expéditeur, objet, mots, dates ---------------------------------------------------------------------------------------
_ADDRESS = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
_DOMAIN = r"@?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
_NAME = r"[A-ZÀ-Ý][\w'’.-]*(?:\s+[A-ZÀ-Ý][\w'’.-]*){0,2}"
_QUOTED = r"(?:«\s*(?P<q1>[^»]{1,80}?)\s*»|\"(?P<q2>[^\"]{1,80})\"|“(?P<q3>[^”]{1,80})”|'(?P<q4>[^']{1,80})')"
_SENDER_MARK = (r"(?:de la part d[e']\s*|envoy[ée]e?s? par|exp[ée]di[ée]e?s? par|re[çc]u(?:e|s|es)? de|venant d[e']\s*|provenant d[e']\s*|"
                r"sent by|from|de|d')")
_SENDER_ADDR = re.compile(rf"(?<![\w@]){_SENDER_MARK}\s*(?P<addr>{_ADDRESS})", re.IGNORECASE)
_SENDER_DOMAIN = re.compile(rf"(?<![\w@]){_SENDER_MARK}\s*(?:l'adresse |l'organisation |the domain |domaine |domain )?(?P<dom>@{_DOMAIN[2:]})",
                            re.IGNORECASE)
# Nom propre : seulement après un nom d'e-mail (« les e-mails de Alice ») ou un marqueur d'expéditeur sans ambiguïté.
_SENDER_NAME = re.compile(
    rf"(?:(?:e-?mails?|mails?|messages?|courriels?)(?:\s+(?:re[çc]u(?:e|s|es)?|envoy[ée]e?s?))?\s+(?:de|d'|from)\s*|"
    rf"(?:de la part d[e']\s*|envoy[ée]e?s? par\s+|exp[ée]di[ée]e?s? par\s+|sent by\s+|venant d[e']\s*|provenant d[e']\s*))"
    rf"(?P<name>{_NAME})")
_NOT_A_NAME = {"aujourd'hui", "hier", "demain", "la", "le", "les", "mon", "ma", "mes", "ce", "cette", "today", "yesterday", "my", "the",
               "gmail", "google", "drive", "janvier", "fevrier", "mars", "avril", "mai", "juin", "juillet", "aout", "septembre", "octobre",
               "novembre", "decembre", "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"}
_SUBJECT = re.compile(
    rf"\b(?:objet|sujet|subject|intitul[ée]e?s?|titled)\b\s*(?:(?:est|is|contient|contenant|comporte|comportant|containing|contains|"
    rf"qui contient|avec le mot|with the word|:|=)\s*)?{_QUOTED}"
    rf"|\b(?:dont l'objet (?:est|contient)|(?:objet|sujet|subject)\s+(?:contenant|contient|containing|contains|:|=))\s*(?P<bare>[^\s,;.!?]+(?:\s+[^\s,;.!?]+){{0,3}}?)(?=$|[,;.!?]|\s+(?:et|and|de|du|des|depuis|from|re[çc]us?|envoy)\b)",
    re.IGNORECASE)
_TERMS = re.compile(
    rf"\b(?:concernant|a propos d[e']|à propos d[e']|au sujet d[e']|qui parlent? d[e']|parlant d[e']|mentionnant|qui mentionnent|"
    rf"contenant le mot|avec le mot|about|regarding|mentioning|containing the word|sur le th[eè]me)\s*(?:{_QUOTED}|(?P<bare>[\w'’-]+(?:\s+[\w'’-]+){{0,2}}?))"
    rf"(?=$|[,;.!?]|\s+(?:et|and|de|du|des|depuis|from|re[çc]us?|envoy|avec|dans|cette|ce|aujourd|hier)\b)",
    re.IGNORECASE)
_DATE = re.compile(r"\b(?P<op>avant|apres|depuis|since|before|after|du|le|on)\s+(?:le\s+)?(?P<d>\d{1,2})[/.-](?P<m>\d{1,2})(?:[/.-](?P<y>\d{2,4}))?\b")
_LAST_DAYS = re.compile(r"\b(?:(?:des|ces|les|the|in the|over the|depuis|from the) )?(?:(?P<n>\d{1,3}) (?:derniers jours|last days)|"
                        r"(?:derniers|last|past) (?P<n2>\d{1,3}) (?:jours|days)|depuis (?P<n3>\d{1,3}) jours)\b")


def _clean_value(value: str) -> str:
    """Valeur insérée dans la requête Gmail : sans guillemet ni opérateur, espaces normalisés, longueur bornée."""
    value = re.sub(r"[\"(){}\[\]<>:\\]", " ", value or "")
    value = re.sub(r"\b(?:OR|AND)\b", " ", value)
    value = re.sub(r"^(?:(?:le|la|les|des|du|un|une|the|a|an)\s+|l')", "", " ".join(value.split()), flags=re.IGNORECASE)
    return value[:80]


def _quoted(m: re.Match[str]) -> str | None:
    return next((m.group(g) for g in ("q1", "q2", "q3", "q4") if m.groupdict().get(g)), None)


@dataclass(frozen=True)
class EmailFilter:
    read_state: str = ALL
    sender: str | None = None
    subject: str | None = None
    terms: tuple[str, ...] = ()
    after: int | None = None  # secondes Unix (début inclus)
    before: int | None = None  # secondes Unix (fin exclue)
    period: str | None = None  # libellé lisible de la période (« aujourd'hui », « 7 derniers jours »)
    attachments: bool = False
    descriptions: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_search(self) -> bool:
        return bool(self.sender or self.subject or self.terms or self.after or self.before or self.attachments)

    def gmail_query(self) -> str | None:
        parts: list[str] = []
        if self.read_state == UNREAD:
            parts.append("is:unread")
        elif self.read_state == READ:
            parts.append("is:read")
        if self.sender:
            s = _clean_value(self.sender)
            parts.append(f"from:{s}" if " " not in s else f'from:"{s}"')
        if self.subject:
            s = _clean_value(self.subject)
            parts.append(f"subject:{s}" if " " not in s else f'subject:"{s}"')
        for term in self.terms:
            s = _clean_value(term)
            if s:
                parts.append(s if " " not in s else f'"{s}"')
        if self.after is not None:
            parts.append(f"after:{self.after}")
        if self.before is not None:
            parts.append(f"before:{self.before}")
        if self.attachments:
            parts.append("has:attachment")
        query = " ".join(parts)[:200]
        return query or None

    def describe(self) -> str:
        """Filtre appliqué, en clair (affiché à l'utilisateur : c'est la requête RÉELLE, pas une interprétation)."""
        state = {ALL: "tous les messages (lus et non lus)", READ: "messages lus uniquement", UNREAD: "messages non lus uniquement"}[self.read_state]
        bits = [state]
        if self.sender:
            bits.append(f"expéditeur : {_clean_value(self.sender)}")
        if self.subject:
            bits.append(f"objet contenant : {_clean_value(self.subject)}")
        if self.terms:
            bits.append("mots : " + ", ".join(_clean_value(t) for t in self.terms))
        if self.period:
            bits.append(f"période : {self.period}")
        if self.attachments:
            bits.append("avec pièce jointe")
        return " ; ".join(bits)


def _midnight(day: date, tz) -> int:
    return int(datetime(day.year, day.month, day.day, tzinfo=tz).timestamp())


def _period(t: str, now: datetime) -> tuple[int | None, int | None, str | None]:
    tz = now.tzinfo or timezone.utc
    today = now.date()
    if re.search(r"\b(?:aujourd'hui|aujourdhui|today|du jour|de la journee)\b", t):
        return _midnight(today, tz), None, "aujourd'hui"
    if re.search(r"\b(?:hier|yesterday)\b", t):
        return _midnight(today - timedelta(days=1), tz), _midnight(today, tz), "hier"
    if re.search(r"\b(?:cette semaine|this week|de la semaine)\b", t):
        return _midnight(today - timedelta(days=today.weekday()), tz), None, "cette semaine"
    if re.search(r"\b(?:semaine derniere|last week|la semaine passee)\b", t):
        start = today - timedelta(days=today.weekday() + 7)
        return _midnight(start, tz), _midnight(start + timedelta(days=7), tz), "la semaine dernière"
    if re.search(r"\b(?:ce mois|this month|du mois)\b", t):
        return _midnight(today.replace(day=1), tz), None, "ce mois-ci"
    m = _LAST_DAYS.search(t)
    if m:
        n = max(1, min(int(m.group("n") or m.group("n2") or m.group("n3")), 365))
        return _midnight(today - timedelta(days=n - 1), tz), None, f"{n} derniers jours"
    after = before = None
    label: list[str] = []
    for d in _DATE.finditer(t):
        try:
            year = int(d.group("y")) if d.group("y") else today.year
            year = year + 2000 if year < 100 else year
            day = date(year, int(d.group("m")), int(d.group("d")))
        except ValueError:
            continue
        op = d.group("op")
        if op in {"avant", "before"}:
            before = _midnight(day, tz)
            label.append(f"avant le {day:%d/%m/%Y}")
        elif op in {"apres", "after"}:
            after = _midnight(day + timedelta(days=1), tz)
            label.append(f"après le {day:%d/%m/%Y}")
        elif op in {"depuis", "since", "du"}:
            after = _midnight(day, tz)
            label.append(f"depuis le {day:%d/%m/%Y}")
        else:  # « le 12/12 », « on 12/12 » : la journée entière
            after, before = _midnight(day, tz), _midnight(day + timedelta(days=1), tz)
            label.append(f"le {day:%d/%m/%Y}")
    return after, before, ", ".join(label) or None


def parse_filter(text: str, now: datetime | None = None) -> EmailFilter:
    """Filtre de lecture explicite d'une demande portant sur des e-mails."""
    now = now or datetime.now(local_tz())
    raw = (text or "").replace("’", "'")
    t = fold(raw)
    sender = None
    m = _SENDER_ADDR.search(raw)
    if m:
        sender = m.group("addr")
    else:
        m = _SENDER_DOMAIN.search(raw)
        if m:
            sender = m.group("dom").lstrip("@")
        else:
            for m in _SENDER_NAME.finditer(raw):
                name = m.group("name").strip(" .'")
                if fold(name.split()[0]) not in _NOT_A_NAME:
                    sender = name
                    break
    subject = None
    m = _SUBJECT.search(raw)
    if m:
        subject = _quoted(m) or m.group("bare")
    terms: list[str] = []
    for m in _TERMS.finditer(raw):
        value = _quoted(m) or m.group("bare")
        if value and fold(value) not in _NOT_A_NAME and value != subject:
            terms.append(value)
    if subject is None and not terms:
        # Valeur entre guillemets sans marqueur (« cherche "budget 2027" dans mes e-mails ») : mots recherchés.
        q = re.search(_QUOTED, raw)
        if q and re.search(r"\b(?:cherche|recherche|trouve|retrouve|search|find|look for)\b", t):
            terms.append(_quoted(q) or "")
    after, before, period = _period(t, now)
    attachments = bool(re.search(r"\b(?:avec (?:une |des )?pieces? jointes?|with (?:an )?attachments?|qui ont des pieces jointes|has attachment)\b", t))
    return EmailFilter(read_state(raw), sender, subject, tuple(x for x in terms if x)[:3], after, before, period, attachments)


__all__ = ["ALL", "READ", "UNREAD", "EmailFilter", "local_tz", "parse_filter", "read_state", "tz_name"]
