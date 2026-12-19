"""Périodes d'agenda exprimées en langage naturel (FR / EN) -> jours calendaires dans le fuseau de l'utilisateur.

« aujourd'hui », « demain », « après-demain », « cette semaine », « la semaine prochaine », « les sept prochains jours »,
« ce week-end », un jour nommé (« vendredi » = le prochain vendredi, aujourd'hui compris), une date (« le 18/12 »).
Aucune période reconnue : ``None`` (l'appelant garde son défaut explicite, par exemple les 7 prochains jours, et le dit).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, timedelta

from .email_query import fold

WEEKDAYS = {"lundi": 0, "mardi": 1, "mercredi": 2, "jeudi": 3, "vendredi": 4, "samedi": 5, "dimanche": 6,
            "monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4, "saturday": 5, "sunday": 6}
WORDS = {"un": 1, "une": 1, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5, "six": 6, "sept": 7, "huit": 8, "neuf": 9, "dix": 10,
         "quinze": 15, "trente": 30, "two": 2, "three": 3, "four": 4, "five": 5, "seven": 7, "ten": 10, "fourteen": 14}
JOURS = ("lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche")


@dataclass(frozen=True)
class Period:
    first: date
    last: date  # inclus
    label: str

    @property
    def days(self) -> int:
        return (self.last - self.first).days + 1


def day_label(d: date) -> str:
    return f"{JOURS[d.weekday()]} {d:%d/%m/%Y}"


def parse_period(text: str, today: date) -> Period | None:
    t = fold(text)
    months = "janvier fevrier mars avril mai juin juillet aout septembre octobre novembre decembre".split()
    iso = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", t)
    named = re.search(r"\b(\d{1,2}) (" + "|".join(months) + r")(?: (\d{4}))?\b", t)
    if iso or named:
        try:
            d = date.fromisoformat(iso[1]) if iso else date(int(named[3] or today.year), months.index(named[2])+1, int(named[1]))
        except ValueError:
            raise ValueError("Date d’agenda invalide") from None
        return Period(d, d, day_label(d))
    if re.search(r"\b(?:apres-demain|apres demain|day after tomorrow)\b", t):
        d = today + timedelta(days=2)
        return Period(d, d, f"après-demain ({day_label(d)})")
    if re.search(r"\b(?:aujourd'hui|aujourdhui|today|ce jour|de la journee)\b", t):
        return Period(today, today, f"aujourd'hui ({day_label(today)})")
    if re.search(r"\b(?:demain|tomorrow)\b", t):
        d = today + timedelta(days=1)
        return Period(d, d, f"demain ({day_label(d)})")
    m = re.search(r"\b(?:(?:les|des|ces|the|next|prochains?)\s+)?(\d{1,2}|" + "|".join(WORDS) + r")\s+(?:prochains\s+jours|jours\s+(?:a venir|suivants)|next days|days)\b", t) \
        or re.search(r"\b(?:next|prochains?)\s+(\d{1,2}|" + "|".join(WORDS) + r")\s+(?:jours|days)\b", t)
    if m:
        n = int(m.group(1)) if m.group(1).isdigit() else WORDS[m.group(1)]
        n = max(1, min(n, 31))
        return Period(today, today + timedelta(days=n - 1), f"{n} prochains jours")
    if re.search(r"\b(?:semaine prochaine|next week)\b", t):
        first = today + timedelta(days=7 - today.weekday())
        return Period(first, first + timedelta(days=6), f"semaine prochaine (du {first:%d/%m} au {first + timedelta(days=6):%d/%m/%Y})")
    if re.search(r"\b(?:cette semaine|this week|de la semaine|ma semaine|programme de la semaine)\b", t):
        last = today + timedelta(days=6 - today.weekday())
        return Period(today - timedelta(days=today.weekday()), last, f"cette semaine (jusqu'au {day_label(last)})")
    if re.search(r"\b(?:ce week-end|ce weekend|this weekend|le week-end)\b", t):
        first = today + timedelta(days=(5 - today.weekday()) % 7)
        return Period(first, first + timedelta(days=1), f"week-end ({first:%d/%m} – {first + timedelta(days=1):%d/%m/%Y})")
    m = re.search(r"\b(?:le\s+|on\s+)?(\d{1,2})[/.-](\d{1,2})(?:[/.-](\d{2,4}))?\b", t)
    if m:
        try:
            year = int(m.group(3)) if m.group(3) else today.year
            d = date(year + 2000 if year < 100 else year, int(m.group(2)), int(m.group(1)))
            return Period(d, d, day_label(d))
        except ValueError:
            pass
    m = re.search(r"\b(" + "|".join(WEEKDAYS) + r")\b", t)
    if m:
        wd = WEEKDAYS[m.group(1)]
        offset = (wd - today.weekday()) % 7
        if re.search(r"\b(?:prochain|next)\b", t) and offset == 0:
            offset = 7
        d = today + timedelta(days=offset)
        return Period(d, d, day_label(d))
    return None


__all__ = ["Period", "day_label", "parse_period"]
