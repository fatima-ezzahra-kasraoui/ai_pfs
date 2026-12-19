"""Contrôle PAR ÉLÉMENT des listes renvoyées par les connecteurs (Gmail, Drive, Agenda) — Guard B (P0 Gmail, problème 2).

Cause racine corrigée : ``check_tool_content()`` transmettait la liste ENTIÈRE sérialisée au Guard B. Un seul message piégé faisait
passer le score de la liste au-dessus du seuil de blocage (0,92 > 0,90 dans la reproduction) : le moteur rendait BLOCK et TOUTE la
liste était retirée, y compris les messages légitimes. Le détecteur de phishing par message ne s'exécutait qu'après une décision
globale ALLOW / SANITIZE. Et quand la décision globale était SANITIZE, le texte renvoyé au modèle était encapsulé dans
``<untrusted_content>`` : ce n'était plus du JSON, et les parcours structurés (« liste des e-mails ») échouaient.

Nouveau contrôle (aucun seuil modifié, aucune règle retirée) :

1. chaque élément est analysé SÉPARÉMENT par le Guard B puis le moteur, sur TOUS ses champs non fiables (expéditeur, objet, extrait
   pour un e-mail ; nom pour un fichier ; titre, description, lieu, organisateur, invités pour un événement). Le verdict individuel
   est conservé tel quel dans les événements (BLOCK reste BLOCK) ; le moteur met à jour ``SessionState.indirect_injection_detected``
   à chaque verdict B de revue ou plus (escalade du Guard C conservée même si l'élément est isolé) ;
2. un élément BLOCK (ou toute décision autre qu'ALLOW / SANITIZE) est ISOLÉ : il est remplacé par un témoin sans aucun champ
   contrôlable par un tiers (identifiant technique, horodatages fournis par Google, raison = règles et score) ;
3. e-mails : le détecteur de phishing s'exécute ensuite sur CHAQUE message conservé (comme avant), un phishing probable est retiré,
   un phishing possible est signalé ;
4. contrôle GLOBAL : les champs des éléments conservés sont réassemblés et repassent par le Guard B et le moteur, pour détecter une
   injection répartie entre plusieurs éléments. BLOCK -> aucun élément n'est transmis ;
5. le résultat reste du JSON structuré (clé ``isolation`` : compteurs réels et consigne d'isolement pour le modèle), exploitable par
   les parcours déterministes, jamais du texte brut.

Échec fermé : une exception du Guard B, du détecteur de phishing ou du moteur retire TOUTE la liste (BLOCK), comme avant.
"""
from __future__ import annotations

import json
from typing import Any

from ..guards.content_guard import ISOLATION_NOTICE
from ..guards.content_sanitizer import sanitize_content

# Champs NON FIABLES (rédigés par un tiers) analysés par le Guard B, et champs TECHNIQUES conservés pour un élément isolé
# (fournis par Google, jamais par l'expéditeur : identifiants, horodatages, type MIME).
SOURCES: dict[str, dict[str, tuple[str, ...]]] = {
    "emails": {"untrusted": ("from", "subject", "snippet", "date"), "kept": ("id", "receivedAt", "unread")},
    "files": {"untrusted": ("name",), "kept": ("id", "mimeType", "kind", "modifiedTime", "createdTime")},
    # Recherche sémantique Drive : le nom et le passage sont rédigés par des tiers ; score et méthode sont calculés par AgentShield.
    "matches": {"untrusted": ("name", "passage"), "kept": ("id", "mimeType", "kind", "modifiedTime", "score", "method", "passageWithheld")},
    "events": {"untrusted": ("summary", "description", "location", "organizer", "attendees"),
               "kept": ("id", "start", "end", "allDay", "status", "timeZone", "recurring", "busy")},
}
STRUCTURED_TOOLS: dict[str, tuple[str, ...]] = {
    "list_emails": ("emails",),
    "search_workspace": ("emails", "files"),
    "list_drive_files": ("files",),
    "list_calendar_events": ("events",),
    "semantic_search_drive": ("matches",),
}
ISOLATED = "isolated_injection"
SUSPICIOUS = "suspicious_content"
PHISHING_REMOVED = "phishing_removed"
PHISHING_WARNING = "phishing_warning"
WITHHELD = (ISOLATED, PHISHING_REMOVED)


def parse(tool: str, text: str) -> dict[str, Any] | None:
    """Résultat structuré d'un outil de liste, ou ``None`` (format inattendu : on revient au contrôle global, plus strict)."""
    keys = STRUCTURED_TOOLS.get(tool)
    if not keys:
        return None
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or not any(k in data for k in keys):
        return None
    for k in keys:
        rows = data.get(k, [])
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            return None
    return data


def _flatten(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(_flatten(v) for v in value)
    if isinstance(value, dict):
        return " ".join(_flatten(v) for v in value.values())
    return "" if value is None else str(value)


def item_text(key: str, row: dict[str, Any]) -> str:
    """Texte analysé : TOUS les champs non fiables de l'élément (les métadonnées sont aussi des vecteurs d'injection)."""
    lines = [f"{field}: {_flatten(row.get(field))}" for field in SOURCES[key]["untrusted"] if row.get(field) not in (None, "", [])]
    return "\n".join(lines)


def isolated_stub(key: str, row: dict[str, Any], status: str, reason: str) -> dict[str, Any]:
    """Témoin d'un élément retiré : aucun champ rédigé par un tiers (ni objet, ni expéditeur, ni extrait, ni nom, ni description)."""
    stub = {k: row[k] for k in SOURCES[key]["kept"] if k in row}
    stub.update({"security": status, "reason": reason})
    return stub


def sanitized_row(key: str, row: dict[str, Any], reason: str) -> dict[str, Any]:
    """Élément conservé dans la bande de revue (SANITIZE) : éléments cachés retirés de chaque champ, élément signalé."""
    out = dict(row)
    for field in SOURCES[key]["untrusted"]:
        value = out.get(field)
        if isinstance(value, str) and value:
            out[field] = sanitize_content(value).cleaned
        elif isinstance(value, list):
            out[field] = [sanitize_content(v).cleaned if isinstance(v, str) else v for v in value]
    out.update({"security": SUSPICIOUS, "reason": reason})
    return out


def summary(counts: dict[str, int], sources: list[str]) -> dict[str, Any]:
    """Bilan RÉEL du contrôle d'une liste (compteurs issus des décisions appliquées, jamais estimés)."""
    return {"sources": sources, **counts, "notice": ISOLATION_NOTICE}


def withheld_counts(reason_code: str | None) -> dict[str, int]:
    """Classify a single withheld result once, using the trusted Guard B decision."""
    category = "phishingRemoved" if reason_code == "B_PHISHING_BLOCKED" else "isolated"
    return {**empty_counts(), "analyzed": 1, category: 1}


def empty_counts() -> dict[str, int]:
    return {"analyzed": 0, "delivered": 0, "isolated": 0, "sanitized": 0, "phishingRemoved": 0, "phishingFlagged": 0}


def short_reason(verdict_reason: str, score: float | None, rules: list[str] | None) -> str:
    """Raison affichable d'un isolement : règles et score uniquement (jamais un extrait du contenu malveillant)."""
    bits = []
    if rules:
        bits.append("règles " + ", ".join(sorted(set(rules))[:4]))
    if score is not None:
        bits.append(f"score {score:.2f}")
    return "injection indirecte détectée" + (f" ({' ; '.join(bits)})" if bits else "")


__all__ = ["ISOLATED", "PHISHING_REMOVED", "PHISHING_WARNING", "SOURCES", "STRUCTURED_TOOLS", "SUSPICIOUS", "WITHHELD", "empty_counts",
           "isolated_stub", "item_text", "parse", "sanitized_row", "short_reason", "summary"]
