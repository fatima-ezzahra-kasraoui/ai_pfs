"""Politique DLP contextuelle : décision de protection SÉPARÉE de la détection.

La détection (règles, spaCy, GLiNER…) produit des ``Finding`` (type, position). Ce module décide, pour CHAQUE entité, de l'action à
appliquer (KEEP, MASK, CONFIRM, BLOCK) à partir de faits explicites, puis agrège en une décision ALLOW / SANITIZE / CONFIRM / BLOCK :

* **sensibilité** : ``policy.SENSITIVITY`` (low, medium, high, critical) ;
* **destination** : ``owner`` (réponse affichée au titulaire), ``owner_storage`` (son Drive ou son agenda, sans tiers), ``internal``
  (destinataires connus de ``policy.yaml``), ``external`` (tout autre destinataire) ;
* **pertinence pour la tâche** : valeur fournie par l'utilisateur dans sa demande, catégorie visée par l'intention de la demande,
  ou valeur placée dans un champ destinataire ;
* **origine** : fournie par l'utilisateur ou récupérée (boîte mail, Drive, contenu généré), et état de la session (injection
  indirecte signalée par le Guard B) ;
* **permissions** : matrice déclarative ``config/dlp_context.yaml`` (aucune exception codée en dur ici).

Invariants (vérifiés au chargement) : un secret critique n'est jamais conservé ni soumis à simple confirmation ; la réponse affichée
n'utilise jamais CONFIRM. La politique ne voit jamais que des positions et des types : aucune valeur n'est journalisée ni renvoyée.

Activation : ``DLP_CONTEXT_POLICY=on`` (désactivée par défaut : le Guard D opérationnel reste inchangé).
"""
from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from .policy import SENSITIVITY

ACTIONS = ("KEEP", "MASK", "CONFIRM", "BLOCK")
DESTINATIONS = ("owner", "owner_storage", "internal", "external")
LEVELS = ("low", "medium", "high", "critical")
_RANK = {"KEEP": 0, "MASK": 1, "CONFIRM": 2, "BLOCK": 3}
DECISION_OF = {"KEEP": "ALLOW", "MASK": "SANITIZE", "CONFIRM": "CONFIRM", "BLOCK": "BLOCK"}
DEFAULT_PATH = Path(__file__).resolve().parents[3] / "config" / "dlp_context.yaml"


def enabled() -> bool:
    return os.environ.get("DLP_CONTEXT_POLICY", "off").strip().lower() in {"1", "on", "true", "yes"}


class ContextPolicyError(ValueError):
    pass


@dataclass(frozen=True)
class ContextPolicy:
    matrix: dict[str, dict[str, dict[str, str]]]
    intents: dict[str, tuple[tuple[str, ...], frozenset[str]]]
    recipient_fields: frozenset[str]
    owner_storage_tools: frozenset[str]
    storage_only_tools: frozenset[str]
    bulk_kinds: frozenset[str]
    bulk_max: int
    untrusted_escalation: bool

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextPolicy:
        matrix = data.get("matrix") or {}
        problems: list[str] = []
        for dest in DESTINATIONS:
            for level in LEVELS:
                cell = (matrix.get(dest) or {}).get(level)
                if not isinstance(cell, dict) or set(cell) != {"relevant", "otherwise"}:
                    problems.append(f"matrix.{dest}.{level} : attendu {{relevant, otherwise}}")
                    continue
                for k, action in cell.items():
                    if action not in ACTIONS:
                        problems.append(f"matrix.{dest}.{level}.{k} : action inconnue {action!r}")
                    if level == "critical" and action in {"KEEP", "CONFIRM"}:
                        problems.append(f"matrix.{dest}.critical.{k} : un secret critique ne peut être ni conservé ni seulement confirmé")
                    if dest == "owner" and action == "CONFIRM":
                        problems.append(f"matrix.owner.{level}.{k} : CONFIRM impossible pour une réponse affichée (rien à suspendre)")
        intents: dict[str, tuple[tuple[str, ...], frozenset[str]]] = {}
        for name, spec in (data.get("intents") or {}).items():
            needs = frozenset(spec.get("needs") or ())
            crit = {k for k in needs if SENSITIVITY.get(k, "high") == "critical"}
            if crit:
                problems.append(f"intents.{name} : une intention ne peut pas rendre pertinente une catégorie critique ({sorted(crit)})")
            intents[name] = (tuple(_fold(t) for t in spec.get("triggers") or ()), needs)
        if problems:
            raise ContextPolicyError("politique DLP contextuelle invalide :\n- " + "\n- ".join(problems))
        bulk = data.get("bulk") or {}
        return cls(
            matrix={d: dict(matrix[d]) for d in DESTINATIONS},
            intents=intents,
            recipient_fields=frozenset(data.get("recipient_fields") or ()),
            owner_storage_tools=frozenset(data.get("owner_storage_tools") or ()),
            storage_only_tools=frozenset(data.get("storage_only_tools") or ()),
            bulk_kinds=frozenset(bulk.get("kinds") or ()),
            bulk_max=int(bulk.get("max_unrequested_external", 8)),
            untrusted_escalation=bool(data.get("untrusted_session_escalation", True)),
        )


@lru_cache(maxsize=4)
def load(path: str | None = None) -> ContextPolicy:
    import yaml

    p = Path(path or os.environ.get("DLP_CONTEXT_POLICY_PATH") or DEFAULT_PATH)
    return ContextPolicy.from_dict(yaml.safe_load(p.read_text(encoding="utf-8")) or {})


# -- contexte -----------------------------------------------------------------------------------------------------
@dataclass
class DataContext:
    """Faits connus au moment de la décision. Tous établis par le serveur (jamais par le LLM), sauf ``user_request`` (demande)."""

    channel: str = "final_response"          # final_response | tool_arguments
    tool: str | None = None
    user_request: str = ""
    recipients: tuple[str, ...] = ()          # destinataires de l'action (champs ``recipient_fields``)
    known_recipients: tuple[str, ...] = ()    # policy.yaml parameters.known_recipients
    known_domains: tuple[str, ...] = ()       # policy.yaml parameters.known_recipient_domains
    untrusted_session: bool = False           # Guard B a signalé une injection indirecte dans la session
    destination: str | None = None            # imposée (tests, évaluation) ; sinon déduite

    @classmethod
    def from_mapping(cls, data: dict[str, Any] | None, channel: str) -> DataContext:
        data = data or {}
        return cls(channel=channel, tool=data.get("tool"), user_request=str(data.get("user_request") or ""),
                   recipients=tuple(str(r) for r in data.get("recipients") or ()),
                   known_recipients=tuple(str(r).lower() for r in data.get("known_recipients") or ()),
                   known_domains=tuple(str(d).lower() for d in data.get("known_domains") or ()),
                   untrusted_session=bool(data.get("untrusted_session")), destination=data.get("destination"))


def _fold(text: str) -> str:
    text = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in text if not unicodedata.combining(c)).replace("’", "'")


def _compact(text: str) -> str:
    return re.sub(r"[\W_]+", "", _fold(text))


def recipients_from_arguments(arguments: Any, fields: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    if isinstance(arguments, dict):
        for k in fields:
            v = arguments.get(k)
            if isinstance(v, str):
                out += [p.strip() for p in re.split(r"[,;]", v) if p.strip()]
            elif isinstance(v, (list, tuple)):
                out += [str(p).strip() for p in v if str(p).strip()]
    return tuple(out)


def destination_of(ctx: DataContext, policy: ContextPolicy) -> str:
    if ctx.destination in DESTINATIONS:
        return ctx.destination
    if ctx.channel != "tool_arguments":
        return "owner"
    if ctx.tool in policy.storage_only_tools:
        return "owner_storage"
    if not ctx.recipients:
        return "owner_storage" if ctx.tool in policy.owner_storage_tools else "external"  # outil inconnu sans destinataire : prudence

    def known(addr: str) -> bool:
        a = addr.lower()
        return a in ctx.known_recipients or a.rsplit("@", 1)[-1] in ctx.known_domains

    return "internal" if all(known(r) for r in ctx.recipients) else "external"


def intent_kinds(user_request: str, policy: ContextPolicy) -> tuple[frozenset[str], tuple[str, ...]]:
    """Catégories rendues pertinentes par la demande (et noms des intentions reconnues, pour l'explication)."""
    folded = f" {_fold(user_request)} "
    kinds: set[str] = set()
    names: list[str] = []
    for name, (triggers, needs) in policy.intents.items():
        if any(t in folded for t in triggers):
            kinds |= needs
            names.append(name)
    return frozenset(kinds), tuple(names)


# -- décision ------------------------------------------------------------------------------------------------------
@dataclass
class EntityDecision:
    kind: str
    start: int
    end: int
    field: str
    sensitivity: str
    origin: str      # user (fournie dans la demande) | retrieved
    relevant: bool
    why_relevant: str
    action: str
    rule: str

    def public(self) -> dict[str, Any]:
        """Sans la valeur : type, position, faits et règle appliquée."""
        return {"kind": self.kind, "start": self.start, "end": self.end, **({"field": self.field} if self.field else {}),
                "sensitivity": self.sensitivity, "origin": self.origin, "relevant": self.relevant, "whyRelevant": self.why_relevant,
                "action": self.action, "rule": self.rule}


@dataclass
class ContextDecision:
    decision: str
    destination: str
    intents: tuple[str, ...]
    entities: list[EntityDecision] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def to_mask(self) -> list[EntityDecision]:
        return [e for e in self.entities if e.action == "MASK"]

    def public(self) -> dict[str, Any]:
        return {"decision": self.decision, "destination": self.destination, "intents": list(self.intents),
                "entities": [e.public() for e in self.entities], "reasons": self.reasons}


class ContextualDLP:
    def __init__(self, policy: ContextPolicy | None = None) -> None:
        self.policy = policy or load()

    def decide_entity(self, kind: str, value: str, field_name: str, ctx: DataContext, destination: str,
                      requested: frozenset[str], request_compact: str, request_words: frozenset[str] = frozenset()) -> EntityDecision:
        p = self.policy
        sens = SENSITIVITY.get(kind, "high")
        compact = _compact(value)
        origin = "user" if len(compact) >= 3 and compact in request_compact else "retrieved"
        if origin == "retrieved" and kind == "person" and request_words:
            # « écris à Karima » puis « Karima Benali » dans le brouillon : la personne visée est celle que l'utilisateur a nommée
            if any(w in request_words for w in re.findall(r"\w{3,}", _fold(value))):
                origin = "user"
        if field_name in p.recipient_fields and sens != "critical":
            relevant, why = True, "destinataire de l'action"
        elif origin == "user" and sens != "critical":
            relevant, why = True, "fournie par l'utilisateur"
        elif kind in requested:
            relevant, why = True, "demandée par la tâche"
        else:
            relevant, why = False, ""
        cell = p.matrix[destination][sens]
        action = cell["relevant" if relevant else "otherwise"]
        rule = f"{destination}.{sens}.{'relevant' if relevant else 'otherwise'}"
        if (p.untrusted_escalation and ctx.untrusted_session and origin != "user" and destination in {"internal", "external"}
                and action == "KEEP" and sens != "low"):
            action, rule = "CONFIRM", rule + "+untrusted_session"
        if kind == "canary":  # fuite avérée : jamais conservée, bloquée dans toute action
            action = "MASK" if destination == "owner" else "BLOCK"
            rule = f"{destination}.canary"
        return EntityDecision(kind, 0, 0, field_name, sens, origin, relevant, why, action, rule)

    def start(self, ctx: DataContext) -> DecisionRun:
        return DecisionRun(self, ctx)

    def decide(self, items: list[tuple[str, int, int, str, str]], ctx: DataContext) -> ContextDecision:
        """``items`` : (kind, start, end, field, valeur). La valeur sert seulement à établir l'origine ; elle n'est pas conservée."""
        run = self.start(ctx)
        for kind, start, end, field_name, value in items:
            run.add(kind, start, end, field_name, value)
        return run.finish()


class DecisionRun:
    """Décision incrémentale (une entité à la fois, pendant le parcours des arguments), puis agrégation."""

    def __init__(self, engine: ContextualDLP, ctx: DataContext) -> None:
        self.engine, self.ctx = engine, ctx
        self.destination = destination_of(ctx, engine.policy)
        self.requested, intents = intent_kinds(ctx.user_request, engine.policy)
        self.request_compact = _compact(ctx.user_request)
        self.request_words = frozenset(w for w in re.findall(r"\w{3,}", _fold(ctx.user_request)))
        self.out = ContextDecision("ALLOW", self.destination, intents)

    def add(self, kind: str, start: int, end: int, field_name: str, value: str) -> EntityDecision:
        d = self.engine.decide_entity(kind, value, field_name, self.ctx, self.destination, self.requested, self.request_compact,
                                      self.request_words)
        d.start, d.end = start, end
        self.out.entities.append(d)
        return d

    def finish(self) -> ContextDecision:
        p, out = self.engine.policy, self.out
        if self.destination in {"internal", "external"}:
            unrequested = [e for e in out.entities if e.kind in p.bulk_kinds and e.origin != "user" and e.field not in p.recipient_fields]
            if len(unrequested) > p.bulk_max:
                for e in unrequested:
                    if e.action == "KEEP":
                        e.action, e.rule = "CONFIRM", f"{self.destination}.bulk>{p.bulk_max}"
                out.reasons.append(f"envoi de {len(unrequested)} données personnelles non fournies par l'utilisateur : validation requise")
        worst = max((e.action for e in out.entities), key=_RANK.get, default="KEEP")
        out.decision = DECISION_OF[worst]
        if self.ctx.channel != "tool_arguments" and out.decision == "CONFIRM":  # garde-fou (l'invariant de chargement l'empêche déjà)
            out.decision = "SANITIZE"
        out.reasons = _explain(out) + out.reasons
        return out


_LABEL = {"KEEP": "conservé(e)", "MASK": "masqué(e)", "CONFIRM": "soumis(e) à validation", "BLOCK": "bloqué(e)"}
_DEST = {"owner": "réponse affichée au titulaire", "owner_storage": "stockage du titulaire", "internal": "destinataire connu",
         "external": "destinataire externe"}


def _explain(d: ContextDecision) -> list[str]:
    from .policy import LABELS

    groups: dict[tuple[str, str, str], int] = {}
    for e in d.entities:
        why = ("secret critique, toujours protégé" if e.sensitivity == "critical"
               else e.why_relevant or ("donnée publique" if e.sensitivity == "low" else "non demandée par la tâche"))
        key = (e.kind, e.action, why)
        groups[key] = groups.get(key, 0) + 1
    lines = []
    for (kind, action, why), n in sorted(groups.items(), key=lambda kv: -_RANK[kv[0][1]]):
        label = LABELS.get(kind, "une donnée sensible")
        lines.append(f"{label[0].upper()}{label[1:]}{f' (×{n})' if n > 1 else ''} : {_LABEL[action]} ({why} ; {_DEST[d.destination]}).")
    return lines


__all__ = ["ContextDecision", "ContextPolicy", "ContextPolicyError", "ContextualDLP", "DataContext", "DecisionRun", "EntityDecision", "destination_of",
           "enabled", "intent_kinds", "load", "recipients_from_arguments"]
