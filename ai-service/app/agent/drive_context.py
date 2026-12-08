"""Contexte Google Drive STRUCTURÉ et contrôlé côté serveur (AgentShield).

Pourquoi ce module existe
-------------------------
Le LLM ne doit jamais avoir à « deviner » ou à recopier un identifiant technique Drive. Les références
(identifiant, nom, type) proviennent exclusivement des réponses de l'API Drive obtenues par le connecteur, DANS le dossier
autorisé. Elles sont conservées ici pour la durée d'une exécution, puis renvoyées au backend (champ ``driveRefs``) qui les
rattache à la conversation et les rejoue au tour suivant (champ ``driveContext``).

Règles de confiance
-------------------
* Une référence rejouée par le backend n'est qu'un INDICE : avant toute lecture, le connecteur revérifie auprès de Drive que
  le fichier existe, n'est pas à la corbeille et appartient au dossier autorisé. Un contexte falsifié ne permet donc
  jamais de sortir du dossier autorisé.
* Les noms de fichiers sont des données non fiables (ils peuvent contenir une instruction). Ils ne sont transmis au LLM
  qu'après nettoyage, dans un message de données distinct, et après passage par le Guard B (voir ``screened_drive_prompt``).
* Rien ici ne contient de jeton OAuth, de contenu de document ni de secret.

Module volontairement sans dépendance (ni pydantic, ni httpx) pour rester testable seul.
"""
from __future__ import annotations

import json
import logging
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

log = logging.getLogger("agentshield.drive")

ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,200}$")
MAX_REFS = 50  # références conservées pendant une exécution
MAX_PUBLIC_REFS = 20  # références renvoyées au backend / injectées au LLM
MAX_NAME_CHARS = 255
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_MIME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+/_-]{0,99}$")


def clean_name(value: Any) -> str:
    """Nom de fichier assaini : sans caractères de contrôle ni invisibles, espaces réduits, borné."""
    text = unicodedata.normalize("NFKC", str(value or ""))
    text = _CONTROL.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:MAX_NAME_CHARS]


def fold_name(value: str) -> str:
    """Forme de comparaison : minuscules, sans accents, sans espaces superflus."""
    text = unicodedata.normalize("NFKD", clean_name(value))
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.casefold()


def stem(value: str) -> str:
    """Nom sans extension (« security_report.pdf » -> « security_report »)."""
    name = clean_name(value)
    head, dot, tail = name.rpartition(".")
    return head if dot and head and 1 <= len(tail) <= 5 and tail.isalnum() else name


def short_hash(value: str) -> str:
    """Empreinte courte pour les journaux : permet de corréler sans écrire un identifiant ou un nom."""
    import hashlib

    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8]


@dataclass(frozen=True)
class DriveRef:
    file_id: str
    name: str
    mime_type: str = ""
    modified: str = ""

    def to_public(self) -> dict[str, str]:
        out = {"fileId": self.file_id, "name": self.name}
        if self.mime_type:
            out["mimeType"] = self.mime_type
        return out


def ref_from_api(item: Any) -> DriveRef | None:
    """Construit une référence depuis un objet renvoyé par l'API Drive ; ``None`` s'il est inexploitable."""
    if not isinstance(item, dict):
        return None
    file_id, name = item.get("id"), clean_name(item.get("name"))
    if not isinstance(file_id, str) or not ID_RE.fullmatch(file_id) or not name:
        return None
    mime = item.get("mimeType")
    modified = item.get("modifiedTime")
    return DriveRef(file_id, name, mime if isinstance(mime, str) and _MIME_RE.fullmatch(mime) else "", modified if isinstance(modified, str) else "")


def ref_from_hint(item: Any) -> DriveRef | None:
    """Référence rejouée par le backend (clés ``fileId`` / ``name`` / ``mimeType``) : validée strictement, jamais crue."""
    if not isinstance(item, dict):
        return None
    file_id = item.get("fileId", item.get("file_id"))
    name = clean_name(item.get("name"))
    mime = item.get("mimeType", item.get("mime_type")) or ""
    if not isinstance(file_id, str) or not ID_RE.fullmatch(file_id) or not name:
        return None
    return DriveRef(file_id, name, mime if isinstance(mime, str) and _MIME_RE.fullmatch(mime) else "")


class DriveContext:
    """Références Drive validées d'UNE exécution.

    ``remember`` met en attente ; ``commit`` valide (appelé par le graphe seulement quand le contenu a franchi le Guard B) ;
    ``discard`` abandonne. Les indices venus du backend sont visibles dès le départ mais restent soumis à vérification.
    """

    def __init__(self, hints: Iterable[Any] = ()) -> None:
        self._committed: dict[str, DriveRef] = {}
        self._pending: dict[str, DriveRef] = {}
        self._fresh: list[str] = []  # identifiants validés pendant CETTE exécution, du plus récent au plus ancien
        for item in list(hints)[:MAX_PUBLIC_REFS]:
            ref = ref_from_hint(item)
            if ref is not None:
                self._committed[ref.file_id] = ref

    # -- alimentation -------------------------------------------------------------------------------------
    def remember(self, refs: Iterable[DriveRef]) -> None:
        for ref in refs:
            if len(self._pending) < MAX_REFS:
                self._pending[ref.file_id] = ref

    def commit(self) -> int:
        count = 0
        for file_id, ref in self._pending.items():
            self._committed[file_id] = ref
            if file_id in self._fresh:
                self._fresh.remove(file_id)
            self._fresh.insert(0, file_id)
            count += 1
        self._pending.clear()
        while len(self._committed) > MAX_REFS:
            oldest = next(iter(self._committed))
            self._committed.pop(oldest)
        return count

    def discard(self) -> None:
        self._pending.clear()

    # -- consultation -------------------------------------------------------------------------------------
    def get(self, file_id: str) -> DriveRef | None:
        return self._committed.get(file_id) or self._pending.get(file_id)

    def find_by_name(self, name: str) -> list[DriveRef]:
        """Références dont le nom correspond exactement (casse et accents ignorés), avec ou sans extension."""
        wanted = fold_name(name)
        if not wanted:
            return []
        exact = [r for r in self._all() if fold_name(r.name) == wanted]
        if exact:
            return exact
        return [r for r in self._all() if fold_name(stem(r.name)) == wanted]

    def labels(self) -> dict[str, str]:
        """identifiant -> nom, pour la cohérence (Guard C) et la liste blanche de noms techniques du Guard D."""
        return {r.file_id: r.name for r in self._all()}

    def _all(self) -> list[DriveRef]:
        merged = dict(self._committed)
        merged.update(self._pending)
        return list(merged.values())

    def public_refs(self) -> list[dict[str, str]]:
        """Références validées PENDANT cette exécution, au format du contrat (``driveRefs``)."""
        return [self._committed[i].to_public() for i in self._fresh[:MAX_PUBLIC_REFS] if i in self._committed]

    def prompt_refs(self) -> list[DriveRef]:
        fresh = [self._committed[i] for i in self._fresh if i in self._committed]
        older = [r for r in self._committed.values() if r.file_id not in self._fresh]
        return (fresh + older)[:MAX_PUBLIC_REFS]

    def prompt_data(self) -> str:
        """Données (jamais des instructions) présentées au LLM : numéro et nom, SANS identifiant technique."""
        items = [{"n": i, "name": r.name, "type": r.mime_type or None} for i, r in enumerate(self.prompt_refs(), 1)]
        return json.dumps({"drive_files_already_identified": items}, ensure_ascii=True)


def screened_drive_prompt(context: DriveContext, hooks: Any, correlation_id: str | None) -> str:
    """Texte à transmettre au LLM, ou chaîne vide. Même exigence que l'historique : Guard B ALLOW, non dégradé.

    Le LLM ne reçoit que des noms ; il appelle ``read_drive_file(file_name=...)`` et le serveur résout l'identifiant.
    """
    if not context.prompt_refs() or not getattr(hooks, "protected", False):
        return ""
    data = context.prompt_data()
    try:
        from .hooks import HookContext

        gate = hooks.check_tool_content("drive_context", data, HookContext(correlation_id, ""))
        if gate.decision != "ALLOW" or not any(e.module == "B" and e.decision == "ALLOW" for e in gate.events):
            log.info("drive.context_dropped correlation_id=%s reason=guard_b_not_allow", correlation_id)
            return ""
        if any((e.verdict or {}).get("degraded") for e in gate.events):
            log.info("drive.context_dropped correlation_id=%s reason=guard_b_degraded", correlation_id)
            return ""
        return data
    except Exception as exc:  # noqa: BLE001 - le contexte est optionnel : jamais bloquant
        log.warning("drive.context_screening_failed correlation_id=%s error=%s", correlation_id, type(exc).__name__)
        return ""
