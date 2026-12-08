"""Logique des outils Drive : validation, résolution nom -> identifiant côté serveur, lecture, résumé de l'issue.

C'est ici que se règle l'enchaînement « recherche puis lecture » :

* le LLM peut appeler ``read_drive_file`` avec un ``file_name`` (recommandé) ou un ``file_id`` ;
* un nom placé par erreur dans ``file_id`` (« security_report.pdf ») est reconnu et traité comme un nom, au lieu d'échouer
  en validation avant toute requête HTTP (cause racine constatée) ;
* le nom est résolu par le SERVEUR : d'abord le contexte validé (``DriveContext``), puis une recherche dans le dossier autorisé ;
* l'identifiant retenu est de toute façon revérifié par le connecteur (dossier autorisé, hors corbeille) avant lecture ;
* plusieurs correspondances : le résultat est une liste de candidats (contenu externe, donc soumise au Guard B) et non une
  erreur contenant des noms (les erreurs d'outil ne passent pas par le Guard B).

Module sans pydantic : testable seul. La conversion en ``ToolResult`` / ``ToolError`` est faite dans ``drive_tools.py``.
"""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any

from .document_parser import MAX_TEXT, extract_document
from .drive_connector import DriveError, drive_download, find_files_by_name, list_files
from .drive_context import DriveContext, DriveRef, clean_name, ref_from_api, short_hash

log = logging.getLogger("agentshield.drive")

DRIVE_TOOLS = ("list_drive_files", "search_drive_files", "read_drive_file")
ID_MIN_LENGTH = 20  # un identifiant Drive réel fait au moins 20 caractères ; plus court : c'est un nom
_ID = re.compile(r"^[A-Za-z0-9_-]{1,200}$")
_QUOTES = "\"'`«»“”‘’ "
_RETRY_ON_STALE = {"file_not_found", "trashed", "outside_folder"}
MAX_OUTPUT = MAX_TEXT + 500


@dataclass
class DriveOutcome:
    text: str
    output: dict[str, Any] = field(default_factory=lambda: {"status": "ok"})
    resolved_by: str = ""


# ----------------------------------------------------------------------------- validation
def _int_limit(value: Any) -> int:
    if value is None:
        return 20
    if isinstance(value, bool):
        raise DriveError("invalid_arguments", detail="limit doit être un entier entre 1 et 50.")
    try:
        number = int(str(value).strip()) if not isinstance(value, int) else value
    except ValueError as exc:
        raise DriveError("invalid_arguments", detail="limit doit être un entier entre 1 et 50.") from exc
    if not 1 <= number <= 50:
        raise DriveError("invalid_arguments", detail="limit doit être un entier entre 1 et 50.")
    return number


def _clean_text(value: Any, what: str, max_len: int) -> str:
    if not isinstance(value, str):
        raise DriveError("invalid_arguments", detail=f"{what} doit être une chaîne de caractères.")
    text = value.strip().strip(_QUOTES).strip()
    if not text or len(text) > max_len or re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2060\ufeff]", text):
        raise DriveError("invalid_arguments", detail=f"{what} est vide, trop long ou contient des caractères invalides.")
    return text


def normalize_arguments(tool: str, arguments: Any) -> dict[str, Any]:
    """Valide et normalise les arguments d'un outil Drive. Lève ``DriveError('invalid_arguments')``."""
    if tool not in DRIVE_TOOLS:
        raise DriveError("invalid_arguments", detail="Outil Drive inconnu.")
    if not isinstance(arguments, dict):
        raise DriveError("invalid_arguments", detail="Les arguments doivent être un objet.")
    allowed = {"list_drive_files": {"limit"}, "search_drive_files": {"query", "limit"}, "read_drive_file": {"file_id", "file_name"}}[tool]
    if set(arguments) - allowed:
        raise DriveError("invalid_arguments", detail="Paramètre non reconnu pour cet outil Drive.")
    if tool == "list_drive_files":
        return {"limit": _int_limit(arguments.get("limit"))}
    if tool == "search_drive_files":
        return {"query": _clean_text(arguments.get("query"), "query", 200), "limit": _int_limit(arguments.get("limit"))}
    raw_id, raw_name = arguments.get("file_id"), arguments.get("file_name")
    file_id: str | None = None
    file_name: str | None = None
    if raw_name not in (None, ""):
        file_name = _clean_text(raw_name, "file_name", 200)
    if raw_id not in (None, ""):
        candidate = _clean_text(raw_id, "file_id", 200)
        if _ID.fullmatch(candidate) and len(candidate) >= ID_MIN_LENGTH:
            file_id = candidate
        elif file_name is None:  # un nom (« security_report.pdf », « rapport ») a été placé dans file_id
            file_name = candidate
    if file_id is None and file_name is None:
        raise DriveError("invalid_arguments", detail="Fournis file_name (nom exact du fichier, de préférence) ou file_id.")
    if file_id is None and re.search(r"[\\/]", file_name or ""):
        raise DriveError("invalid_arguments", detail="file_name ne doit contenir ni « / » ni « \\ » : seul le nom du fichier est accepté.")
    return {"file_id": file_id, "file_name": file_name}


# ----------------------------------------------------------------------------- exécution
def _refs(files: list[dict[str, Any]]) -> list[DriveRef]:
    return [r for r in (ref_from_api(f) for f in files) if r is not None]


def _ambiguous(candidates: list[DriveRef], context: DriveContext) -> DriveOutcome:
    context.remember(candidates)
    payload = {
        "status": "ambiguous",
        "message": "Plusieurs fichiers correspondent. Demande à l'utilisateur lequel lire, puis rappelle read_drive_file avec le nom exact.",
        "candidates": [{"name": r.name, "modifiedTime": r.modified or None, "mimeType": r.mime_type or None} for r in candidates[:10]],
    }
    return DriveOutcome(json.dumps(payload, ensure_ascii=False), {"status": "ambiguous", "count": len(candidates)}, "name")


def _resolve_by_drive(name: str) -> list[DriveRef]:
    refs = _refs(find_files_by_name(name))
    if not refs:
        raise DriveError("file_not_found")
    return refs


def _format_document(name: str, text: str) -> str:
    header = f"[Document Google Drive : {clean_name(name)}]\n"
    if not text.strip():
        return header + "(Aucun texte extractible : le document est vide ou numérisé sans couche texte.)"
    body = text if len(text) < MAX_TEXT else text + f"\n[... contenu tronqué à {MAX_TEXT} caractères]"
    return (header + body)[:MAX_OUTPUT]


def _download_text(file_id: str) -> tuple[str, str]:
    name, data = drive_download(file_id)
    try:
        return name, extract_document(name, data)
    except DriveError:
        raise
    except Exception as exc:  # noqa: BLE001 - document corrompu, chiffré, bibliothèque absente...
        log.warning("drive.parse_failed fid=%s error=%s", short_hash(file_id), type(exc).__name__)
        raise DriveError("parse_failed") from exc


def _read(args: dict[str, Any], context: DriveContext) -> DriveOutcome:
    file_id, file_name = args.get("file_id"), args.get("file_name")
    resolved_by = "id"
    if file_id is None:
        hits = {r.file_id: r for r in context.find_by_name(file_name)}
        if len(hits) == 1:
            file_id, resolved_by = next(iter(hits)), "context"
        else:
            refs = _resolve_by_drive(file_name)
            if len(refs) > 1:
                return _ambiguous(refs, context)
            file_id, resolved_by = refs[0].file_id, "drive"
    try:
        name, text = _download_text(file_id)
    except DriveError as exc:
        if resolved_by != "context" or exc.code not in _RETRY_ON_STALE:
            raise
        refs = _resolve_by_drive(file_name)  # l'indice du contexte était périmé : on s'en remet à Drive
        if len(refs) > 1:
            return _ambiguous(refs, context)
        file_id, resolved_by = refs[0].file_id, "drive"
        name, text = _download_text(file_id)
    context.remember([DriveRef(file_id, clean_name(name))])
    return DriveOutcome(_format_document(name, text), {"status": "ok", "resolvedBy": resolved_by}, resolved_by)


def run_drive_tool(tool: str, arguments: Any, context: DriveContext) -> DriveOutcome:
    """Exécute un outil Drive. Lève ``DriveError`` (code stable). Journalise sans nom, identifiant, contenu ni jeton."""
    started = time.perf_counter()
    try:
        args = normalize_arguments(tool, arguments)
        if tool == "read_drive_file":
            outcome = _read(args, context)
        else:
            files = list_files(args.get("query", ""), args["limit"])
            context.remember(_refs(files))
            payload: dict[str, Any] = {"files": files}
            if not files:
                payload["note"] = "Aucun fichier ne correspond dans le dossier Drive autorisé."
            outcome = DriveOutcome(json.dumps(payload, ensure_ascii=False)[:MAX_OUTPUT], {"status": "ok", "count": len(files)}, "list")
    except DriveError as exc:
        log.info("drive.tool tool=%s outcome=error code=%s http=%s ms=%.0f", tool, exc.code, exc.http_status, (time.perf_counter() - started) * 1000)
        raise
    log.info("drive.tool tool=%s outcome=ok resolved_by=%s ms=%.0f", tool, outcome.resolved_by, (time.perf_counter() - started) * 1000)
    return outcome
