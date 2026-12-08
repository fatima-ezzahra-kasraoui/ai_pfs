"""Connecteur Google Drive en LECTURE SEULE, restreint à UN dossier autorisé.

Garanties (testées dans ``tests/test_drive_service.py``) :
* aucune opération d'écriture ni de suppression : uniquement ``GET`` (liste, métadonnées, téléchargement, export) ;
* tout fichier lu doit être un enfant direct du dossier ``AGENT_DRIVE_FOLDER_ID`` et ne pas être à la corbeille ;
* jeton OAuth lu dans un fichier monté en lecture seule, jamais journalisé ni renvoyé ;
* aucune redirection suivie, ``trust_env=False`` (pas de proxy implicite), téléchargement borné en taille ;
* chaque échec est converti en ``DriveError`` portant un CODE stable (``auth_failed``, ``file_not_found``...) au lieu d'un
  nom d'exception opaque : c'est ce code qui permet de diagnostiquer sans journaliser de donnée privée.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any

import httpx

from .document_parser import SUPPORTED_EXTENSIONS
from .drive_context import clean_name, fold_name, short_hash, stem

log = logging.getLogger("agentshield.drive")

# Prevent sensitive URLs and HTTP headers from entering logs.
logging.getLogger("httpx").setLevel(logging.CRITICAL + 1)
logging.getLogger("httpcore").setLevel(logging.CRITICAL + 1)

BASE_URL = "https://www.googleapis.com/drive/v3"
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_SCAN_FILES = 200  # taille maximale du dossier parcouru localement pour une recherche par nom
FIELDS = "id,name,mimeType,size,modifiedTime"
_ID = re.compile(r"^[A-Za-z0-9_-]{1,200}$")

TOKEN_PATH = Path(os.getenv("AGENT_DRIVE_TOKEN_PATH", "/run/agentshield/drive-token"))
_TRANSPORT: httpx.BaseTransport | None = None  # injecté par les tests (httpx.MockTransport) ; jamais en production

GOOGLE_EXPORTS = {
    "application/vnd.google-apps.document": ("text/plain", ".txt"),
    "application/vnd.google-apps.spreadsheet": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx"),
    "application/vnd.google-apps.presentation": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", ".pptx"),
}


class DriveError(Exception):
    """Échec Drive avec un code stable. ``public_message`` ne contient ni nom de fichier, ni identifiant, ni jeton."""

    MESSAGES = {
        "invalid_id": "Identifiant de fichier Drive invalide.",
        "not_configured": "Dossier Drive autorisé non configuré.",
        "disabled": "Connecteur Drive désactivé.",
        "token_unavailable": "Jeton Drive indisponible ou invalide : relancer prepare_drive_token.py.",
        "auth_failed": "Authentification Drive refusée (jeton expiré ou révoqué) : renouveler le jeton.",
        "forbidden": "Accès Drive refusé pour ce fichier ou ce quota.",
        "file_not_found": "Fichier introuvable dans le dossier Drive autorisé.",
        "outside_folder": "Fichier hors du dossier Drive autorisé.",
        "trashed": "Fichier à la corbeille.",
        "unsupported_format": "Format de fichier non pris en charge (PDF, DOCX, XLSX, CSV, PPTX, JSON, TXT).",
        "file_too_large": "Fichier trop volumineux (limite 5 Mo).",
        "rate_limited": "Quota Drive atteint : réessayer plus tard.",
        "drive_timeout": "Google Drive n'a pas répondu à temps.",
        "drive_unavailable": "Google Drive est indisponible.",
        "parse_failed": "Le contenu du document n'a pas pu être extrait.",
        "invalid_arguments": "Arguments de l'outil Drive invalides.",
    }

    def __init__(self, code: str, http_status: int | None = None, detail: str | None = None) -> None:
        self.code = code
        self.http_status = http_status
        # ``detail`` : texte FIXE écrit par le code (jamais une valeur fournie par l'appelant ou par Drive).
        self.public_message = detail or self.MESSAGES.get(code, "Erreur Drive.")
        super().__init__(code)


def _log(op: str, outcome: str, started: float, **fields: Any) -> None:
    extra = " ".join(f"{k}={v}" for k, v in fields.items() if v is not None)
    log.info("drive.op op=%s outcome=%s ms=%.0f %s", op, outcome, (time.perf_counter() - started) * 1000, extra)


def _folder_id() -> str:
    folder = os.getenv("AGENT_DRIVE_FOLDER_ID", "")
    if not _ID.fullmatch(folder):
        raise DriveError("not_configured")
    return folder


def _validate_id(file_id: Any) -> str:
    if not isinstance(file_id, str) or not _ID.fullmatch(file_id):
        raise DriveError("invalid_id")
    return file_id


def _client() -> httpx.Client:
    if os.getenv("AGENT_DRIVE_ENABLED", "").lower() != "true":
        raise DriveError("disabled")
    try:
        token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise DriveError("token_unavailable") from exc
    if not token or len(token) > 8192:
        raise DriveError("token_unavailable")
    return httpx.Client(
        base_url=BASE_URL, headers={"Authorization": f"Bearer {token}"}, timeout=30.0,
        follow_redirects=False, trust_env=False, transport=_TRANSPORT,
    )


def _map_http(exc: Exception) -> DriveError:
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        code = {401: "auth_failed", 403: "forbidden", 404: "file_not_found", 429: "rate_limited"}.get(status, "drive_unavailable")
        return DriveError(code, status)
    if isinstance(exc, httpx.TimeoutException):
        return DriveError("drive_timeout")
    return DriveError("drive_unavailable")


def _get_json(client: httpx.Client, path: str, params: dict[str, Any]) -> dict[str, Any]:
    try:
        response = client.get(path, params=params)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise _map_http(exc) from exc
    if not isinstance(data, dict):
        raise DriveError("drive_unavailable")
    return data


def _escape(value: str) -> str:
    return clean_name(value).replace("\\", "\\\\").replace("'", "\\'")


def _files(client: httpx.Client, q: str, limit: int, page_token: str | None = None) -> tuple[list[dict[str, Any]], str | None]:
    params: dict[str, Any] = {"q": q, "pageSize": max(1, min(int(limit), 100)), "orderBy": "modifiedTime desc", "fields": f"nextPageToken,files({FIELDS})"}
    if page_token:
        params["pageToken"] = page_token
    data = _get_json(client, "/files", params)
    files = [f for f in data.get("files", []) if isinstance(f, dict)]
    token = data.get("nextPageToken")
    return files, token if isinstance(token, str) else None


def _base_query(folder: str) -> str:
    return f"'{folder}' in parents and trashed = false"


def _scan_folder(client: httpx.Client, folder: str) -> list[dict[str, Any]]:
    """Parcourt (au plus ``MAX_SCAN_FILES``) les fichiers du dossier autorisé : filtre local, indépendant de la tokenisation Drive."""
    out: list[dict[str, Any]] = []
    token: str | None = None
    while len(out) < MAX_SCAN_FILES:
        page, token = _files(client, _base_query(folder), 100, token)
        out += page
        if not token:
            break
    return out[:MAX_SCAN_FILES]


def _matches(item: dict[str, Any], wanted: str) -> int:
    """0 : aucun ; 1 : le nom CONTIENT la requête ; 2 : égal sans extension ; 3 : égal."""
    name = fold_name(str(item.get("name", "")))
    if not wanted or not name:
        return 0
    if name == wanted:
        return 3
    if fold_name(stem(str(item.get("name", "")))) == wanted:
        return 2
    return 1 if wanted in name else 0


# ----------------------------------------------------------------------------- API publique
def list_files(query: str = "", limit: int = 20) -> list[dict[str, Any]]:
    """Fichiers du dossier autorisé, éventuellement filtrés par nom (recherche serveur puis, à défaut, filtre local)."""
    started = time.perf_counter()
    if not isinstance(query, str) or len(query) > 200:
        raise DriveError("invalid_arguments")
    limit = max(1, min(int(limit), 50))
    folder = _folder_id()
    try:
        with _client() as client:
            q = _base_query(folder)
            query = clean_name(query)
            if not query:
                files, _ = _files(client, q, limit)
            else:
                files, _ = _files(client, q + f" and name contains '{_escape(query)}'", limit)
                if not files:  # « name contains » est un préfixe de mot : « report » ne trouve pas « security_report.pdf »
                    wanted = fold_name(query)
                    scored = [(score, f) for f in _scan_folder(client, folder) if (score := _matches(f, wanted))]
                    files = [f for _, f in sorted(scored, key=lambda p: -p[0])][:limit]
    except DriveError as exc:
        _log("list", exc.code, started, http=exc.http_status)
        raise
    _log("list", "ok", started, count=len(files), query=("yes" if query else "no"))
    return files


def drive_list(query: str = "", limit: int = 20) -> str:
    """Compatibilité : liste/recherche sérialisée en JSON (format historique ``{"files": [...]}``)."""
    return json.dumps({"files": list_files(query, limit)}, ensure_ascii=False)


def find_files_by_name(name: str) -> list[dict[str, Any]]:
    """Candidats pour un nom (insensible à la casse/accents, avec ou sans extension), du meilleur au moins bon.

    Retourne uniquement les candidats du MEILLEUR niveau de correspondance (égalité avant simple inclusion).
    """
    started = time.perf_counter()
    wanted = fold_name(name)
    if not wanted or len(wanted) > 200:
        raise DriveError("invalid_arguments")
    folder = _folder_id()
    try:
        with _client() as client:
            scored = [(score, f) for f in _scan_folder(client, folder) if (score := _matches(f, wanted))]
    except DriveError as exc:
        _log("find", exc.code, started, http=exc.http_status)
        raise
    best = max((s for s, _ in scored), default=0)
    found = [f for s, f in scored if s == best] if best else []
    _log("find", "ok", started, count=len(found), level=best)
    return found


def _metadata(client: httpx.Client, file_id: str) -> dict[str, Any]:
    _validate_id(file_id)
    file = _get_json(client, f"/files/{file_id}", {"fields": "id,name,mimeType,size,parents,trashed"})
    if file.get("trashed"):
        raise DriveError("trashed")
    if _folder_id() not in (file.get("parents") or []):
        raise DriveError("outside_folder")
    return file


def drive_metadata(file_id: str) -> dict[str, Any]:
    with _client() as client:
        return _metadata(client, file_id)


def _download_name_and_request(file: dict[str, Any], file_id: str) -> tuple[str, str, dict[str, str]]:
    mime = str(file.get("mimeType", ""))
    name = str(file.get("name", ""))
    if mime in GOOGLE_EXPORTS:
        export_mime, extension = GOOGLE_EXPORTS[mime]
        return name + extension, f"/files/{file_id}/export", {"mimeType": export_mime}
    if mime.startswith("application/vnd.google-apps."):
        raise DriveError("unsupported_format")
    return name, f"/files/{file_id}", {"alt": "media"}


def drive_download(file_id: str) -> tuple[str, bytes]:
    """Télécharge un fichier du dossier autorisé. Retourne (nom, octets). Lève ``DriveError`` avec un code stable."""
    started = time.perf_counter()
    fid = short_hash(str(file_id))
    try:
        with _client() as client:
            file = _metadata(client, file_id)
            try:
                size = int(file.get("size") or 0)
            except (TypeError, ValueError):
                size = 0
            if size > MAX_FILE_SIZE:
                raise DriveError("file_too_large")
            name, path, params = _download_name_and_request(file, file_id)
            if Path(name).suffix.lower() not in SUPPORTED_EXTENSIONS:
                raise DriveError("unsupported_format")
            data = bytearray()
            try:
                with client.stream("GET", path, params=params) as response:
                    response.raise_for_status()
                    for chunk in response.iter_bytes():
                        if len(data) + len(chunk) > MAX_FILE_SIZE:
                            raise DriveError("file_too_large")
                        data.extend(chunk)
            except httpx.HTTPError as exc:
                raise _map_http(exc) from exc
    except DriveError as exc:
        _log("download", exc.code, started, fid=fid, http=exc.http_status)
        raise
    _log("download", "ok", started, fid=fid, bytes=len(data))
    return name, bytes(data)
