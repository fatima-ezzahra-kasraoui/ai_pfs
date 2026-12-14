"""``GET /internal/integrations`` : état RÉEL des intégrations Google (Gmail, Drive, Agenda), sans aucun secret.

* Sans ``probe`` : configuration seulement (fournisseur choisi, fichier d'identifiants présent et lisible, périmètres OAuth
  autorisés). Un service configuré n'est JAMAIS annoncé « connecté » sur cette seule base : son statut est ``NOT_VERIFIED``.
* ``probe=true`` : un appel Google en LECTURE SEULE et minimal par service (aucune donnée renvoyée), avec délai court.
  ``CONNECTED`` uniquement si cet appel réussit ; le résultat (et son horodatage) est mémorisé pour les lectures suivantes.

Jamais renvoyés : jeton, client_secret, refresh_token, adresse de l'expéditeur, contenu de boîte ou de fichier.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from ..integrations.google_api import GoogleAPI, GoogleAPIError
from ..integrations.google_auth import GoogleAuthError, file_credentials_state, lab_fallback_enabled, shared_credentials, short_scopes
from ..integrations.google_oauth import OAuthError, TokenStore, shared_oauth
from .security import require_service_key

router = APIRouter(prefix="/internal", dependencies=[Depends(require_service_key)])
_lock = threading.Lock()
log = logging.getLogger("agentshield.integrations")

# (libellé, variable, valeur attendue, préfixe des périmètres, base REST, chemin de la sonde en lecture, paramètres)
SERVICES: dict[str, tuple[str, str, str, str, str, str, dict[str, Any]]] = {
    "gmail": ("Gmail", "AGENT_MAIL_PROVIDER", "gmail", "gmail", "https://gmail.googleapis.com/gmail/v1/", "users/me/labels", {}),
    "drive": ("Google Drive", "AGENT_DRIVE_PROVIDER", "gdrive", "drive", "https://www.googleapis.com/drive/v3/", "files",
              {"pageSize": 1, "fields": "files(id)"}),
    "calendar": ("Google Agenda", "AGENT_CALENDAR_PROVIDER", "gcal", "calendar", "https://www.googleapis.com/calendar/v3/",
                 "calendars/primary/events", {"maxResults": 1, "singleEvents": "true"}),
}
DEFAULTS = {"AGENT_MAIL_PROVIDER": "lab", "AGENT_DRIVE_PROVIDER": "off", "AGENT_CALENDAR_PROVIDER": "off"}
SAFE_PROVIDER = {"gmail", "lab", "gdrive", "gcal", "off"}


def _credentials() -> tuple[str, list[str]]:
    """(« present » | « missing » | « invalid », périmètres OAuth courts) : compte connecté depuis l'interface, sinon ``token.json``."""
    store = TokenStore()
    if store.exists():
        try:
            info = store.load() or {}
        except (OAuthError, ValueError):
            return ("invalid", [])
        return ("present", short_scopes(info.get("scopes"))) if info.get("refresh_token") else ("invalid", [])
    if store.disconnected() or not lab_fallback_enabled():
        return ("missing", [])  # déconnexion explicite ou hors mode laboratoire : token.json n'est pas utilisé
    return file_credentials_state()


def _probe(base: str, path: str, params: dict[str, Any]) -> tuple[str, str, float]:
    started = time.perf_counter()
    try:
        GoogleAPI(base, shared_credentials(), timeout=6).request("GET", path, params=params, max_bytes=200_000)
        return ("CONNECTED", "Appel de lecture Google réussi.", (time.perf_counter() - started) * 1000)
    except (GoogleAPIError, GoogleAuthError) as exc:  # messages déjà sans secret
        return ("ERROR", str(exc)[:200], (time.perf_counter() - started) * 1000)
    except httpx.HTTPError as exc:
        return ("ERROR", f"service Google injoignable ({type(exc).__name__})", (time.perf_counter() - started) * 1000)


def integrations_state(app, probe: bool = False) -> dict[str, Any]:
    real = os.getenv("AGENT_REAL_TOOLS") == "true"
    credentials, scopes = _credentials()
    last: dict[str, dict[str, Any]] = getattr(app.state, "integrations_last", {}) or {}
    items = []
    for key, (label, env, expected, prefix, base, path, params) in SERVICES.items():
        provider = os.getenv(env, DEFAULTS[env]).strip().lower()
        enabled = real and provider == expected
        item: dict[str, Any] = {
            "id": key, "label": label, "enabled": enabled, "provider": provider if provider in SAFE_PROVIDER else "other",
            "credentials": credentials, "scopes": [s for s in scopes if s.startswith(prefix)],
            "status": "NOT_CONFIGURED", "detail": None, "checkedAt": None, "latencyMs": None,
        }
        if not real:
            item["detail"] = "Outils réels désactivés (AGENT_REAL_TOOLS != true)."
        elif not enabled:
            item["detail"] = f"{env}={provider} : service non activé."
        elif credentials != "present":
            item["status"] = "ERROR"
            item["detail"] = "Identifiants OAuth absents ou invalides : connecter un compte Google (administrateur) ou lancer scripts/google_oauth_setup.py."
        elif probe:
            status, detail, ms = _probe(base, path, params)
            item.update(status=status, detail=detail, latencyMs=round(ms, 1), checkedAt=datetime.now(timezone.utc).isoformat(timespec="seconds"))
            with _lock:
                last[key] = {k: item[k] for k in ("status", "detail", "latencyMs", "checkedAt")}
        elif key in last:
            item.update(last[key])
        else:
            item["status"] = "NOT_VERIFIED"
            item["detail"] = "Configuré, connexion non vérifiée."
        items.append(item)
    app.state.integrations_last = last
    allow = [a for a in os.getenv("AGENT_SEND_ALLOWLIST", "").split(",") if a.strip()]
    drive_enabled = real and os.getenv("AGENT_DRIVE_PROVIDER", DEFAULTS["AGENT_DRIVE_PROVIDER"]).strip().lower() == "gdrive"
    folder = drive_folder_state(probe=probe and drive_enabled and credentials == "present")
    return {
        "realTools": real,
        "account": shared_oauth().status(),
        "driveFolder": folder,
        "items": items,
        "restrictions": {
            "sendAllowlist": bool(allow), "sendAllowlistSize": len(allow),
            "senderConfigured": bool(os.getenv("AGENT_MAIL_SENDER", "").strip()),
            "driveFolderRestricted": bool(folder["configured"]),
            "humanApprovalForWrites": True,
            "phishingGuard": os.getenv("AGENT_PHISHING_GUARD", "on").strip().lower() != "off",
        },
    }


@router.get("/integrations")
def integrations(request: Request, probe: bool = False) -> dict:
    return integrations_state(request.app, probe=probe)


# -- connexion du compte Google depuis l'interface (le backend n'appelle ces routes que pour un ADMIN) ---------------------
Actor = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._@+-]+$")


class GoogleAuthorizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = Actor
    origin: str = Field(min_length=8, max_length=200)


class GoogleCallbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = Actor
    state: str = Field(min_length=16, max_length=200)
    code: str | None = Field(default=None, max_length=2048)
    error: str | None = Field(default=None, max_length=200)


def drive_folder_state(probe: bool = False) -> dict[str, Any]:
    """Dossier Drive autorisé : configuré (et par qui : admin | env), accessible avec le compte connecté (si ``probe``).

    Aucun contenu de fichier ; le nom du dossier est une donnée externe (affichée comme texte par l'interface)."""
    from ..integrations.drive import DriveClient, configured_folder

    out: dict[str, Any] = {"configured": False, "source": "none", "folderId": None, "name": None, "accessible": None, "reason": None}
    try:
        folder, source = configured_folder()
    except GoogleAPIError as exc:
        return {**out, "configured": True, "source": "admin", "accessible": False, "reason": str(exc)[:200]}
    out.update(configured=bool(folder), source=source, folderId=folder)
    if not folder or not probe:
        return out
    try:
        status = DriveClient().folder_status()
    except (GoogleAPIError, GoogleAuthError) as exc:
        return {**out, "accessible": False, "reason": str(exc)[:200]}
    except httpx.HTTPError as exc:
        return {**out, "accessible": False, "reason": f"service Google injoignable ({type(exc).__name__})"}
    name = status.get("name")
    return {**out, "accessible": status.get("accessible"), "name": name[:120] if isinstance(name, str) else None,
            "reason": (status.get("reason") or None) and str(status["reason"])[:200]}


class DriveFolderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = Actor
    folderId: str = Field(min_length=10, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")


class GoogleDisconnectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = Actor


def _fail(exc: OAuthError) -> HTTPException:
    log.warning("connexion Google : %s", exc)  # messages sans secret
    return HTTPException(status_code=exc.status, detail=str(exc))


def _reset_probes(request: Request) -> None:
    with _lock:
        request.app.state.integrations_last = {}  # le compte a changé : les anciens résultats de vérification ne valent plus


@router.post("/integrations/google/authorize")
def google_authorize(body: GoogleAuthorizeRequest) -> dict:
    try:
        return {"authorizationUrl": shared_oauth().start(body.actor, body.origin)}
    except OAuthError as exc:
        raise _fail(exc) from exc


@router.post("/integrations/google/callback")
def google_callback(body: GoogleCallbackRequest, request: Request) -> dict:
    try:
        account = shared_oauth().finish(body.actor, body.state, body.code, body.error)
    except OAuthError as exc:
        raise _fail(exc) from exc
    _reset_probes(request)
    log.info("compte Google connecté depuis l'interface par %s", body.actor)
    return {"account": account}


@router.post("/integrations/google/disconnect")
def google_disconnect(body: GoogleDisconnectRequest, request: Request) -> dict:
    try:
        account = shared_oauth().disconnect(body.actor)
    except OAuthError as exc:
        raise _fail(exc) from exc
    _reset_probes(request)
    log.info("compte Google déconnecté depuis l'interface par %s", body.actor)
    return {"account": account}


@router.post("/integrations/google/drive-folder")
def google_drive_folder(body: DriveFolderRequest) -> dict:
    """Choix du dossier Drive autorisé par un administrateur : enregistré SEULEMENT s'il est accessible (dossier, hors corbeille)
    avec le compte Google connecté. Ne lève jamais la restriction : un identifiant est obligatoire."""
    from ..integrations.drive import DriveClient, save_folder

    try:
        status = DriveClient(folder_id=body.folderId).folder_status()
    except (GoogleAPIError, GoogleAuthError) as exc:
        raise HTTPException(status_code=422, detail=f"dossier non vérifiable : {str(exc)[:200]}") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"service Google injoignable ({type(exc).__name__})") from exc
    if not status.get("accessible"):
        raise HTTPException(status_code=422, detail=f"dossier refusé : {status.get('reason') or 'inaccessible'}")
    try:
        save_folder(body.folderId, body.actor, status.get("name"))
    except OSError as exc:
        raise HTTPException(status_code=503, detail="enregistrement du dossier impossible") from exc
    log.info("dossier Drive autorisé modifié par %s", body.actor)
    return {"driveFolder": drive_folder_state(probe=False) | {"accessible": True, "name": (status.get("name") or "")[:120] or None}}
