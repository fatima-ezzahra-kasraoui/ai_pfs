"""Diagnostic des intégrations Google (Gmail, Drive, Agenda) SANS AUCUN SECRET.

    docker compose -p agentshield <fichiers> exec ai-service python -m app.integrations.diagnose

Affiche : présence du fichier d'identifiants (jamais son contenu), périmètres OAuth enregistrés ET réellement accordés au jeton
(``tokeninfo``), configuration des fournisseurs, restriction de dossier Drive, puis un appel de LECTURE minimal par service avec
la cause précise d'un refus (raison énumérée de Google : API désactivée, scope manquant, jeton révoqué...). N'écrit rien, ne
modifie rien, n'affiche ni jeton, ni secret client, ni contenu d'e-mail.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from .google_api import GoogleAPI, GoogleAPIError
from .google_auth import DEFAULT_TOKEN_FILE, GoogleAuthError, shared_credentials

NEEDED = {
    "Gmail": ("gmail.readonly",),
    "Drive": ("drive.readonly", "drive"),
    "Agenda": ("calendar.events", "calendar", "calendar.readonly", "calendar.events.readonly"),
}


def _short(scopes) -> list[str]:
    if isinstance(scopes, str):
        scopes = scopes.split()
    return sorted({str(s).rsplit("/", 1)[-1] for s in scopes or [] if isinstance(s, str)})


def _line(label: str, value: object) -> None:
    print(f"{label:<34} {value}")


def main() -> int:
    print("== AgentShield : diagnostic des intégrations Google (aucun secret affiché) ==")
    path = Path(os.getenv("GOOGLE_TOKEN_FILE", DEFAULT_TOKEN_FILE))
    _line("AGENT_REAL_TOOLS", os.getenv("AGENT_REAL_TOOLS", "(non défini)"))
    for env in ("AGENT_MAIL_PROVIDER", "AGENT_DRIVE_PROVIDER", "AGENT_CALENDAR_PROVIDER"):
        _line(env, os.getenv(env, "(non défini)"))
    _line("Dossier Drive restreint", "oui" if os.getenv("AGENT_DRIVE_FOLDER_ID", "").strip() else "non (tout le Drive lisible)")
    allow = [a for a in os.getenv("AGENT_SEND_ALLOWLIST", "").split(",") if a.strip()]
    _line("Liste d'envoi (AGENT_SEND_ALLOWLIST)", f"{len(allow)} entrée(s)" if allow else "vide (toute adresse, après approbation)")
    from .google_oauth import shared_oauth

    account = shared_oauth().status()
    _line("Compte connecté depuis l'interface", "oui (prioritaire sur le fichier)" if account["source"] == "ui" else "non")
    if account.get("error"):
        _line("Jeton enregistré", f"ERREUR : {account['error']}")
    _line("Connexion depuis l'interface", "possible" if account["connectable"] else f"indisponible : {account['reason']}")
    _line("Fichier d'identifiants", "présent" if path.is_file() else f"ABSENT ({path})")
    recorded: list[str] = []
    if path.is_file():
        try:
            info = json.loads(path.read_bytes())
            recorded = _short(info.get("scopes"))
            _line("refresh_token", "présent" if info.get("refresh_token") else "ABSENT : relancer scripts/google_oauth_setup.py")
        except (OSError, ValueError):
            _line("Fichier d'identifiants", "ILLISIBLE (JSON invalide)")
    _line("Scopes enregistrés", ", ".join(recorded) or "(aucun)")
    granted: list[str] = []
    try:
        token = shared_credentials().access_token()
        with httpx.Client(timeout=10, trust_env=False) as client:
            r = client.post("https://oauth2.googleapis.com/tokeninfo", data={"access_token": token})
        del token
        if r.status_code == 200:
            granted = _short(r.json().get("scope", ""))
            _line("Scopes accordés au jeton", ", ".join(granted) or "(aucun)")
        else:
            _line("Scopes accordés au jeton", f"tokeninfo HTTP {r.status_code} (jeton invalide ou révoqué)")
    except (GoogleAuthError, httpx.HTTPError, ValueError) as exc:
        _line("Jeton d'accès", f"ÉCHEC : {exc if isinstance(exc, GoogleAuthError) else type(exc).__name__}")
    scopes = set(granted or recorded)
    for service, needed in NEEDED.items():
        ok = any(s in scopes for s in needed)
        _line(f"Scope {service}", "OK" if ok else f"MANQUANT (attendu : {needed[0]})")
    now = datetime.now(timezone.utc)
    probes = {
        "Gmail (non lus)": ("https://gmail.googleapis.com/gmail/v1/users/me/", "messages", {"maxResults": 5, "labelIds": "INBOX", "q": "is:unread"}, "messages"),
        "Drive (dernier fichier)": ("https://www.googleapis.com/", "drive/v3/files", {
            "q": " and ".join(["trashed = false", "mimeType != 'application/vnd.google-apps.folder'"]
                              + ([f"'{os.environ['AGENT_DRIVE_FOLDER_ID'].strip()}' in parents"] if os.getenv("AGENT_DRIVE_FOLDER_ID", "").strip() else [])),
            "pageSize": 1, "orderBy": "modifiedTime desc", "fields": "files(name,mimeType,modifiedTime)"}, "files"),
        "Agenda (7 prochains jours)": ("https://www.googleapis.com/calendar/v3/", "calendars/primary/events", {
            "timeMin": now.isoformat(), "timeMax": (now + timedelta(days=7)).isoformat(), "singleEvents": "true", "maxResults": 10}, "items"),
    }
    for label, (base, endpoint, params, key) in probes.items():
        try:
            data = GoogleAPI(base, shared_credentials(), timeout=10).get_json(endpoint, params=params)
            items = data.get(key) or []
            extra = ""
            if key == "files" and items:
                f = items[0]
                extra = f" ; plus récent : {str(f.get('name'))[:60]} ({f.get('mimeType')}, {str(f.get('modifiedTime'))[:10]})"
            _line(label, f"OK ({len(items)} élément(s)){extra}")
        except (GoogleAPIError, GoogleAuthError) as exc:
            _line(label, f"ÉCHEC : {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
