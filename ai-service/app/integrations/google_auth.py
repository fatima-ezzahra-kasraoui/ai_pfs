"""Identifiants OAuth Google de l'agent réel (Gmail + Drive), avec renouvellement automatique du jeton d'accès.

Le fichier ``token.json`` est produit UNE fois par ``scripts/google_oauth_setup.py`` (consentement dans le navigateur) puis monté
en lecture seule dans le conteneur (``/run/agentshield/google/token.json`` par défaut, variable ``GOOGLE_TOKEN_FILE``). Il
contient ``client_id``, ``client_secret``, ``refresh_token`` et ``token_uri`` (format ``google.oauth2.credentials.Credentials.to_json``).

* Le jeton d'accès est renouvelé en mémoire avant expiration : le fichier monté n'est jamais réécrit.
* Aucun jeton n'est journalisé ni transmis au LLM ; les erreurs ne citent que leur type.
* Priorité : un compte connecté depuis l'interface (jeton chiffré, ``google_oauth.TokenStore``) passe AVANT tout le reste.
* Identifiants de laboratoire (``token.json`` puis l'ancien jeton court ``/run/agentshield/gmail-token``) : utilisés UNIQUEMENT si
  ``GOOGLE_LAB_TOKEN_FALLBACK=true`` (ou passés explicitement au constructeur, scripts et tests), et JAMAIS après une déconnexion
  explicite depuis l'interface (marqueur ``<GOOGLE_OAUTH_STORE>.disconnected``) : se déconnecter ne réactive pas un ancien compte.
* Les identifiants sont relus dès que le jeton enregistré ou le marqueur change (connexion, changement de compte, déconnexion),
  sans redémarrage, y compris dans un autre processus.
* ``account()`` : empreinte du compte utilisé (jamais de secret) ; les approbations réelles y sont liées.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

DEFAULT_TOKEN_FILE = "/run/agentshield/google/token.json"
LEGACY_TOKEN_FILE = "/run/agentshield/gmail-token"
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
REFRESH_MARGIN_S = 120
MAX_FILE_BYTES = 16_384


LAB_FALLBACK_ENV = "GOOGLE_LAB_TOKEN_FALLBACK"
NOT_CONNECTED = "aucun compte Google connecté : connecter un compte depuis Paramètres > Intégrations"
DISCONNECTED = "compte Google déconnecté depuis l'interface : reconnecter un compte depuis Paramètres > Intégrations"


def lab_fallback_enabled() -> bool:
    """Mode laboratoire explicitement configuré : token.json / ancien jeton court autorisés en repli."""
    return os.getenv(LAB_FALLBACK_ENV, "false").strip().lower() in {"1", "true", "yes", "on"}


class GoogleAuthError(Exception):
    """Identifiants Google absents, illisibles ou refusés. Le message ne contient jamais de secret."""


@dataclass
class _Token:
    value: str
    expires_at: float  # horodatage (time.time) ; 0 : inconnu


class GoogleCredentials:
    """Fournit un jeton d'accès valide. ``transport`` : transport httpx injecté (tests)."""

    def __init__(self, token_file: str | os.PathLike[str] | None = None, legacy_file: str | os.PathLike[str] | None = None,
                 transport: httpx.BaseTransport | None = None, clock=time.time, store=None, lab: bool | None = None) -> None:
        # fichiers passés explicitement (scripts, tests) : configuration explicite, comme GOOGLE_LAB_TOKEN_FALLBACK=true
        self._lab = lab if lab is not None else (token_file is not None or legacy_file is not None)
        self.token_file = Path(token_file or os.getenv("GOOGLE_TOKEN_FILE", DEFAULT_TOKEN_FILE))
        self.store = store  # google_oauth.TokenStore ; None : celui de GOOGLE_OAUTH_STORE (seulement s'il existe)
        self.legacy_file = Path(legacy_file or LEGACY_TOKEN_FILE)
        self._transport = transport
        self._clock = clock
        self._lock = threading.Lock()
        self._token: _Token | None = None
        self._info: dict | None = None
        self._source: str | None = None
        self._signature: tuple | None = None

    # -- lecture des fichiers -----------------------------------------------------------------------
    def _store(self):
        from .google_oauth import TokenStore

        return self.store or TokenStore()

    def lab_allowed(self) -> bool:
        return self._lab or lab_fallback_enabled()

    @staticmethod
    def _stat(path: Path) -> tuple | None:
        try:
            st = path.stat()
            return (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            return None

    def _check_fresh(self) -> None:
        """Connexion, changement de compte ou déconnexion (même depuis un autre processus) : on oublie le cache."""
        store = self._store()
        signature = (self._stat(store.path), store.disconnected(), self.lab_allowed())
        if signature != self._signature:
            self._signature = signature
            self._info = None
            self._source = None
            self._token = None

    def _load_info(self) -> dict | None:
        if self._info is not None:
            return self._info
        stored = self._load_store()
        if stored is not None:
            self._info, self._source = stored, "ui"
            return stored
        if self._store().disconnected():
            raise GoogleAuthError(DISCONNECTED)
        if not self.lab_allowed():
            raise GoogleAuthError(NOT_CONNECTED)
        if not self.token_file.is_file():
            return None
        raw = self.token_file.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise GoogleAuthError("fichier d'identifiants Google trop volumineux")
        try:
            info = json.loads(raw)
        except ValueError as exc:
            raise GoogleAuthError("fichier d'identifiants Google illisible (JSON invalide)") from exc
        if not isinstance(info, dict):
            raise GoogleAuthError("fichier d'identifiants Google invalide")
        self._info, self._source = info, "file"
        return info

    def _load_store(self) -> dict | None:
        """Jeton connecté depuis l'interface. Fichier présent mais illisible : échec fermé (pas de repli silencieux vers un autre compte)."""
        from .google_oauth import OAuthError

        store = self._store()
        if not store.exists():
            return None
        try:
            return store.load()
        except (OAuthError, ValueError) as exc:
            raise GoogleAuthError(str(exc) if isinstance(exc, OAuthError) else "jeton Google enregistré invalide") from exc

    def _legacy(self) -> str:
        try:
            value = self.legacy_file.read_text().strip()
        except OSError as exc:
            raise GoogleAuthError("identifiants Google indisponibles : lancer scripts/google_oauth_setup.py") from exc
        if not value or len(value) > 8192:
            raise GoogleAuthError("jeton Google invalide")
        return value

    @staticmethod
    def _expiry(info: dict) -> float:
        expiry = info.get("expiry")
        if not isinstance(expiry, str) or not expiry:
            return 0.0
        from datetime import datetime, timezone

        try:
            dt = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        except ValueError:
            return 0.0
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()

    # -- renouvellement ----------------------------------------------------------------------------
    def _refresh(self, info: dict) -> _Token:
        missing = [k for k in ("client_id", "client_secret", "refresh_token") if not info.get(k)]
        if missing:
            raise GoogleAuthError("identifiants Google incomplets (refresh_token absent) : relancer scripts/google_oauth_setup.py")
        token_uri = info.get("token_uri") or GOOGLE_TOKEN_URI
        if token_uri != GOOGLE_TOKEN_URI:
            raise GoogleAuthError("token_uri inattendu dans le fichier d'identifiants")
        data = {"client_id": info["client_id"], "client_secret": info["client_secret"], "refresh_token": info["refresh_token"], "grant_type": "refresh_token"}
        try:
            with httpx.Client(timeout=10, trust_env=False, follow_redirects=False, transport=self._transport) as client:
                response = client.post(token_uri, data=data)
        except httpx.HTTPError as exc:
            raise GoogleAuthError(f"renouvellement du jeton Google impossible ({type(exc).__name__})") from exc
        if response.status_code != 200:
            raise GoogleAuthError(f"renouvellement du jeton Google refusé (HTTP {response.status_code}) : relancer scripts/google_oauth_setup.py")
        body = response.json()
        value = body.get("access_token")
        if not isinstance(value, str) or not value:
            raise GoogleAuthError("réponse de renouvellement Google invalide")
        expires_in = body.get("expires_in")
        expires_at = self._clock() + float(expires_in) if isinstance(expires_in, (int, float)) else self._clock() + 3000
        return _Token(value, expires_at)

    def account(self) -> dict | None:
        """Compte Google utilisé : ``{"source", "email", "fingerprint"}``, sans secret ; ``None`` si aucun compte utilisable.

        L'empreinte (SHA-256 tronqué) repose sur l'adresse du compte quand elle est connue, sinon sur le refresh token :
        reconnecter le MÊME compte garde l'empreinte, changer de compte la change."""
        with self._lock:
            self._check_fresh()
            try:
                info = self._load_info()
                if info is None:
                    material, source, email = "legacy:" + self._legacy(), "legacy", None
                else:
                    email = info.get("account_email") if isinstance(info.get("account_email"), str) else None
                    material = "email:" + email.strip().lower() if email else "refresh:" + str(info.get("refresh_token") or info.get("client_id") or "")
                    source = self._source or "file"
            except GoogleAuthError:
                return None
        digest = hashlib.sha256(("agentshield-google-account|" + material).encode("utf-8")).hexdigest()[:32]
        return {"source": source, "email": email, "fingerprint": digest}

    def access_token(self) -> str:
        with self._lock:
            self._check_fresh()
            now = self._clock()
            if self._token and (self._token.expires_at == 0 or self._token.expires_at - REFRESH_MARGIN_S > now):
                return self._token.value
            info = self._load_info()
            if info is None:
                return self._legacy()
            if self._token is None and info.get("token") and self._expiry(info) - REFRESH_MARGIN_S > now:
                self._token = _Token(str(info["token"]), self._expiry(info))
                return self._token.value
            self._token = self._refresh(info)
            return self._token.value

    def invalidate(self) -> None:
        """Après un 401 : force un renouvellement au prochain appel."""
        with self._lock:
            self._token = None


_shared: GoogleCredentials | None = None
_shared_lock = threading.Lock()


def shared_credentials() -> GoogleCredentials:
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = GoogleCredentials()
        return _shared


def current_account_fingerprint() -> str | None:
    """Empreinte du compte Google actif (``None`` : aucun). Ne fait aucun appel réseau."""
    account = shared_credentials().account()
    return account["fingerprint"] if account else None


def reset_shared_credentials() -> None:
    """Après connexion ou déconnexion depuis l'interface : les prochains appels relisent les identifiants."""
    global _shared
    with _shared_lock:
        _shared = None


def file_credentials_state() -> tuple[str, list[str]]:
    """``token.json`` : (« present » | « missing » | « invalid », périmètres courts), sans jamais en renvoyer le contenu."""
    path = Path(os.getenv("GOOGLE_TOKEN_FILE", DEFAULT_TOKEN_FILE))
    if not path.is_file():
        return ("missing", [])
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            return ("invalid", [])
        info = json.loads(raw)
    except (OSError, ValueError):
        return ("invalid", [])
    if not isinstance(info, dict) or not info.get("refresh_token"):
        return ("invalid", [])
    return ("present", short_scopes(info.get("scopes")))


def short_scopes(scopes) -> list[str]:
    if isinstance(scopes, str):
        scopes = scopes.split()
    return sorted({str(s).rsplit("/", 1)[-1] for s in scopes or [] if isinstance(s, str)})[:20]
