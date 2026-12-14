"""Connexion du compte Google de l'agent DEPUIS L'INTERFACE (Paramètres > Intégrations), en complément de ``token.json``.

Flux OAuth 2.0 « authorization code » avec PKCE (S256) et ``state`` :

1. ``start(actor, origin)`` : un administrateur demande la connexion. ``state`` (aléatoire, usage unique, 10 min, lié à
   l'administrateur) et le ``code_verifier`` restent en mémoire du service IA ; seule l'URL Google est renvoyée.
2. Google redirige le navigateur vers ``{origin}/integrations/google/callback`` (page de l'application, origine en liste
   blanche ``GOOGLE_OAUTH_ALLOWED_ORIGINS``) ; la page renvoie ``code`` + ``state`` au backend (session + CSRF, rôle ADMIN).
3. ``finish(actor, state, code)`` : échange du code (avec le ``code_verifier``), contrôle des périmètres accordés (jamais plus
   que les sept périmètres minimaux), lecture de l'adresse du compte (Gmail ``users/me/profile``, sans périmètre supplémentaire),
   puis enregistrement CHIFFRÉ (AES-256-GCM, clé ``GOOGLE_TOKEN_ENCRYPTION_KEY``) dans ``GOOGLE_OAUTH_STORE``.

Le refresh token n'est jamais journalisé, jamais renvoyé à l'API, jamais transmis au LLM. Sans jeton connecté depuis
l'interface, ``token.json`` (scripts/google_oauth_setup.py) reste utilisé comme avant.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx

from . import google_auth
from .google_auth import DEFAULT_TOKEN_FILE, GOOGLE_TOKEN_URI, MAX_FILE_BYTES

AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth"
REVOKE_URI = "https://oauth2.googleapis.com/revoke"
PROFILE_URI = "https://gmail.googleapis.com/gmail/v1/users/me/profile"
DEFAULT_STORE = "/var/lib/agentshield/google/oauth-token.enc"
CALLBACK_PATH = "/integrations/google/callback"
DEFAULT_ORIGINS = "http://localhost:3000,http://localhost:5173"
PENDING_TTL_S = 600
MAX_PENDING = 8
_MAGIC = b"ASG1"
_AAD = b"agentshield/google-oauth/v1"

# Périmètres minimaux existants (identiques à scripts/google_oauth_setup.py, sans l'option --drive-share). Ne pas élargir.
SCOPES: dict[str, str] = {
    "calendar.events": "https://www.googleapis.com/auth/calendar.events",
    "drive.file": "https://www.googleapis.com/auth/drive.file",
    "drive.readonly": "https://www.googleapis.com/auth/drive.readonly",
    "gmail.compose": "https://www.googleapis.com/auth/gmail.compose",
    "gmail.modify": "https://www.googleapis.com/auth/gmail.modify",
    "gmail.readonly": "https://www.googleapis.com/auth/gmail.readonly",
    "gmail.send": "https://www.googleapis.com/auth/gmail.send",
}
ALLOWED_SCOPES = frozenset(SCOPES.values())


class OAuthError(Exception):
    """Erreur de connexion Google. Le message est sûr (aucun secret) et peut être montré à l'administrateur."""

    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# -- stockage chiffré ---------------------------------------------------------------------------------------------
def store_path() -> Path:
    return Path(os.getenv("GOOGLE_OAUTH_STORE", DEFAULT_STORE))


def _key() -> bytes:
    raw = os.getenv("GOOGLE_TOKEN_ENCRYPTION_KEY", "").strip()
    if not raw:
        raise OAuthError("clé de chiffrement absente (GOOGLE_TOKEN_ENCRYPTION_KEY)", 503)
    try:
        key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (binascii.Error, ValueError) as exc:
        raise OAuthError("clé de chiffrement invalide (base64 de 32 octets attendu)", 503) from exc
    if len(key) != 32:
        raise OAuthError("clé de chiffrement invalide (base64 de 32 octets attendu)", 503)
    return key


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:  # image construite avant l'ajout de la dépendance
        raise OAuthError("module « cryptography » absent : reconstruire l'image ai-service", 503) from exc
    return AESGCM(_key())


class TokenStore:
    """Jeton connecté depuis l'interface, chiffré au repos (AES-256-GCM, nonce aléatoire, données associées fixes)."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path else store_path()

    def exists(self) -> bool:
        return self.path.is_file()

    def load(self) -> dict | None:
        if not self.path.is_file():
            return None
        raw = self.path.read_bytes()
        if len(raw) > MAX_FILE_BYTES * 2 or not raw.startswith(_MAGIC) or len(raw) < len(_MAGIC) + 12 + 16:
            raise OAuthError("jeton Google enregistré illisible", 503)
        nonce, data = raw[len(_MAGIC):len(_MAGIC) + 12], raw[len(_MAGIC) + 12:]
        try:
            plain = _aesgcm().decrypt(nonce, data, _AAD)
        except OAuthError:
            raise
        except Exception as exc:  # InvalidTag : mauvaise clé ou fichier altéré
            raise OAuthError("jeton Google enregistré indéchiffrable (clé GOOGLE_TOKEN_ENCRYPTION_KEY modifiée ?)", 503) from exc
        info = json.loads(plain)
        if not isinstance(info, dict):
            raise OAuthError("jeton Google enregistré invalide", 503)
        return info

    def save(self, info: dict) -> None:
        aes = _aesgcm()
        nonce = os.urandom(12)
        blob = _MAGIC + nonce + aes.encrypt(nonce, json.dumps(info).encode("utf-8"), _AAD)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".oauth-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def delete(self) -> None:
        self.path.unlink(missing_ok=True)

    # -- déconnexion explicite ------------------------------------------------------------------------------------
    # Après « Déconnecter », un marqueur interdit tout repli silencieux vers token.json ou l'ancien jeton court :
    # seul un nouveau consentement depuis l'interface (``finish``) le retire.
    @property
    def tombstone(self) -> Path:
        return self.path.with_name(self.path.name + ".disconnected")

    def disconnected(self) -> bool:
        return self.tombstone.is_file()

    def disconnected_info(self) -> dict:
        try:
            info = json.loads(self.tombstone.read_text(encoding="utf-8"))
            return info if isinstance(info, dict) else {}
        except (OSError, ValueError):
            return {}

    def mark_disconnected(self, actor: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".oauth-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"disconnected_at": _now_iso(), "disconnected_by": actor[:120]}, f)
            os.replace(tmp, self.tombstone)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def clear_disconnected(self) -> None:
        self.tombstone.unlink(missing_ok=True)


# -- configuration du client OAuth --------------------------------------------------------------------------------
def client_config() -> tuple[str, str] | None:
    """(client_id, client_secret) : variables d'environnement, sinon fichier client JSON, sinon le client de ``token.json``."""
    cid, secret = os.getenv("GOOGLE_OAUTH_CLIENT_ID", "").strip(), os.getenv("GOOGLE_OAUTH_CLIENT_SECRET", "").strip()
    if cid and secret:
        return cid, secret
    candidates = [os.getenv("GOOGLE_OAUTH_CLIENT_FILE", "").strip(), os.getenv("GOOGLE_TOKEN_FILE", DEFAULT_TOKEN_FILE)]
    for name in filter(None, candidates):
        path = Path(name)
        try:
            if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            info = json.loads(path.read_bytes())
        except (OSError, ValueError):
            continue
        if isinstance(info, dict):
            info = info.get("web") or info.get("installed") or info
            if isinstance(info, dict) and info.get("client_id") and info.get("client_secret"):
                return str(info["client_id"]), str(info["client_secret"])
    return None


def allowed_origins() -> list[str]:
    return [o.strip().rstrip("/") for o in os.getenv("GOOGLE_OAUTH_ALLOWED_ORIGINS", DEFAULT_ORIGINS).split(",") if o.strip()]


def redirect_uri_for(origin: str) -> str:
    origin = (origin or "").strip().rstrip("/")
    if origin not in allowed_origins():
        raise OAuthError("origine de l'application non autorisée (GOOGLE_OAUTH_ALLOWED_ORIGINS)", 422)
    return origin + CALLBACK_PATH


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)[:96]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _short(scopes: list[str] | set[str]) -> list[str]:
    return sorted(s.rsplit("/", 1)[-1] for s in scopes)


# -- flux ---------------------------------------------------------------------------------------------------------
@dataclass
class _Pending:
    actor: str
    verifier: str
    redirect_uri: str
    created: float


class GoogleOAuth:
    """État des demandes en cours (mémoire du processus) et opérations de connexion / déconnexion."""

    def __init__(self, store: TokenStore | None = None, transport: httpx.BaseTransport | None = None, clock=time.time) -> None:
        self._store = store
        self._transport = transport
        self._clock = clock
        self._lock = threading.Lock()
        self._pending: dict[str, _Pending] = {}

    @property
    def store(self) -> TokenStore:
        return self._store or TokenStore()

    def _http(self) -> httpx.Client:
        return httpx.Client(timeout=10, trust_env=False, follow_redirects=False, transport=self._transport)

    def readiness(self) -> tuple[bool, str | None]:
        """(connexion possible, raison sinon) : sans appel réseau."""
        try:
            _aesgcm()
        except OAuthError as exc:
            return False, str(exc)
        if client_config() is None:
            return False, "client OAuth Google non configuré (GOOGLE_OAUTH_CLIENT_ID / GOOGLE_OAUTH_CLIENT_SECRET)"
        return True, None

    def start(self, actor: str, origin: str) -> str:
        ready, reason = self.readiness()
        if not ready:
            raise OAuthError(reason or "connexion indisponible", 503)
        client_id, _ = client_config()  # type: ignore[misc]
        redirect_uri = redirect_uri_for(origin)
        state = secrets.token_urlsafe(32)
        verifier, challenge = _pkce()
        now = self._clock()
        with self._lock:
            self._pending = {k: v for k, v in self._pending.items() if now - v.created < PENDING_TTL_S}
            while len(self._pending) >= MAX_PENDING:
                self._pending.pop(next(iter(self._pending)))
            self._pending[state] = _Pending(actor, verifier, redirect_uri, now)
        query = {
            "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": " ".join(SCOPES.values()),
            "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
            "access_type": "offline", "prompt": "consent select_account", "include_granted_scopes": "false",
        }
        return f"{AUTH_URI}?{urlencode(query)}"

    def _take(self, actor: str, state: str) -> _Pending:
        with self._lock:
            pending = self._pending.pop(state or "", None)  # usage unique, même en cas d'échec
        if pending is None or self._clock() - pending.created >= PENDING_TTL_S:
            raise OAuthError("demande de connexion inconnue ou expirée : recommencer depuis Paramètres > Intégrations", 422)
        if not secrets.compare_digest(pending.actor, actor):
            raise OAuthError("la connexion doit être terminée par l'administrateur qui l'a demandée", 422)
        return pending

    def finish(self, actor: str, state: str, code: str | None, error: str | None = None) -> dict[str, Any]:
        pending = self._take(actor, state)
        if error or not code:
            raise OAuthError("connexion refusée ou annulée dans Google" if error == "access_denied" else "Google n'a pas renvoyé de code d'autorisation", 422)
        client = client_config()
        if client is None:
            raise OAuthError("client OAuth Google non configuré", 503)
        client_id, client_secret = client
        data = {"code": code, "client_id": client_id, "client_secret": client_secret, "redirect_uri": pending.redirect_uri,
                "grant_type": "authorization_code", "code_verifier": pending.verifier}
        try:
            with self._http() as http:
                response = http.post(GOOGLE_TOKEN_URI, data=data)
        except httpx.HTTPError as exc:
            raise OAuthError(f"Google injoignable ({type(exc).__name__})", 503) from exc
        if response.status_code != 200:
            raise OAuthError(f"échange du code refusé par Google (HTTP {response.status_code})", 422)
        body = response.json()
        refresh, access = body.get("refresh_token"), body.get("access_token")
        if not isinstance(refresh, str) or not refresh or not isinstance(access, str) or not access:
            raise OAuthError("Google n'a pas fourni de refresh token : retirer l'accès de l'application dans le compte Google puis recommencer", 422)
        granted = set(str(body.get("scope") or "").split()) or set(SCOPES.values())
        extra = granted - ALLOWED_SCOPES
        if extra:  # ne doit pas arriver (include_granted_scopes=false) : on refuse plutôt que d'élargir les droits
            self._revoke(refresh)
            raise OAuthError(f"périmètres non autorisés accordés ({', '.join(_short(extra))}) : connexion refusée", 422)
        email = self._profile_email(access) if SCOPES["gmail.readonly"] in granted or SCOPES["gmail.modify"] in granted else None
        expires_in = body.get("expires_in")
        expiry = datetime.fromtimestamp(self._clock() + float(expires_in), timezone.utc).isoformat() if isinstance(expires_in, (int, float)) else None
        info = {
            "client_id": client_id, "client_secret": client_secret, "refresh_token": refresh, "token_uri": GOOGLE_TOKEN_URI,
            "token": access, "expiry": expiry, "scopes": sorted(granted),
            "account_email": email, "connected_at": _now_iso(), "connected_by": actor,
        }
        previous = self._safe_load()
        self.store.save(info)
        self.store.clear_disconnected()
        google_auth.reset_shared_credentials()
        if previous and previous.get("refresh_token") and previous.get("refresh_token") != refresh:
            self._revoke(str(previous["refresh_token"]))  # ancien compte connecté depuis l'interface : accès retiré
        return self.status()

    def disconnect(self, actor: str) -> dict[str, Any]:
        """Révoque et supprime le compte connecté, puis pose le marqueur de déconnexion : l'agent n'utilise plus AUCUN compte
        Google (ni token.json, ni l'ancien jeton court, même en mode laboratoire) jusqu'à une nouvelle connexion explicite."""
        info = self._safe_load()
        lab_active = google_auth.lab_fallback_enabled() and not self.store.disconnected() and (
            google_auth.file_credentials_state()[0] != "missing" or Path(google_auth.LEGACY_TOKEN_FILE).is_file())
        if info is None and not self.store.exists() and not lab_active:
            raise OAuthError("aucun compte Google connecté", 409)
        if info and info.get("refresh_token"):
            self._revoke(str(info["refresh_token"]))
        self.store.delete()
        self.store.mark_disconnected(actor)
        google_auth.reset_shared_credentials()
        return self.status()

    def _safe_load(self) -> dict | None:
        try:
            return self.store.load()
        except (OAuthError, ValueError):
            return None

    def _revoke(self, token: str) -> bool:
        """Révocation côté Google, au mieux : l'échec n'empêche pas la suppression locale."""
        try:
            with self._http() as http:
                return http.post(REVOKE_URI, data={"token": token}).status_code == 200
        except httpx.HTTPError:
            return False

    def _profile_email(self, access_token: str) -> str | None:
        try:
            with self._http() as http:
                response = http.get(PROFILE_URI, headers={"Authorization": f"Bearer {access_token}"})
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        email = response.json().get("emailAddress")
        return email if isinstance(email, str) and 3 <= len(email) <= 254 and "@" in email else None

    def status(self) -> dict[str, Any]:
        """Compte utilisé par l'agent, sans aucun secret : source, adresse, date et auteur de la connexion."""
        ready, reason = self.readiness()
        account: dict[str, Any] = {"source": "none", "email": None, "connectedAt": None, "connectedBy": None,
                                   "scopes": [], "connectable": ready, "reason": reason, "error": None,
                                   "labFallback": google_auth.lab_fallback_enabled()}
        if self.store.exists():
            try:
                info = self.store.load() or {}
            except OAuthError as exc:
                account.update(source="ui", error=str(exc))
                return account
            account.update(source="ui", email=info.get("account_email"), connectedAt=info.get("connected_at"),
                           connectedBy=info.get("connected_by"), scopes=_short(info.get("scopes") or []))
            return account
        if self.store.disconnected():
            # déconnexion explicite : aucun repli, même si token.json est encore monté
            gone = self.store.disconnected_info()
            account.update(source="disconnected", disconnectedAt=gone.get("disconnected_at"), disconnectedBy=gone.get("disconnected_by"))
            return account
        if not google_auth.lab_fallback_enabled():
            return account  # identifiants de laboratoire ignorés hors mode explicitement configuré
        file_state, scopes = google_auth.file_credentials_state()
        if file_state == "present":
            account.update(source="file", scopes=scopes)
        elif file_state == "invalid":
            account.update(source="file", error="fichier d'identifiants Google invalide")
        elif Path(google_auth.LEGACY_TOKEN_FILE).is_file():
            account.update(source="legacy")
        return account


_shared: GoogleOAuth | None = None
_shared_lock = threading.Lock()


def shared_oauth() -> GoogleOAuth:
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = GoogleOAuth()
        return _shared
