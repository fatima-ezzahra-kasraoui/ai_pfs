"""Appels REST Google bornés : jeton OAuth, pas de redirection, taille de réponse limitée, un seul nouvel essai après 401."""
from __future__ import annotations

import json
from typing import Any

import httpx

from .google_auth import GoogleAuthError, GoogleCredentials, shared_credentials

MAX_RESPONSE_BYTES = 4_000_000


class GoogleAPIError(Exception):
    """Erreur d'appel Google. Le message est destiné au modèle : jamais de jeton ni de contenu de réponse brut."""


# Raisons d'erreur Google (énumérations publiques, jamais de secret) -> cause et correction. Avant, tout 401/403 était résumé en
# « vérifier les scopes » : une API non activée dans le projet Google Cloud ou un jeton sans le bon périmètre étaient confondus.
GOOGLE_REASONS = {
    "ACCESS_TOKEN_SCOPE_INSUFFICIENT": "le jeton OAuth n'a pas le périmètre (scope) requis : relancer scripts/google_oauth_setup.py pour accorder ce service",
    "insufficientPermissions": "le jeton OAuth n'a pas le périmètre (scope) requis : relancer scripts/google_oauth_setup.py pour accorder ce service",
    "SERVICE_DISABLED": "l'API Google correspondante n'est pas activée dans le projet Google Cloud (console > API et services > Activer)",
    "accessNotConfigured": "l'API Google correspondante n'est pas activée dans le projet Google Cloud (console > API et services > Activer)",
    "forbidden": "le compte Google n'a pas accès à cette ressource (partage ou propriétaire)",
    "domainPolicy": "une règle de l'administrateur Google Workspace interdit cet accès",
    "authError": "jeton OAuth invalide ou révoqué : relancer scripts/google_oauth_setup.py",
    "UNAUTHENTICATED": "jeton OAuth invalide ou révoqué : relancer scripts/google_oauth_setup.py",
    "rateLimitExceeded": "quota Google dépassé : réessayer plus tard",
    "userRateLimitExceeded": "quota Google dépassé : réessayer plus tard",
}


def google_error_hint(body: bytes) -> str:
    """Cause d'un refus Google d'après les seules raisons ÉNUMÉRÉES de la réponse (``error.errors[].reason``,
    ``error.details[].reason``, ``error.status``) ; le message libre de Google n'est jamais recopié."""
    reasons: list[str] = []
    try:
        err = json.loads(body or b"{}").get("error")
    except (ValueError, AttributeError):
        err = None
    if isinstance(err, dict):
        reasons += [str(e.get("reason")) for e in err.get("errors") or [] if isinstance(e, dict) and e.get("reason")]
        reasons += [str(d.get("reason")) for d in err.get("details") or [] if isinstance(d, dict) and d.get("reason")]
        if err.get("status"):
            reasons.append(str(err["status"]))
    for reason in reasons:
        if reason in GOOGLE_REASONS:
            return f"{GOOGLE_REASONS[reason]} [{reason}]"
    known = next((r for r in reasons if r.replace("_", "").isalnum() and len(r) <= 60), None)
    return f"vérifier les autorisations (scopes) du jeton et l'activation de l'API{f' [{known}]' if known else ''}"


class GoogleAPI:
    def __init__(self, base_url: str, credentials: GoogleCredentials | None = None, transport: httpx.BaseTransport | None = None, timeout: float = 15) -> None:
        self.base_url = base_url
        self._credentials = credentials
        self.transport = transport
        self.timeout = timeout

    @property
    def credentials(self) -> GoogleCredentials:
        """Identifiants partagés relus à chaque appel : une (dé)connexion depuis l'interface s'applique sans redémarrage."""
        return self._credentials or shared_credentials()

    @credentials.setter
    def credentials(self, value: GoogleCredentials | None) -> None:
        self._credentials = value

    def request(self, method: str, path: str, *, params: dict[str, Any] | None = None, json_body: Any = None,
                content: bytes | None = None, headers: dict[str, str] | None = None, max_bytes: int = MAX_RESPONSE_BYTES) -> httpx.Response:
        for attempt in range(2):
            try:
                token = self.credentials.access_token()
            except GoogleAuthError as exc:
                raise GoogleAPIError(str(exc)) from exc
            h = {"Authorization": "Bearer " + token, **(headers or {})}
            try:
                with httpx.Client(base_url=self.base_url, timeout=self.timeout, trust_env=False, follow_redirects=False, transport=self.transport) as client:
                    with client.stream(method, path, params=params, json=json_body, content=content, headers=h) as response:
                        data = bytearray()
                        for chunk in response.iter_bytes():
                            data.extend(chunk)
                            if len(data) > max_bytes:
                                raise GoogleAPIError("réponse Google trop volumineuse")
                        status = response.status_code
                        resp_headers = response.headers
            except httpx.HTTPError as exc:
                raise GoogleAPIError(f"service Google injoignable ({type(exc).__name__})") from exc
            if status == 401 and attempt == 0:
                self.credentials.invalidate()
                continue
            if status == 404:
                raise GoogleAPIError("ressource Google introuvable")
            if status in (401, 403):
                raise GoogleAPIError(f"accès Google refusé (HTTP {status}) : {google_error_hint(bytes(data))}")
            if status >= 400:
                raise GoogleAPIError(f"erreur du service Google (HTTP {status})")
            # iter_bytes() a DÉJÀ décompressé le corps : sans Content-Encoding (et avec une longueur juste), sinon httpx tente de le
            # décompresser une seconde fois (zlib « incorrect header check » sur toute réponse gzip de Google).
            kept = {k: v for k, v in resp_headers.items() if k.lower() not in {"content-encoding", "content-length", "transfer-encoding"}}
            return httpx.Response(status, headers=kept, content=bytes(data))
        raise GoogleAPIError("accès Google refusé (HTTP 401)")

    def get_json(self, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self.request("GET", path, **kwargs)
        try:
            data = json.loads(response.content)
        except ValueError as exc:
            raise GoogleAPIError("réponse Google illisible") from exc
        if not isinstance(data, dict):
            raise GoogleAPIError("réponse Google inattendue")
        return data
