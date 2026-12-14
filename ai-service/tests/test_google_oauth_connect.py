"""Connexion du compte Google depuis l'interface : PKCE + state, stockage chiffré, token.json seulement en mode laboratoire, aucun secret renvoyé."""
from __future__ import annotations

import base64
import hashlib
import json
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

pytest.importorskip("cryptography")  # installé par l'image (Dockerfile) et la CI

from app.core.config import Settings
from app.guards.content_guard import ContentGuard
from app.guards.input_guard import InputGuard
from app.guards.output_guard import OutputGuard
from app.integrations import google_auth, google_oauth
from app.integrations.google_oauth import SCOPES, GoogleOAuth, OAuthError, TokenStore
from app.main import create_app

KEY = "test-key-not-a-secret"
H = {"X-AI-Service-Key": KEY}
ENC_KEY = base64.urlsafe_b64encode(b"k" * 32).decode()
REFRESH = "REFRESH-ui-connected-secret-value"
FILE_REFRESH = "REFRESH-file-secret-value"
ORIGIN = "http://localhost:3000"


class FakeGoogle:
    def __init__(self, scope: str | None = None, refresh: str | None = REFRESH) -> None:
        self.scope = scope if scope is not None else " ".join(SCOPES.values())
        self.refresh = refresh
        self.token_requests: list[dict] = []
        self.revoked: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith("https://oauth2.googleapis.com/token"):
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.token_requests.append(form)
            if form.get("grant_type") == "refresh_token":
                return httpx.Response(200, json={"access_token": "ACCESS-refreshed", "expires_in": 3600})
            body = {"access_token": "ACCESS-first", "expires_in": 3599, "scope": self.scope, "token_type": "Bearer"}
            if self.refresh:
                body["refresh_token"] = self.refresh
            return httpx.Response(200, json=body)
        if url.startswith("https://oauth2.googleapis.com/revoke"):
            self.revoked.append(parse_qs(request.content.decode())["token"][0])
            return httpx.Response(200)
        if url.startswith("https://gmail.googleapis.com/gmail/v1/users/me/profile"):
            assert request.headers["Authorization"] == "Bearer ACCESS-first"
            return httpx.Response(200, json={"emailAddress": "agent.test@exemple.test"})
        return httpx.Response(404)


@pytest.fixture
def env(tmp_path, monkeypatch):
    token_file = tmp_path / "token.json"
    monkeypatch.setenv("GOOGLE_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("GOOGLE_OAUTH_STORE", str(tmp_path / "store" / "oauth-token.enc"))
    monkeypatch.setenv("GOOGLE_TOKEN_ENCRYPTION_KEY", ENC_KEY)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "cid.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_SECRET", "client-secret-value")
    monkeypatch.delenv("GOOGLE_OAUTH_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setattr(google_auth, "_shared", None)
    return tmp_path


def _write_file_token(path):
    path.write_text(json.dumps({"client_id": "file-cid", "client_secret": "file-secret", "refresh_token": FILE_REFRESH,
                                "token_uri": "https://oauth2.googleapis.com/token",
                                "scopes": ["https://www.googleapis.com/auth/gmail.readonly"]}))


def _connect(oauth: GoogleOAuth, actor: str = "admin") -> dict:
    url = oauth.start(actor, ORIGIN)
    state = parse_qs(urlparse(url).query)["state"][0]
    return oauth.finish(actor, state, "auth-code")


def test_authorization_url_uses_pkce_state_and_only_the_minimal_scopes(env):
    url = GoogleOAuth(transport=httpx.MockTransport(FakeGoogle())).start("admin", ORIGIN)
    q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
    assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert q["code_challenge_method"] == "S256" and len(q["code_challenge"]) == 43 and len(q["state"]) >= 32
    assert q["redirect_uri"] == "http://localhost:3000/integrations/google/callback"
    assert set(q["scope"].split()) == set(SCOPES.values()) and len(SCOPES) == 7
    assert "drive " not in q["scope"] + " " and q["access_type"] == "offline" and q["include_granted_scopes"] == "false"
    assert "client-secret-value" not in url


def test_unknown_origin_is_refused(env):
    with pytest.raises(OAuthError) as exc:
        GoogleOAuth().start("admin", "https://evil.example")
    assert exc.value.status == 422


def test_connection_is_impossible_without_encryption_key(env, monkeypatch):
    monkeypatch.delenv("GOOGLE_TOKEN_ENCRYPTION_KEY")
    oauth = GoogleOAuth()
    assert oauth.readiness()[0] is False and "GOOGLE_TOKEN_ENCRYPTION_KEY" in oauth.readiness()[1]
    with pytest.raises(OAuthError) as exc:
        oauth.start("admin", ORIGIN)
    assert exc.value.status == 503


def test_code_exchange_sends_the_verifier_and_stores_the_token_encrypted(env):
    google = FakeGoogle()
    oauth = GoogleOAuth(transport=httpx.MockTransport(google))
    url = oauth.start("admin", ORIGIN)
    q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
    account = oauth.finish("admin", q["state"], "auth-code")
    sent = google.token_requests[0]
    expected = base64.urlsafe_b64encode(hashlib.sha256(sent["code_verifier"].encode()).digest()).rstrip(b"=").decode()
    assert expected == q["code_challenge"] and sent["redirect_uri"] == q["redirect_uri"] and sent["code"] == "auth-code"
    assert account["source"] == "ui" and account["email"] == "agent.test@exemple.test" and account["connectedBy"] == "admin"
    assert account["scopes"] == sorted(SCOPES) and REFRESH not in json.dumps(account)
    raw = TokenStore().path.read_bytes()
    assert REFRESH.encode() not in raw and b"client-secret-value" not in raw and raw.startswith(b"ASG1")
    assert (TokenStore().path.stat().st_mode & 0o777) == 0o600
    assert TokenStore().load()["refresh_token"] == REFRESH


def test_state_is_single_use_and_bound_to_the_admin_who_started(env):
    oauth = GoogleOAuth(transport=httpx.MockTransport(FakeGoogle()))
    state = parse_qs(urlparse(oauth.start("admin", ORIGIN)).query)["state"][0]
    with pytest.raises(OAuthError) as exc:
        oauth.finish("autre-admin", state, "auth-code")
    assert exc.value.status == 422
    with pytest.raises(OAuthError):  # consommé par la tentative précédente
        oauth.finish("admin", state, "auth-code")
    with pytest.raises(OAuthError):
        oauth.finish("admin", "forged-state-value-123456", "auth-code")
    assert not TokenStore().exists()


def test_state_expires(env):
    now = [1000.0]
    oauth = GoogleOAuth(transport=httpx.MockTransport(FakeGoogle()), clock=lambda: now[0])
    state = parse_qs(urlparse(oauth.start("admin", ORIGIN)).query)["state"][0]
    now[0] += google_oauth.PENDING_TTL_S + 1
    with pytest.raises(OAuthError):
        oauth.finish("admin", state, "auth-code")


def test_wider_scopes_are_refused_and_revoked(env):
    google = FakeGoogle(scope=" ".join(SCOPES.values()) + " https://www.googleapis.com/auth/drive")
    with pytest.raises(OAuthError) as exc:
        _connect(GoogleOAuth(transport=httpx.MockTransport(google)))
    assert "drive" in str(exc.value) and google.revoked == [REFRESH] and not TokenStore().exists()


def test_missing_refresh_token_is_an_error(env):
    with pytest.raises(OAuthError):
        _connect(GoogleOAuth(transport=httpx.MockTransport(FakeGoogle(refresh=None))))


def test_ui_account_has_priority_and_disconnect_never_reactivates_the_lab_file(env, monkeypatch):
    """Test 18 : une déconnexion explicite ne réactive pas silencieusement token.json, même en mode laboratoire."""
    monkeypatch.setenv("GOOGLE_LAB_TOKEN_FALLBACK", "true")
    _write_file_token(env / "token.json")
    google = FakeGoogle()
    oauth = GoogleOAuth(transport=httpx.MockTransport(google))
    assert oauth.status()["source"] == "file"  # mode laboratoire explicitement configuré
    _connect(oauth)
    creds = google_auth.GoogleCredentials(transport=httpx.MockTransport(google))
    assert creds.access_token() == "ACCESS-first"  # jeton encore valide, enregistré avec le refresh token
    assert creds._load_info()["refresh_token"] == REFRESH

    account = oauth.disconnect("admin")
    assert google.revoked == [REFRESH] and not TokenStore().exists() and account["source"] == "disconnected"
    assert account["disconnectedBy"] == "admin"
    with pytest.raises(google_auth.GoogleAuthError, match="déconnecté"):
        creds.access_token()  # même instance : le cache est invalidé, aucun repli
    with pytest.raises(google_auth.GoogleAuthError, match="déconnecté"):
        google_auth.GoogleCredentials(transport=httpx.MockTransport(google)).access_token()
    assert all(r.get("refresh_token") != FILE_REFRESH for r in google.token_requests)
    assert creds.account() is None

    _connect(oauth)  # nouveau consentement explicite : le marqueur est retiré
    assert not TokenStore().disconnected() and oauth.status()["source"] == "ui"
    assert creds.access_token() == "ACCESS-first"


def test_lab_file_is_ignored_unless_explicitly_enabled(env, monkeypatch):
    monkeypatch.delenv("GOOGLE_LAB_TOKEN_FALLBACK", raising=False)
    _write_file_token(env / "token.json")
    google = FakeGoogle()
    assert GoogleOAuth(transport=httpx.MockTransport(google)).status()["source"] == "none"
    with pytest.raises(google_auth.GoogleAuthError, match="aucun compte"):
        google_auth.GoogleCredentials(transport=httpx.MockTransport(google)).access_token()
    assert google.token_requests == []
    with pytest.raises(OAuthError):  # rien à déconnecter
        GoogleOAuth(transport=httpx.MockTransport(google)).disconnect("admin")


def test_account_switch_is_picked_up_without_restart(env):
    """Test 19 : changement de compte sans redémarrage ; l'empreinte suit le compte, jamais de secret."""
    google = FakeGoogle()
    oauth = GoogleOAuth(transport=httpx.MockTransport(google))
    _connect(oauth)
    creds = google_auth.GoogleCredentials(transport=httpx.MockTransport(google))
    first = creds.account()
    assert first["source"] == "ui" and first["email"] == "agent.test@exemple.test" and REFRESH not in json.dumps(first)
    creds.access_token()
    # autre compte enregistré (par un autre processus par exemple) : le cache de cette instance est relu
    store = TokenStore()
    info = store.load() | {"account_email": "autre.compte@exemple.test", "refresh_token": "REFRESH-other", "token": "ACCESS-other"}
    store.save(info)
    second = creds.account()
    assert second["fingerprint"] != first["fingerprint"] and second["email"] == "autre.compte@exemple.test"
    assert creds.access_token() == "ACCESS-other"


def test_unreadable_store_fails_closed_instead_of_using_another_account(env, monkeypatch):
    _write_file_token(env / "token.json")
    _connect(GoogleOAuth(transport=httpx.MockTransport(FakeGoogle())))
    monkeypatch.setenv("GOOGLE_TOKEN_ENCRYPTION_KEY", base64.urlsafe_b64encode(b"z" * 32).decode())
    with pytest.raises(google_auth.GoogleAuthError):
        google_auth.GoogleCredentials().access_token()
    status = GoogleOAuth().status()
    assert status["source"] == "ui" and "indéchiffrable" in status["error"]


@pytest.fixture
def client(env, monkeypatch):
    google = FakeGoogle()
    monkeypatch.setattr(google_oauth, "_shared", GoogleOAuth(transport=httpx.MockTransport(google)))
    app = create_app(Settings(service_key=KEY), {"A": InputGuard(), "B": ContentGuard(), "D": OutputGuard()}, env / "res")
    c = TestClient(app)
    c.google = google
    return c


def test_internal_routes_require_the_service_key(client):
    assert client.post("/internal/integrations/google/authorize", json={"actor": "admin", "origin": ORIGIN}).status_code == 401
    assert client.post("/internal/integrations/google/disconnect", json={"actor": "admin"}).status_code == 401


def test_full_flow_through_the_api_never_returns_a_secret(client, monkeypatch):
    monkeypatch.setenv("AGENT_REAL_TOOLS", "true")
    monkeypatch.setenv("AGENT_MAIL_PROVIDER", "gmail")
    r = client.post("/internal/integrations/google/authorize", json={"actor": "admin", "origin": ORIGIN}, headers=H)
    assert r.status_code == 200
    state = parse_qs(urlparse(r.json()["authorizationUrl"]).query)["state"][0]
    r = client.post("/internal/integrations/google/callback", json={"actor": "admin", "state": state, "code": "auth-code"}, headers=H)
    assert r.status_code == 200 and r.json()["account"]["email"] == "agent.test@exemple.test"
    body = client.get("/internal/integrations", headers=H).json()
    gmail = next(i for i in body["items"] if i["id"] == "gmail")
    assert body["account"]["source"] == "ui" and gmail["credentials"] == "present" and gmail["status"] == "NOT_VERIFIED"
    for raw in (json.dumps(body), r.text):
        assert REFRESH not in raw and "client-secret-value" not in raw and "ACCESS-first" not in raw
    r = client.post("/internal/integrations/google/disconnect", json={"actor": "admin"}, headers=H)
    assert r.status_code == 200 and r.json()["account"]["source"] == "disconnected"
    assert client.post("/internal/integrations/google/disconnect", json={"actor": "admin"}, headers=H).status_code == 409


def test_cancelled_consent_is_reported(client):
    r = client.post("/internal/integrations/google/authorize", json={"actor": "admin", "origin": ORIGIN}, headers=H)
    state = parse_qs(urlparse(r.json()["authorizationUrl"]).query)["state"][0]
    r = client.post("/internal/integrations/google/callback", json={"actor": "admin", "state": state, "error": "access_denied"}, headers=H)
    assert r.status_code == 422 and "annulée" in r.json()["detail"]
