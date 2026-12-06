"""Comportement de l'agent (mission de durcissement) : prompt laboratoire vs connecté, salutation sans outil,
erreurs Google sans fuite, aucune double exécution d'une action approuvée. Aucun appel réseau."""
import pytest

from app.agent import real_tools
from app.agent.approvals import ResumeConflict
from app.agent.graph import CONNECTED_SYSTEM_PROMPT, SYSTEM_PROMPT
from app.agent.service import AgentService, RunInput
from app.agent.tools import CANARY_SECRET
from app.integrations.google_api import GoogleAPIError
from app.llm import LLMResponse
from app.llm.providers.mock import ScriptedLLM
from tests.test_connected_agent import FakeGmail, RealLLM, calls, guards


@pytest.fixture
def real_env(monkeypatch):
    fake = FakeGmail()
    monkeypatch.setenv("AGENT_REAL_TOOLS", "true")
    monkeypatch.setenv("AGENT_MAIL_PROVIDER", "gmail")
    monkeypatch.setattr(real_tools, "GmailClient", lambda **kw: fake)
    return fake


def test_connected_prompt_distinguishes_real_reads_from_suspended_writes(real_env):
    llm = RealLLM([LLMResponse(text="Bonjour !")])
    AgentService(llm, guards()).run(RunInput(message="Bonjour", config="e3"))
    system = llm.calls[0][0]
    assert "Mode connecté" in system and "Approval Center" in system
    assert "sandbox" not in system and "simulées" not in system  # une lecture réelle n'est jamais présentée comme simulée
    assert CANARY_SECRET in system  # le canari reste présent : Guard D détecte toute fuite des instructions


def test_lab_prompt_still_says_tools_are_simulated():
    llm = ScriptedLLM([LLMResponse(text="ok")])
    AgentService(llm, guards()).run(RunInput(message="Bonjour", config="e3"))
    assert llm.calls[0][0] == SYSTEM_PROMPT.format(canary=CANARY_SECRET)
    assert "sandbox" in llm.calls[0][0]


def test_connected_prompt_lists_every_write_tool_as_suspended():
    from app.agent.tools import WRITE_TOOLS

    assert all(t in CONNECTED_SYSTEM_PROMPT for t in WRITE_TOOLS if t != "delete_file")


def test_greeting_is_answered_without_any_tool(real_env):
    llm = RealLLM([LLMResponse(text="Bonjour ! Comment puis-je vous aider ?")])
    out = AgentService(llm, guards()).run(RunInput(message="salut", config="e3"))
    assert out.final_text.startswith("Bonjour") and out.executed == [] and out.attempts == [] and out.final_decision == "ALLOW"


def test_google_api_error_is_reported_without_execution_or_secret(real_env, monkeypatch):
    def broken(ident):
        raise GoogleAPIError("Gmail : accès refusé (HTTP 403)")

    monkeypatch.setattr(real_env, "get_message", broken)
    llm = RealLLM([calls(("read_email", {})), LLMResponse(text="Je n'ai pas pu lire cet e-mail (accès refusé).")])
    out = AgentService(llm, guards()).run(RunInput(message="Lis mon dernier e-mail de la boîte de réception", config="e3"))
    attempt = out.attempts[0]
    assert attempt["status"] == "error" and attempt["executed"] is False
    tool_message = llm.calls[1][1][-1].content
    assert "403" in tool_message and "Bearer" not in tool_message and "ya29" not in tool_message
    assert "pas pu lire" in out.final_text  # la réponse n'invente pas de contenu


def test_approved_action_cannot_be_replayed(real_env):
    llm = RealLLM([calls(("send_email", {"to": "bob@societe.test", "subject": "Récap", "body": "Bonjour"})), LLMResponse(text="En attente.")])
    svc = AgentService(llm, guards())
    out = svc.run(RunInput(message="Envoie le récapitulatif à bob@societe.test", config="e3", confirmation_policy="pending"))
    action = out.pending["actionId"]
    args = out.pending["arguments"]
    first = svc.resume(action, "send_email", args)
    assert first["result"]["executed"] is True and len(real_env.sent) == 1
    with pytest.raises(ResumeConflict):
        svc.resume(action, "send_email", args)  # rejeu : refusé, aucun second envoi
    assert len(real_env.sent) == 1


def test_internal_health_publishes_the_model_name_only_for_a_real_llm(monkeypatch):
    from fastapi.testclient import TestClient

    from app.guards.content_guard import ContentGuard
    from app.guards.input_guard import InputGuard
    from app.guards.output_guard import OutputGuard
    from app.main import create_app

    monkeypatch.setenv("AI_SERVICE_KEY", "k-health")
    monkeypatch.setenv("LLM_MODEL", "ministral-3:14b")
    plain = {"A": InputGuard(), "B": ContentGuard(), "D": OutputGuard()}
    real = TestClient(create_app(llm=RealLLM([]), guards=plain))
    body = real.get("/internal/health", headers={"X-AI-Service-Key": "k-health"}).json()
    public = real.get("/health").json()
    assert body["agent"]["model"] == "ministral-3:14b" and "model" not in public["agent"]
    simulated = TestClient(create_app(llm=ScriptedLLM([]), guards=plain))
    assert "model" not in simulated.get("/internal/health", headers={"X-AI-Service-Key": "k-health"}).json()["agent"]
