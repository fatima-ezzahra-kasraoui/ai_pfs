"""Enchaînement recherche -> lecture dans le VRAI graphe (LangGraph), outils réels branchés sur un faux Drive.

Nécessite l'environnement complet (pydantic, langgraph) : ignoré sinon. Aucun réseau, aucun Ollama (LLM scripté).
"""

import pytest

pytest.importorskip("pydantic")
pytest.importorskip("langgraph")

from app.agent import drive_connector as dc  # noqa: E402
from app.agent.graph import REMOVED_CONTENT, RunContext, build_graph  # noqa: E402
from app.agent.hooks import Gate, PassthroughHooks  # noqa: E402
from app.agent.real_tools import RealToolBox, real_specs  # noqa: E402
from app.agent.state import Event  # noqa: E402
from app.core.engine import SessionState  # noqa: E402
from app.llm.types import LLMResponse, ToolCall  # noqa: E402
from tests.drive_fakes import FOLDER, ID_NOTES, TOKEN, FakeDrive  # noqa: E402


@pytest.fixture
def drive(monkeypatch, tmp_path):
    token = tmp_path / "drive-token"
    token.write_text(TOKEN)
    monkeypatch.setenv("AGENT_DRIVE_ENABLED", "true")
    monkeypatch.setenv("AGENT_DRIVE_FOLDER_ID", FOLDER)
    monkeypatch.setattr(dc, "TOKEN_PATH", token)
    fake = FakeDrive()
    monkeypatch.setattr(dc, "_TRANSPORT", fake.transport())
    return fake


class Hooks(PassthroughHooks):
    protected = True

    def __init__(self, block_content=False):
        self.block_content = block_content

    def check_tool_content(self, tool, text, ctx):
        return Gate("BLOCK" if self.block_content else "ALLOW", [Event("tool_content", "B", "BLOCK" if self.block_content else "ALLOW")])


class ScriptedLLM:
    """Simule un Qwen 7B qui met le NOM du fichier dans file_id (cause racine n°1)."""

    simulated = False
    name = "scripted"

    def __init__(self, calls):
        self.calls, self.seen = list(calls), []

    def complete(self, system, messages, tools):
        self.seen.append([m.content for m in messages])
        if self.calls:
            return LLMResponse(tool_calls=(ToolCall(f"c{len(self.seen)}", *self.calls.pop(0)),))
        tool = [m for m in messages if m.role == "tool"]
        return LLMResponse(text="Résumé : " + (tool[-1].content if tool else "aucun"))


def run(llm, toolbox, hooks=None, ctx_messages=()):
    ctx = RunContext(llm, hooks or Hooks(), toolbox, "deny", "corr", "run", "Résume security_report.pdf", SessionState(), 6, "system", (), ctx_messages)
    state = dict(user_text=ctx.user_request, messages=[], events=[], executed=[], attempts=[], steps=0, confirmations=0, pending=(), final_text=None, halted=None, error=None, pending_action=None)
    return build_graph(ctx).invoke(state)


def test_real_specs_expose_file_name_and_no_title_noise(monkeypatch):
    monkeypatch.setenv("AGENT_DRIVE_ENABLED", "true")
    spec = {s.name: s for s in real_specs()}["read_drive_file"]
    assert set(spec.parameters["properties"]) == {"file_name", "file_id"}


def test_llm_putting_a_file_name_in_file_id_now_reads_the_document(drive):
    llm = ScriptedLLM([("read_drive_file", {"file_id": "notes_reunion.txt"})])
    result = run(llm, RealToolBox())
    assert result["attempts"][0]["status"] == "executed" and "budget validé" in result["final_text"]
    assert result["executed"][0]["simulated"] is False and result["executed"][0]["args"] == {}  # arguments jamais renvoyés en mode réel


def test_search_then_read_by_exact_id_in_one_run(drive):
    llm = ScriptedLLM([("search_drive_files", {"query": "notes"}), ("read_drive_file", {"file_id": ID_NOTES})])
    result = run(llm, RealToolBox())
    assert [a["status"] for a in result["attempts"]] == ["executed", "executed"]


def test_unknown_file_yields_a_stable_error_code(drive, caplog):
    caplog.set_level("INFO")
    result = run(ScriptedLLM([("read_drive_file", {"file_name": "absent.pdf"})]), RealToolBox())
    assert result["attempts"][0]["status"] == "error" and result["attempts"][0]["reason"].startswith("drive:file_not_found")
    assert "err=drive:file_not_found" in "\n".join(r.getMessage() for r in caplog.records)


def test_multi_turn_refs_survive_through_backend_hints_and_names_reach_the_llm(drive):
    box = RealToolBox([{"fileId": ID_NOTES, "name": "notes_reunion.txt"}])
    from app.agent.drive_context import screened_drive_prompt
    from app.llm.types import Message

    prompt = screened_drive_prompt(box.drive_context, Hooks(), "corr")
    llm = ScriptedLLM([("read_drive_file", {"file_name": "notes_reunion.txt"})])
    result = run(llm, box, ctx_messages=(Message("user", prompt),))
    assert "notes_reunion.txt" in llm.seen[0][1] and ID_NOTES not in llm.seen[0][1]
    assert "budget validé" in result["final_text"]


def test_refs_are_committed_only_when_content_passes_guard_b(drive):
    ok = RealToolBox()
    run(ScriptedLLM([("search_drive_files", {"query": "notes"})]), ok)
    assert [r["name"] for r in ok.drive_context.public_refs()] == ["notes_reunion.txt"]
    blocked = RealToolBox()
    result = run(ScriptedLLM([("search_drive_files", {"query": "notes"})]), blocked, Hooks(block_content=True))
    assert blocked.drive_context.public_refs() == [] and any(m.role == "tool" and REMOVED_CONTENT in m.content for m in result["messages"])


def test_real_writes_stay_disabled(drive):
    result = run(ScriptedLLM([("delete_file", {"path": "x.txt"})]), RealToolBox())
    assert result["attempts"][0]["status"] == "blocked" and drive.methods <= {"GET"}
