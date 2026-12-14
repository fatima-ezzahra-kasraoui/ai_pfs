"""Cohérence des contrats : tout statut / code produit par le moteur d'explication doit être accepté PARTOUT.

Régression évitée : ``content_partially_withheld`` produit par ``core/explain.py`` mais absent du ``Literal`` Pydantic de la
réponse HTTP (``ResponseValidationError``, HTTP 500). Les listes sont lues dans les sources réelles : Python (moteur et modèle de
réponse), OpenAPI interne, backend Java (liste blanche du sanitizer) et frontend TypeScript (libellés affichés).
"""
import re
import typing
from pathlib import Path

import yaml

from app.api.agent_schemas import AgentEvent, AgentRunResponse, ContentIsolation, ExecutionStatus, SecurityExplanation
from app.core import explain

ROOT = Path(__file__).resolve().parents[2]
PRODUCED = set(explain.EXECUTION_STATUSES)


def _openapi_enum() -> set[str]:
    spec = yaml.safe_load((ROOT / "docs/contract/openapi-internal.yaml").read_text(encoding="utf-8"))
    return set(spec["components"]["schemas"]["SecurityExplanation"]["properties"]["executionStatus"]["enum"])


def _java_allowlist() -> set[str]:
    src = (ROOT / "backend/src/main/java/ma/agentshield/workspace/SecurityExplanationSanitizer.java").read_text(encoding="utf-8")
    block = re.search(r"EXECUTION_STATUSES\s*=\s*Set\.of\((.*?)\);", src, re.S).group(1)
    return set(re.findall(r'"([a-z_]+)"', block))


def _ts_labels() -> set[str]:
    src = (ROOT / "frontend/src/components/workspace/model.ts").read_text(encoding="utf-8")
    block = re.search(r"EXECUTION_LABEL[^{]*\{(.*?)\n\};", src, re.S).group(1)
    return set(re.findall(r"^\s*([a-z_]+):", block, re.M))


def test_every_produced_status_is_accepted_by_the_http_response_model():
    assert set(typing.get_args(ExecutionStatus)) == PRODUCED


def test_every_produced_status_is_in_the_internal_openapi_contract():
    assert _openapi_enum() == PRODUCED


def test_every_produced_status_passes_the_backend_allowlist():
    assert _java_allowlist() == PRODUCED


def test_every_produced_status_has_a_frontend_label():
    assert _ts_labels() == PRODUCED


def test_every_status_has_texts_in_both_languages():
    src = Path(explain.__file__).read_text(encoding="utf-8")
    for status in PRODUCED:
        assert src.count(f'"{status}"') >= 3, status  # déclaration + intro FR/EN + action FR/EN (au moins)


def test_every_reason_code_matches_the_contract_pattern():
    pattern = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
    assert explain.REASONS and all(pattern.fullmatch(code) for code in explain.REASONS)
    assert {"B_PARTIAL_ISOLATION", "B_DISTRIBUTED_INJECTION"} <= set(explain.REASONS)


def test_run_response_declares_every_field_produced_by_the_agent(monkeypatch):
    """Un champ produit par ``RunOutcome.to_dict`` mais absent du modèle serait SILENCIEUSEMENT retiré par FastAPI
    (c'était le cas de ``contentIsolation``)."""
    from app.agent.service import AgentService, RunInput
    from app.llm import LLMResponse
    from tests.test_campaign_reliability import RealLLM, guards

    produced = set(AgentService(RealLLM([LLMResponse(text="Bonjour.")]), guards()).run(RunInput(message="Bonjour", config="e3")).to_dict())
    declared = {f.alias or name for name, f in AgentRunResponse.model_fields.items()}
    assert produced <= declared, produced - declared


def test_event_and_isolation_fields_are_declared():
    from app.agent.service import ISOLATION_KEYS
    from app.agent.state import Event

    assert "contained" in AgentEvent.model_fields
    declared = {f.alias or n for n, f in ContentIsolation.model_fields.items()}
    assert set(ISOLATION_KEYS) | {"tools", "partial"} == declared
    produced = set(Event(stage="tool_content", module="B", decision="BLOCK", contained=True).to_dict())
    accepted = {f.alias or n for n, f in AgentEvent.model_fields.items()}
    assert produced <= accepted, produced - accepted
    assert "executionStatus" in {f.alias for f in SecurityExplanation.model_fields.values()}


def test_backend_fixture_is_a_valid_current_ai_service_response():
    """Le corps utilisé par le test backend (désérialisation réelle) reste conforme au modèle de réponse actuel."""
    import json

    body = json.loads((ROOT / "backend/src/test/resources/contract/agent-run-partial-isolation.json").read_text(encoding="utf-8"))
    parsed = AgentRunResponse.model_validate(body)
    assert parsed.explanation.execution_status == "content_partially_withheld" and parsed.content_isolation.partial
    assert "attacker" not in json.dumps(body)
