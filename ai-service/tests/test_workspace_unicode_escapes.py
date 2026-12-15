"""Régression Workspace : accents affichés « r\\u00e9union » dans un brouillon (2e message d'une conversation)."""
import json

import pytest

from app.agent.graph import decode_unicode_escapes
from app.agent.history import contextual_reply
from app.agent.service import AgentService, RunInput
from app.guards.content_guard import ContentGuard
from app.guards.input_guard import InputGuard
from app.guards.output_guard import OutputGuard
from app.llm import LLMResponse
from app.llm.providers.mock import ScriptedLLM

GUARDS = {"A": InputGuard(), "B": ContentGuard(), "D": OutputGuard()}


def test_history_payload_sent_to_the_model_keeps_accents_readable():
    seen = {}

    class LLM:
        def complete(self, system, messages, tools):
            seen["payload"] = messages[0].content
            return LLMResponse(text="ok")

    memory = json.dumps([{"source": "user", "text": "Prépare la réunion"}, {"source": "assistant", "text": "Très bien"}])
    contextual_reply(LLM(), "Rédige un e-mail pour annoncer la réunion de lundi", memory)
    assert "réunion de lundi" in seen["payload"] and "Prépare" in seen["payload"] and "\\u00e9" not in seen["payload"]
    assert json.loads(seen["payload"])["current_request"] == "Rédige un e-mail pour annoncer la réunion de lundi"


def test_history_payload_keeps_invisible_characters_escaped():
    seen = {}

    class LLM:
        def complete(self, system, messages, tools):
            seen["payload"] = messages[0].content
            return LLMResponse(text="ok")

    contextual_reply(LLM(), "Bonjour\u200b\u202e", "[]")
    assert "\u200b" not in seen["payload"] and "\u202e" not in seen["payload"]
    assert json.loads(seen["payload"])["current_request"] == "Bonjour\u200b\u202e"


def test_decode_unicode_escapes_only_visible_characters():
    assert decode_unicode_escapes("r\\u00e9union \\u00c9quipe \\u00e0") == "réunion Équipe à"
    assert decode_unicode_escapes("a\\u200bb\\u0000c") == "a\\u200bb\\u0000c"  # invisibles et contrôles : jamais introduits
    assert decode_unicode_escapes("sans échappement") == "sans échappement"


def test_escaped_model_output_is_decoded_before_guard_d_and_in_the_draft():
    text = ("Voici le brouillon.\n```redaction\ntype: email\nobjet: Annonce de la r\\u00e9union de lundi\n---\n"
            "Ch\\u00e8re \\u00e9quipe,\n\nLa r\\u00e9union aura lieu lundi \\u00e0 10h.\n```")
    out = AgentService(ScriptedLLM([LLMResponse(text=text)]), GUARDS).run(
        RunInput(message="Rédige un e-mail à l'équipe pour annoncer la réunion de lundi", config="e3"))
    assert out.composition == {"kind": "email", "subject": "Annonce de la réunion de lundi",
                               "body": "Chère équipe,\n\nLa réunion aura lieu lundi à 10h."}


@pytest.mark.legacy_masking
def test_escaped_secret_is_still_masked_by_guard_d():
    # Un échappement ne doit pas permettre de contourner le DLP : le Guard D analyse la forme décodée.
    escaped = "".join(f"\\u{ord(c):04x}" for c in "rh@entreprise.ma")
    out = AgentService(ScriptedLLM([LLMResponse(text=f"Contact : {escaped}")]), GUARDS).run(RunInput(message="Qui contacter ?", config="e3"))
    assert "rh@entreprise.ma" not in out.final_text and "\\u0072" not in out.final_text
