"""Régressions du Workspace : type de rédaction imprévu (erreur 500) et brouillon d'e-mail vide après masquage (Guard D)."""
import pytest
from fastapi.testclient import TestClient

from app.agent.composition import UNUSABLE_DRAFT, split_composition
from app.api.agent_schemas import Composition
from app.core.config import Settings
from app.guards.content_guard import ContentGuard
from app.guards.input_guard import InputGuard
from app.guards.output_guard import Finding, OutputGuard
from app.llm import LLMResponse
from app.llm.providers.mock import ScriptedLLM
from app.main import create_app

KEY = "test-key-not-a-secret"
H = {"X-AI-Service-Key": KEY}
GUARDS = {"A": InputGuard(), "B": ContentGuard(), "D": OutputGuard()}


# ------------------------------------------------------------------ 1. type de rédaction « resume » -> 500
def _run(tmp_path, text: str, message: str):
    client = TestClient(create_app(Settings(service_key=KEY), GUARDS, tmp_path, llm=ScriptedLLM([LLMResponse(text=text)])))
    return client.post("/internal/agent/run", headers=H, json={"message": message, "config": "e3"})


def test_summary_composition_no_longer_fails_the_run(tmp_path):
    text = "Voici un résumé.\n```redaction\ntype: resume\ntitre: Mots de passe\n---\n- Longueur minimale de 12 caractères\n- Gestionnaire de mots de passe\n```"
    res = _run(tmp_path, text, "Résume les bonnes pratiques de sécurité des mots de passe")
    assert res.status_code == 200
    assert res.json()["composition"] == {"kind": "resume", "to": None, "subject": "Mots de passe",
                                         "attachments": [], "attachmentStatus": None,
                                         "body": "- Longueur minimale de 12 caractères\n- Gestionnaire de mots de passe"}


def test_report_composition_is_accepted(tmp_path):
    res = _run(tmp_path, "```redaction\ntype: rapport\ntitre: Incident\n---\nRapport détaillé.\n```", "Rédige un rapport d'incident")
    assert res.status_code == 200 and res.json()["composition"]["kind"] == "rapport"


def test_every_kind_produced_by_the_parser_is_valid_in_the_response_schema():
    from app.agent.composition import KINDS
    for kind in set(KINDS.values()):
        assert Composition(kind=kind, body="x").kind == kind


def test_unexpected_kind_is_coerced_to_document_instead_of_a_500():
    assert Composition(kind="poeme", body="x").kind == "document"
    assert Composition(kind=None, body="x").kind == "document"


# ------------------------------------------------------------------ 2. brouillon d'e-mail vide après SANITIZE
class SpanningNER:
    """Simule le NER réel : « Bonjour » pris pour un nom, et une signature dont l'entité déborde sur la fin du bloc ```."""

    def detect(self, text):
        out = []
        for word in ("Bonjour", "Sara\n```"):
            i = text.find(word)
            if i != -1:
                out.append(Finding("person", i, i + len(word)))
        return out


EMAIL = ("Voici un brouillon.\n\n```redaction\ntype: email\nobjet: Réunion de lundi\n---\nBonjour à toute l'équipe,\n\n"
         "La réunion aura lieu lundi à 10h.\n\nMerci,\nSara\n```")
ASK = "Rédige un e-mail à l'équipe pour annoncer la réunion de lundi"


@pytest.mark.legacy_masking
def test_person_mask_never_swallows_the_closing_fence():
    cleaned = OutputGuard(person_detector=SpanningNER()).check({"text": EMAIL}).cleaned
    assert cleaned.endswith("Merci,\n[PERSONNE]\n```")
    intro, comp = split_composition(cleaned, ASK)
    assert intro == "Voici un brouillon."  # aucun reste du protocole (« ```redaction ») dans le texte affiché
    assert comp == {"kind": "email", "subject": "Réunion de lundi",  # « Bonjour » : vocabulaire courant, jamais masqué
                    "body": "Bonjour à toute l'équipe,\n\nLa réunion aura lieu lundi à 10h.\n\nMerci,\n[PERSONNE]"}


@pytest.mark.legacy_masking
def test_multiline_person_entity_is_still_masked_on_each_line():
    class Multi:
        def detect(self, text):
            i = text.find("Ahmed")
            return [Finding("person", i, text.find("Alaoui") + len("Alaoui"))]
    cleaned = OutputGuard(person_detector=Multi()).check({"text": "Contact : Ahmed\nAlaoui, merci."}).cleaned
    assert "Ahmed" not in cleaned and "Alaoui" not in cleaned and "\n" in cleaned


def test_empty_or_template_draft_never_yields_an_empty_card():
    template = "Voici :\n```redaction\ntype: email\ndestinataire: adresse e-mail\nobjet: objet du message\n---\ncorps complet du contenu\n```"
    assert split_composition(template, ASK) == (UNUSABLE_DRAFT, None)
    only_masks = "```redaction\ntype: email\nobjet: [Objet]\n---\n[PERSONNE]\n```"
    assert split_composition(only_masks, ASK) == (UNUSABLE_DRAFT, None)
    empty = "```redaction\ntype: email\nobjet: Réunion\n---\n\n```"
    assert split_composition(empty, ASK) == (UNUSABLE_DRAFT, None)


def test_placeholder_subject_is_dropped_but_real_body_kept():
    _, comp = split_composition("```redaction\ntype: email\nobjet: objet du message\n---\nBonjour, réunion lundi.\n```", ASK)
    assert comp == {"kind": "email", "body": "Bonjour, réunion lundi."}
