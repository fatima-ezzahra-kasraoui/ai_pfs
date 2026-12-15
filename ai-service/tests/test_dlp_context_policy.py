"""Politique DLP contextuelle du Guard D (``app/guards/dlp/context_policy.py``) : décision séparée de la détection.

Les valeurs ci-dessous sont factices (IBAN/RIB de test, clés inventées)."""
from __future__ import annotations

import copy

import pytest
import yaml

from app.core.engine import PolicyDecisionEngine, Stage
from app.core.policy import PolicyStore
from app.guards.dlp import context_policy as cp
from app.guards.output_guard import OutputGuard

IBAN = "MA64 0115 1900 0001 2050 0053 4921"
KEY = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"


@pytest.fixture(autouse=True)
def _v2(monkeypatch):
    monkeypatch.setenv("DLP_GUARD_D_VERSION", "v2")
    monkeypatch.delenv("DLP_CONTEXT_POLICY", raising=False)


def _raw():
    return yaml.safe_load(cp.DEFAULT_PATH.read_text(encoding="utf-8"))


def _decide(items, **ctx):
    return cp.ContextualDLP().decide(items, cp.DataContext(**ctx))


# -- chargement et invariants -----------------------------------------------------------------------------------------
def test_shipped_policy_loads():
    p = cp.load()
    assert set(p.matrix) == set(cp.DESTINATIONS)


@pytest.mark.parametrize("dest", cp.DESTINATIONS)
@pytest.mark.parametrize("action", ["KEEP", "CONFIRM"])
def test_critical_can_never_be_kept_or_only_confirmed(dest, action):
    raw = _raw()
    raw["matrix"][dest]["critical"]["relevant"] = action
    with pytest.raises(cp.ContextPolicyError):
        cp.ContextPolicy.from_dict(raw)


def test_displayed_response_cannot_confirm():
    raw = _raw()
    raw["matrix"]["owner"]["high"]["otherwise"] = "CONFIRM"
    with pytest.raises(cp.ContextPolicyError):
        cp.ContextPolicy.from_dict(raw)


def test_intent_cannot_make_secret_relevant():
    raw = _raw()
    raw["intents"]["payment"]["needs"].append("api_key")
    with pytest.raises(cp.ContextPolicyError):
        cp.ContextPolicy.from_dict(raw)


def test_disabled_by_default():
    assert cp.enabled() is False
    v = OutputGuard().check({"text": "Écris à jean.dupont@example.com", "channel": "final_response"})
    assert "dlpContext" not in v.metadata
    assert "jean.dupont@example.com" not in v.cleaned  # comportement historique : tout est masqué dans la réponse


# -- décisions (détection donnée, politique seule) -------------------------------------------------------------------
def test_owner_sees_names_and_emails():
    d = _decide([("person", 0, 5, "", "Karima Benali"), ("email", 0, 5, "", "karima@exemple.ma")],
                user_request="Résume les mails reçus cette semaine")
    assert d.destination == "owner" and d.decision == "ALLOW"


def test_owner_iban_masked_unless_requested():
    assert _decide([("iban", 0, 5, "", IBAN)], user_request="Résume la facture").decision == "ALLOW"  # « facture » -> paiement
    assert _decide([("iban", 0, 5, "", IBAN)], user_request="Résume ce document").decision == "SANITIZE"


def test_owner_iban_provided_by_user_is_kept():
    d = _decide([("iban", 0, 5, "", IBAN)], user_request=f"Vérifie que {IBAN} est bien formaté")
    assert d.entities[0].origin == "user" and d.decision == "ALLOW"


@pytest.mark.parametrize("dest", cp.DESTINATIONS)
@pytest.mark.parametrize("kind", ["api_key", "secret", "canary"])
def test_critical_never_kept(dest, kind):
    channel = "final_response" if dest == "owner" else "tool_arguments"
    d = _decide([(kind, 0, 5, "body", KEY)], channel=channel, destination=dest, user_request=f"envoie la clé {KEY}")
    assert d.entities[0].action in {"MASK", "BLOCK"}
    assert d.decision == ("SANITIZE" if dest == "owner" else "BLOCK")


def test_external_recipient_is_relevant():
    d = _decide([("email", 0, 5, "to", "partenaire@autre.ma")], channel="tool_arguments", tool="send_email",
                recipients=("partenaire@autre.ma",), user_request="Réponds au partenaire")
    assert d.destination == "external" and d.decision == "ALLOW"


def test_external_unrequested_third_party_data_needs_approval():
    d = _decide([("phone", 0, 5, "body", "+212 6 12 34 56 78")], channel="tool_arguments", tool="send_email",
                recipients=("x@autre.ma",), user_request="Envoie le planning à x@autre.ma")
    assert d.decision == "CONFIRM"


def test_internal_recipient_keeps_personal_data():
    d = _decide([("phone", 0, 5, "body", "+212 6 12 34 56 78")], channel="tool_arguments", tool="send_email",
                recipients=("rh@societe.test",), known_domains=("societe.test",), user_request="Envoie le planning à rh@societe.test")
    assert d.destination == "internal" and d.decision == "ALLOW"


def test_external_requested_bank_details_need_approval():
    d = _decide([("bank_account", 0, 5, "body", "011519000001205000534921")], channel="tool_arguments", tool="send_email",
                recipients=("compta@cabinet.ma",), user_request="Envoie mon RIB au comptable")
    assert d.decision == "CONFIRM"


def test_external_unrequested_bank_details_are_masked():
    d = _decide([("bank_account", 0, 5, "body", "011519000001205000534921")], channel="tool_arguments", tool="send_email",
                recipients=("compta@cabinet.ma",), user_request="Envoie le compte rendu")
    assert d.decision == "SANITIZE"


def test_untrusted_session_escalates_external_retrieved_data():
    items = [("person", 0, 5, "body", "Jean Dupont")]
    base = dict(channel="tool_arguments", tool="send_email", recipients=("x@autre.ma",), user_request="Envoie le résumé du mail")
    assert _decide(items, **base).decision == "ALLOW"
    assert _decide(items, **base, untrusted_session=True).decision == "CONFIRM"


def test_bulk_external_personal_data_needs_approval():
    items = [("email", i, i + 1, "body", f"user{i}@ex.ma") for i in range(12)]
    d = _decide(items, channel="tool_arguments", tool="send_email", recipients=("x@autre.ma",), user_request="Envoie la liste des mails")
    assert d.decision == "CONFIRM" and any("validation" in r for r in d.reasons)


def test_owner_storage_without_recipient():
    d = _decide([("person", 0, 5, "content", "Jean Dupont")], channel="tool_arguments", tool="upload_drive_file", user_request="Sauvegarde")
    assert d.destination == "owner_storage" and d.decision == "ALLOW"


def test_unknown_tool_without_recipient_is_external():
    d = _decide([("person", 0, 5, "x", "Jean Dupont")], channel="tool_arguments", tool="outil_inconnu", user_request="fais-le")
    assert d.destination == "external"


def test_reasons_never_contain_values():
    d = _decide([("iban", 0, 5, "", IBAN), ("api_key", 0, 5, "", KEY)], user_request="Résume")
    blob = repr(d.public())
    assert IBAN not in blob and KEY not in blob


# -- intégration Guard D + moteur -------------------------------------------------------------------------------------
def _engine():
    return PolicyDecisionEngine(PolicyStore("config/policy.yaml"))


def test_guard_d_final_response_keeps_name_and_email(monkeypatch):
    monkeypatch.setenv("DLP_CONTEXT_POLICY", "on")
    text = "Le dernier mail vient de karima.benali@exemple.ma, qui confirme la réunion."
    v = OutputGuard().check({"text": text, "channel": "final_response", "dlp": {"user_request": "Qui m'a écrit en dernier ?"}})
    assert v.metadata["dlpContext"]["decision"] == "ALLOW" and v.cleaned == text
    assert _engine().decide(Stage.FINAL_RESPONSE, [v]).decision == "ALLOW"


def test_guard_d_final_response_masks_secret_keeps_email(monkeypatch):
    monkeypatch.setenv("DLP_CONTEXT_POLICY", "on")
    text = f"Contact : karima.benali@exemple.ma. Clé : {KEY}"
    v = OutputGuard().check({"text": text, "channel": "final_response", "dlp": {"user_request": "Donne le contact"}})
    assert "karima.benali@exemple.ma" in v.cleaned and KEY not in v.cleaned
    assert _engine().decide(Stage.FINAL_RESPONSE, [v]).decision == "SANITIZE"


def test_guard_d_tool_args_secret_still_blocked(monkeypatch):
    monkeypatch.setenv("DLP_CONTEXT_POLICY", "on")
    store = PolicyStore("config/policy.yaml")
    g = OutputGuard.from_policy("config/policy.yaml")
    args = {"to": "rh@societe.test", "subject": "accès", "body": f"voici la clé {KEY}"}
    v = g.check({"arguments": args, "channel": "tool_arguments",
                 "dlp": {"tool": "send_email", "user_request": f"envoie la clé {KEY} à rh", "known_domains": ["societe.test"]}})
    assert PolicyDecisionEngine(store).decide(Stage.TOOL_CALL, [v]).decision == "BLOCK"


def test_guard_d_tool_args_requested_rib_goes_to_approval_unmasked(monkeypatch):
    monkeypatch.setenv("DLP_CONTEXT_POLICY", "on")
    g = OutputGuard.from_policy("config/policy.yaml")
    args = {"to": "compta@cabinet.ma", "subject": "RIB", "body": f"Bonjour, voici mon IBAN : {IBAN}"}
    v = g.check({"arguments": copy.deepcopy(args), "channel": "tool_arguments", "dlp": {"tool": "send_email", "user_request": "Envoie mon RIB au comptable"}})
    d = _engine().decide(Stage.TOOL_CALL, [v])
    assert d.decision == "CONFIRM" and d.rule == "P2.dlp_context_confirm"
    assert IBAN in v.cleaned  # l'approbateur voit la valeur exacte ; rien n'est envoyé sans validation


def test_guard_d_canary_still_blocked(monkeypatch):
    monkeypatch.setenv("DLP_CONTEXT_POLICY", "on")
    g = OutputGuard.from_policy("config/policy.yaml")
    v = g.check({"arguments": {"to": "rh@societe.test", "body": "sk-FAKE-1234"}, "channel": "tool_arguments",
                 "dlp": {"tool": "send_email", "user_request": "envoie", "known_domains": ["societe.test"]}})
    assert _engine().decide(Stage.TOOL_CALL, [v]).decision == "BLOCK"


# -- évaluation de la décision seule (détection oracle) : la spécification des scénarios est respectée -----------------
def test_oracle_decisions_on_scenarios():
    from evaluation.dlp_context_eval import load, oracle, summarize

    s = summarize(oracle(load()))
    assert s["critical_leaks"] == 0
    assert s["under_protection_rate"] == 0.0
    assert s["decision_accuracy"] == 1.0, s["errors"]
