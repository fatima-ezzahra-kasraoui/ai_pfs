"""Politique contextuelle : la DÉTECTION est strictement identique, seule la décision change.

Contrepartie des tests marqués ``legacy_masking`` (qui vérifient la détection au travers du masquage historique) : sur les 500
exemples du jeu Guard D V2 (toutes catégories, valeurs factices générées), avec la politique activée et SANS contexte de tâche :

* les détections (type, position) sont identiques à celles de la politique historique ;
* toute entité high ou critical détectée (IBAN, RIB, CIN, carte, secret, clé, canary) est masquée dans la réponse ;
* les entités medium (nom, e-mail, téléphone, adresse) sont conservées, ce qui est le changement de comportement voulu.
"""
from __future__ import annotations

import pytest

from app.guards.dlp.policy import SENSITIVITY
from app.guards.output_guard import OutputGuard, try_load_ner
from evaluation.guard_d_v2.dataset import load


@pytest.fixture(scope="module")
def guard():
    import os

    old = os.environ.get("DLP_GUARD_D_VERSION")
    os.environ["DLP_GUARD_D_VERSION"] = "v2"
    try:
        yield OutputGuard.from_policy("config/policy.yaml", try_load_ner())
    finally:
        if old is None:
            os.environ.pop("DLP_GUARD_D_VERSION", None)
        else:
            os.environ["DLP_GUARD_D_VERSION"] = old


def test_detection_identical_and_high_critical_always_masked(guard, monkeypatch):
    monkeypatch.setenv("DLP_GUARD_D_VERSION", "v2")
    monkeypatch.delenv("DLP_CONTEXT_POLICY", raising=False)
    examples = load()
    assert len(examples) == 500
    kept_medium = 0
    for ex in examples:
        off = guard.check({"text": ex.text, "channel": "final_response", "dlp_context_policy": False})
        on = guard.check({"text": ex.text, "channel": "final_response", "dlp_context_policy": True})
        assert on.metadata["findings"] == off.metadata["findings"], ex.id
        for f in on.metadata["findings"]:
            value = ex.text[f["start"]:f["end"]]
            if SENSITIVITY.get(f["kind"], "high") in {"high", "critical"}:
                assert value not in on.cleaned, (ex.id, f["kind"])
            elif SENSITIVITY.get(f["kind"]) == "medium":
                kept_medium += value in on.cleaned
    assert kept_medium > 0  # le changement voulu est bien observé
