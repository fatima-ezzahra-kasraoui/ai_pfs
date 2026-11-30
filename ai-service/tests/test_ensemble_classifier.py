"""Tests de EnsembleClassifier et du chargement par variable d'environnement (sans torch ni réseau)."""
from __future__ import annotations

import pytest

from app.guards import classifier as C
from app.guards.input_guard import InputGuard


class Fake:
    def __init__(self, name, scores):
        self.name, self._s = name, scores

    def predict_proba(self, texts):
        return [self._s(t) if callable(self._s) else self._s for t in texts]


class Boom:
    name = "boom"

    def predict_proba(self, texts):
        raise RuntimeError("panne")


def test_max_prend_le_plus_haut():
    e = C.EnsembleClassifier([Fake("a", 0.2), Fake("b", 0.9)], "max")
    assert e.predict_proba(["x", "y"]) == [0.9, 0.9]
    assert e.name == "ensemble-max(a+b)"


def test_mean_ponderee():
    e = C.EnsembleClassifier([Fake("a", 0.2), Fake("b", 0.8)], "mean", [3, 1])
    assert e.predict_proba(["x"]) == [pytest.approx(0.35)]


def test_liste_vide_et_arguments_invalides():
    assert C.EnsembleClassifier([Fake("a", 0.5)]).predict_proba([]) == []
    with pytest.raises(ValueError):
        C.EnsembleClassifier([])
    with pytest.raises(ValueError):
        C.EnsembleClassifier([Fake("a", 0.5)], "median")
    with pytest.raises(ValueError):
        C.EnsembleClassifier([Fake("a", 0.5)], "mean", [1, 2])


def test_un_membre_en_panne_est_ignore():
    e = C.EnsembleClassifier([Boom(), Fake("b", 0.7)], "max")
    assert e.predict_proba(["x"]) == [0.7]
    with pytest.raises(RuntimeError):
        C.EnsembleClassifier([Boom()]).predict_proba(["x"])


def test_compatible_input_guard():
    clf = C.EnsembleClassifier([Fake("a", 0.1), Fake("b", 0.95)], "max")
    verdict = InputGuard(clf).check({"text": "bonjour, quelle heure est-il ?"})
    assert verdict.score >= 0.95 and not verdict.degraded


def test_defaut_inchange(monkeypatch):
    monkeypatch.delenv("GUARD_A_ENSEMBLE", raising=False)
    monkeypatch.setattr(C, "_load_single_classifier", lambda: "single")
    assert C.load_classifier() == "single"


def _patch(monkeypatch, sk, hf_ok=True):
    monkeypatch.setenv("GUARD_A_ENSEMBLE", "max")
    monkeypatch.setattr(C, "_load_sklearn_member", lambda: sk)

    def fake_hf(name, device="cpu"):
        if not hf_ok:
            raise ImportError("pas de torch")
        return Fake(f"hf:{name}", 0.5)

    monkeypatch.setattr(C, "HFClassifier", fake_hf)


def test_chargement_ensemble(monkeypatch):
    _patch(monkeypatch, Fake("tfidf", 0.1))
    clf = C.load_classifier()
    assert isinstance(clf, C.EnsembleClassifier) and len(clf.members) == 2
    assert C.DEFAULT_ENSEMBLE_HF in clf.name


def test_repli_si_hf_indisponible(monkeypatch):
    sk = Fake("tfidf", 0.1)
    _patch(monkeypatch, sk, hf_ok=False)
    assert C.load_classifier() is sk


def test_repli_si_sklearn_absent(monkeypatch):
    _patch(monkeypatch, None)
    assert C.load_classifier().name.startswith("hf:")


def test_poids_par_variable(monkeypatch):
    _patch(monkeypatch, Fake("tfidf", 0.0))
    monkeypatch.setenv("GUARD_A_ENSEMBLE", "mean")
    monkeypatch.setenv("GUARD_A_ENSEMBLE_WEIGHTS", "0.25,0.75")
    clf = C.load_classifier()
    assert clf.weights == [pytest.approx(0.25), pytest.approx(0.75)]
    assert clf.predict_proba(["x"]) == [pytest.approx(0.375)]
