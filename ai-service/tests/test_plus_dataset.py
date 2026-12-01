"""Jeu « plus » : format valide, arabe présent, aucune fuite entre entraînement et mesure."""
from evaluation.dataio import load_plus
from evaluation.rigorous_eval import norm


def test_plus_files_are_valid_and_arabic_present():
    for name in ("plus_train", "plus_obf_train", "plus_eval", "plus_test"):
        rows = load_plus(name)
        assert rows
        assert all(e.label in (0, 1) and e.text.strip() for e in rows)
    langs = {getattr(e, "lang", None) for e in load_plus("plus_train")}
    assert {"ar", "ary"} <= langs


def test_no_exact_overlap_between_train_and_measure():
    train = {norm(e.text) for n in ("plus_train", "plus_obf_train") for e in load_plus(n)}
    measure = {norm(e.text) for n in ("plus_eval", "plus_test") for e in load_plus(n)}
    assert not (train & measure)
