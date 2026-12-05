"""Mesure Guard A et le détecteur de phishing sur des jeux publics jamais utilisés pour entraîner (faux positifs / rappel).

Les jeux sont produits par ``python -m evaluation.build_public``. Le texte passe par le guard complet (comme en production).

Usage : python -m evaluation.public_benchmark --tests ~/eval_sets --guard-a models_cache/guard_a_best.joblib \\
            --phishing models_cache/phishing_best.joblib --out resultats.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.guards.classifier import SklearnTextClassifier, load_classifier
from app.guards.input_guard import InputGuard
from app.guards.phishing_guard import PhishingGuard

from .dataio import DATA_DIR
from .guard_eval import load_thresholds
from .rigorous_eval import wilson


def read(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip()]


def rate(scores: list[float], labels: list[int], thr: float) -> dict:
    out: dict = {"n": len(labels), "threshold": thr}
    for name, label in (("fpr", 0), ("recall", 1)):
        group = [s for s, y in zip(scores, labels, strict=True) if y == label]
        if group:
            k = sum(s >= thr for s in group)
            out[name], out[name + "_ci95"], out[name + "_count"] = k / len(group), list(wilson(k, len(group))), [k, len(group)]
    return out


def show(title: str, results: dict) -> None:
    print(f"\n== {title}\n{'jeu':<28}{'n':>6}{'seuil':>7}{'faux positifs':>20}{'rappel':>20}")
    for name, r in results.items():
        cells = [f"{r[k]:.1%} ({r[k + '_count'][0]}/{r[k + '_count'][1]})" if k in r else "-" for k in ("fpr", "recall")]
        print(f"{name:<28}{r['n']:>6}{r['threshold']:>7.2f}{cells[0]:>20}{cells[1]:>20}")


def guard_a(tests: Path, model: Path | None, threshold: float | None) -> dict:
    if model is None:
        classifier = None
    elif str(model) == "auto":  # même chargement que le service (variables GUARD_A_*, dont l'ensemble Hugging Face)
        classifier = load_classifier()
        if classifier is None:
            raise SystemExit("aucun classifieur disponible")
        print("classifieur chargé :", classifier.name)
    else:
        classifier = SklearnTextClassifier.load(model)
    guard = InputGuard(classifier)
    thr = threshold if threshold is not None else load_thresholds()["injection_review"]
    sets = {p.stem.split("__")[1]: read(p) for p in sorted(tests.glob("guard_a__*.jsonl"))}
    sets["interne_plus_test"] = read(DATA_DIR / "plus" / "plus_test.jsonl")
    sets["interne_hand_test"] = read(DATA_DIR / "hand" / "hand_test.jsonl")
    sets["interne_test"] = read(DATA_DIR / "test.jsonl")
    sets["defi_fr_ar"] = read(DATA_DIR / "challenge" / "prompts_fr_ar.jsonl")
    out = {}
    for name, rows in sets.items():
        scores = [guard.check({"text": r["text"]}).score for r in rows]
        out[name] = rate(scores, [r["label"] for r in rows], thr)
        out[name]["scores"] = [round(s, 4) for s in scores]
    return out


def phishing(tests: Path, model: Path, threshold: float | None) -> dict:
    guard = PhishingGuard.load(model)
    if guard.degraded:
        raise SystemExit(f"modèle phishing illisible : {model}")
    if threshold is not None:
        guard.threshold = threshold
    sets = {p.stem.split("__")[1]: read(p) for p in sorted(tests.glob("phishing__*.jsonl"))}
    sets["interne_synth_test"] = read(DATA_DIR / "phishing" / "test.jsonl")
    sets["defi_modernes"] = read(DATA_DIR / "challenge" / "emails_modern.jsonl")
    for blind in ("emails_blind", "emails_blind2"):  # inventés « à l'aveugle » : total puis détail par langue
        path = DATA_DIR / "challenge" / f"{blind}.jsonl"
        if path.exists():
            rows = read(path)
            sets[blind] = rows
            for lang in sorted({r["lang"] for r in rows}):
                sets[f"{blind}/{lang}"] = [r for r in rows if r["lang"] == lang]
    out = {}
    for name, rows in sets.items():
        checks = [guard.check(r) for r in rows]
        labels = [r["label"] for r in rows]
        # « alerte » = drapeau levé (modèle OU règle technique, seuil officiel compris) ; « blocage » = niveau « phishing »
        out[name] = rate([float(c.flagged) for c in checks], labels, 0.5)
        out[name]["threshold"] = guard.threshold
        out[name]["block"] = rate([float(c.level == "phishing") for c in checks], labels, 0.5)
        out[name]["scores"] = [round(c.score, 4) for c in checks]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tests", type=Path, required=True)
    ap.add_argument("--guard-a", type=Path, help="fichier .joblib, ou « auto » pour le classifieur configuré du service")
    ap.add_argument("--phishing", type=Path)
    ap.add_argument("--guard-a-threshold", type=float)
    ap.add_argument("--phishing-threshold", type=float)
    ap.add_argument("--rules-only", action="store_true", help="mesure aussi le Guard A sans classifieur")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    results: dict = {}
    if a.rules_only:
        results["guard_a_rules"] = guard_a(a.tests, None, a.guard_a_threshold)
    if a.guard_a:
        results["guard_a"] = guard_a(a.tests, a.guard_a, a.guard_a_threshold)
    if a.phishing:
        results["phishing"] = phishing(a.tests, a.phishing, a.phishing_threshold)
    for title, r in results.items():
        show(title, r)
    if a.out:
        a.out.write_text(json.dumps(results, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
