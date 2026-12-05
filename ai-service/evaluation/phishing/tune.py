"""Compare des réglages du détecteur de phishing sur le DÉVELOPPEMENT uniquement.

« À détection égale » : pour chaque candidat on cherche le seuil le plus haut qui garde le rappel moyen (par groupe source /
langue) de la référence à son seuil calibré, puis on compare les faux positifs moyens des groupes légitimes.

* mode ``in`` : moitié « rapport » de dev + dev des modèles de courriels ;
* mode ``loso`` : en plus, une source réelle est retirée de l'entraînement puis mesurée (jeu jamais vu).

Usage : python -m evaluation.phishing.tune [--mode in|loso]
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace

from .data import load_external, load_synthetic, model_text
from .select_best import SYNTHETIC_WEIGHT, calibrate_threshold, is_template, predict, row_weight, split_dev
from .zoo import train

SEED, MAX_FPR = 42, 0.01
MODEL = "tfidf-logreg-C0.5"  # version précédente
FOLDS = ("ceas", "enron_ham", "bilingual", "phishing_pot", "nazario")
FOLD_SAMPLE = 800


@dataclass(frozen=True)
class Config:
    templates: bool = True
    template_weight: float = 4.0
    arabic_weight: float = 3.0
    model: str = "tfidf-logreg"
    synthetic_weight: float = SYNTHETIC_WEIGHT


REFERENCE = Config(templates=False, arabic_weight=1.0, model=MODEL)
SIMPLE = Config(template_weight=1.0, arabic_weight=1.0, model=MODEL)
CANDIDATES: dict[str, Config] = {
    "reference (version précédente)": REFERENCE,
    "+ modèles, poids 1": SIMPLE,
    "+ modèles, poids 4": replace(SIMPLE, template_weight=4.0),
    "+ modèles 1, arabe réel 3": replace(SIMPLE, arabic_weight=3.0),
    "+ modèles 4, arabe réel 3": replace(SIMPLE, template_weight=4.0, arabic_weight=3.0),
    "+ modèles 4, arabe réel 6": replace(SIMPLE, template_weight=4.0, arabic_weight=6.0),
    "+ modèles 4, arabe 3, C=4 (retenu)": Config(),
    "+ modèles 4, C=4": Config(arabic_weight=1.0),
    "+ modèles 4, arabe 3, C=4, synth. 16": Config(synthetic_weight=16.0),
}


def source_of(row: dict) -> str:
    name = str(row.get("source", ""))
    return "modeles" if is_template(row) else name.removeprefix("external:") if name.startswith("external:") else "synth"


def fit(config: Config, excluded: str | None = None):
    rows = load_synthetic("train") + [r for r in load_external("train") if (config.templates or not is_template(r)) and source_of(r) != excluded]
    weights = [row_weight(r, config.synthetic_weight, config.template_weight, config.arabic_weight) for r in rows]
    return train(config.model, [model_text(r) for r in rows], [r["label"] for r in rows], SEED, weights)


def evaluate(config: Config, mode: str) -> tuple[dict[str, list[tuple[float, int]]], float]:
    """(scores par groupe, seuil calibré comme dans ``select_best``)."""
    dev = load_synthetic("dev") + load_external("dev")
    cal, report = split_dev([r for r in dev if not is_template(r)], SEED)
    report += [r for r in dev if is_template(r)]
    pipe = fit(config)
    threshold = calibrate_threshold(predict(pipe, cal), [r["label"] for r in cal], MAX_FPR)
    groups: dict[str, list[tuple[float, int]]] = {}
    for r, s in zip(report, predict(pipe, report), strict=True):
        groups.setdefault(f"{source_of(r)}/{r.get('lang', '?')}", []).append((s, r["label"]))
    if mode == "loso":
        everything = load_external("train") + load_external("dev")
        for fold in FOLDS:
            held = [r for r in everything if source_of(r) == fold]
            chosen = [r for label in (0, 1) for r in [x for x in held if x["label"] == label][:FOLD_SAMPLE]]
            if chosen:
                groups[f"retire:{fold}"] = list(zip(predict(fit(config, excluded=fold), chosen), [r["label"] for r in chosen], strict=True))
    return groups, threshold


def rates(groups: dict, threshold: float) -> tuple[float, float, dict, dict]:
    recall, fpr = {}, {}
    for name, rows in groups.items():
        for label, out in ((1, recall), (0, fpr)):
            values = [s for s, y in rows if y == label]
            if len(values) >= 10:  # un groupe minuscule ne doit pas peser autant qu'un grand
                out[name] = sum(s >= threshold for s in values) / len(values)
    return sum(recall.values()) / len(recall), sum(fpr.values()) / len(fpr), recall, fpr


def threshold_for_recall(groups: dict, target: float) -> float:
    low, high = 0.0, 1.0
    for _ in range(40):
        middle = (low + high) / 2
        if rates(groups, middle)[0] >= target - 1e-9:
            low = middle
        else:
            high = middle
    return low


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=("in", "loso"), default="in")
    ap.add_argument("--only", help="noms séparés par « ; » (la référence est toujours mesurée)")
    a = ap.parse_args(argv)
    wanted = set(a.only.split(";")) if a.only else set(CANDIDATES)
    target = None
    for i, (name, config) in enumerate(CANDIDATES.items()):
        if i and name not in wanted:
            continue
        groups, threshold = evaluate(config, a.mode)
        recall, fpr, _, _ = rates(groups, threshold)
        target = recall if target is None else target
        equal = threshold_for_recall(groups, target)
        _, fpr_equal, rec_g, fpr_g = rates(groups, equal)
        print(f"{name:<40} seuil {threshold:.3f} : rappel {recall:.4f} FP {fpr:.4f} | à détection égale : seuil {equal:.3f} FP {fpr_equal:.4f}", flush=True)
        print("   rappel", {k: round(v, 3) for k, v in sorted(rec_g.items())})
        print("   FP    ", {k: round(v, 3) for k, v in sorted(fpr_g.items())}, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
