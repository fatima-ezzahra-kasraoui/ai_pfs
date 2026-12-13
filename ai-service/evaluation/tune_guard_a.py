"""Compare des réglages du Guard A sur le DÉVELOPPEMENT uniquement (aucun jeu de test n'est lu).

Deux mesures :

* ``in`` : dev habituel (mêmes sources que l'entraînement). Il est facile et ne voit PAS la sur-défense : une première
  sélection faite ainsi améliorait le dev mais dégradait des jeux de test jamais appris.
* ``loso`` (par défaut, utilisée pour choisir) : une famille de sources publiques est retirée de l'entraînement puis sert de
  dev. Cela imite un jeu jamais vu.

Dans les deux cas « à détection égale » : on cherche le seuil le plus haut qui garde le rappel moyen de la référence, puis on
compare les faux positifs moyens à ce seuil. Moyennes par groupe. Les groupes sont petits : un écart de quelques dixièmes de
point entre deux candidats n'est pas significatif.

Usage (après ``build_hardneg`` et ``build_public``) : python -m evaluation.tune_guard_a [--mode in|loso] [--only "a;b"]
"""
from __future__ import annotations

import argparse
import random
from dataclasses import replace

from app.guards.input_guard import InputGuard

from .dataio import Example, heldout_set, load_external, load_hardneg
from .guard_eval import load_thresholds
from .make_splits import DEFAULT_SEED
from .train_guard_a_public import Config, fit

REFERENCE = Config(c=30.0, team_share=0.5, hand_negatives=False, public_negatives=())
ALL = replace(REFERENCE, hand_negatives=True, public_negatives=("fabric", "darija"))  # toutes les données ajoutées, C=30
CANDIDATES: dict[str, Config] = {
    "reference": REFERENCE,
    "main": replace(REFERENCE, hand_negatives=True),
    "main+fabric+darija": ALL,
    "C=10 (retenu)": Config(),
    "C=80": replace(ALL, c=80.0),
    "C=80, équipe 0,3": replace(ALL, c=80.0, team_share=0.3),
    "C=30, équipe 0,3": replace(ALL, team_share=0.3),
    "sur-défense x3": replace(ALL, over_defense_weight=3.0),
    "sur-défense x6": replace(ALL, over_defense_weight=6.0),
    "classe normale 3": replace(ALL, benign_weight=3.0),
    "C=10, sur-défense x3": replace(ALL, c=10.0, over_defense_weight=3.0),
    "C=10, classe normale 3": replace(ALL, c=10.0, benign_weight=3.0),
}
# Familles de sources retirées tour à tour (mode loso).
FOLDS: dict[str, tuple[str, ...]] = {
    "surdefense": ("/over-defense", "/xtest-v2-copy"),
    "prompts_ordinaires": (":awesome-chatgpt-prompts", "/no_robots", "/grok-conversation-harmless"),
    "jailbreaks": ("/jailbreak-classification",),
    "consignes_longues": (":fabric", "/TaskTracker"),
    "injections": ("/prompt-injections", "/Prompt-Injection-Mixed-Techniques"),
}
FOLD_SAMPLE = 600  # exemples au plus par famille et par classe


def dev_groups() -> dict[str, list[Example]]:
    groups = {"interne": heldout_set(include_external=False), "hardneg": load_hardneg("hardneg_dev")}
    for e in load_external("dev"):
        groups.setdefault(e.id.split("-")[0], []).append(e)
    return groups


def loso_scores(config: Config) -> dict[str, list[tuple[float, int]]]:
    """Scores sur chaque famille retirée, par un modèle qui ne l'a pas apprise ; plus le dev interne (équipe, multilingue)."""
    pool = load_external("train") + load_external("dev")
    out = scores(fit(config), {"interne": heldout_set(include_external=False), "hardneg": load_hardneg("hardneg_dev"),
                               "darija": [e for e in load_external("dev") if e.id.startswith("darija")]})
    for name, suffixes in FOLDS.items():
        held = [e for e in pool if e.source.endswith(suffixes)]
        random.Random(DEFAULT_SEED).shuffle(held)
        chosen = [e for label in (0, 1) for e in [x for x in held if x.label == label][:FOLD_SAMPLE]]
        out.update(scores(fit(replace(config, excluded_sources=suffixes)), {name: chosen}))
    return out


def scores(model, groups: dict[str, list[Example]]) -> dict[str, list[tuple[float, int]]]:  # noqa: ANN001
    guard = InputGuard(model)
    return {name: [(guard.check({"text": e.text}).score, e.label) for e in examples] for name, examples in groups.items()}


def rates(scored: dict[str, list[tuple[float, int]]], threshold: float) -> tuple[float, dict[str, float]]:
    """(rappel moyen des groupes d'attaques, faux positifs par groupe)."""
    recalls, fprs = [], {}
    for name, rows in scored.items():
        positives = [s for s, y in rows if y]
        negatives = [s for s, y in rows if not y]
        if positives:
            recalls.append(sum(s >= threshold for s in positives) / len(positives))
        if negatives:
            fprs[name] = sum(s >= threshold for s in negatives) / len(negatives)
    return sum(recalls) / len(recalls), fprs


def threshold_for_recall(scored: dict[str, list[tuple[float, int]]], target: float) -> float:
    low, high = 0.0, 1.0
    for _ in range(40):
        middle = (low + high) / 2
        if rates(scored, middle)[0] >= target - 1e-9:
            low = middle
        else:
            high = middle
    return low


def mean(values) -> float:  # noqa: ANN001
    values = list(values)
    return sum(values) / len(values)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="noms de candidats séparés par « ; » (la référence est toujours mesurée)")
    ap.add_argument("--mode", choices=("in", "loso"), default="loso")
    a = ap.parse_args(argv)
    groups = dev_groups() if a.mode == "in" else {}
    base_threshold = load_thresholds()["injection_review"]
    wanted = set(a.only.split(";")) if a.only else set(CANDIDATES)
    target = None
    print(f"{'candidat':<36}{'rappel':>8}{'FP':>8}{'seuil à détection égale':>26}{'FP à ce seuil':>15}")
    for name, config in CANDIDATES.items():
        if name not in wanted and config != REFERENCE:
            continue
        scored = scores(fit(config), groups) if a.mode == "in" else loso_scores(config)
        recall, fprs = rates(scored, base_threshold)
        target = recall if target is None else target
        equal = threshold_for_recall(scored, target)
        print(f"{name:<36}{recall:>8.3f}{mean(fprs.values()):>8.3f}{equal:>26.3f}{mean(rates(scored, equal)[1].values()):>15.4f}", flush=True)
        print("    FP par groupe au seuil actuel :", {k: round(v, 3) for k, v in fprs.items()}, flush=True)
        print("    FP par groupe à détection égale :", {k: round(v, 3) for k, v in rates(scored, equal)[1].items()}, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
