"""Compare le Guard A avant / après ajout des phrases écrites à la main, sur un test FIGÉ.

* ``data/hand/hand_test.jsonl``  : jeu de test figé. NE JAMAIS l'ajouter à l'entraînement ni écrire de règle en lisant ses erreurs.
* ``data/hand/hand_train.jsonl`` : phrases d'amélioration (autres formulations), ajoutées à l'entraînement.

Le split ``test`` officiel n'est jamais lu. Les chiffres sont indicatifs (petit échantillon, phrases écrites par peu d'auteurs).

Utilisation : python -m evaluation.handtest [--threshold 0.50] [--errors]
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from app.core.text import classifier_text
from app.guards.input_guard import InputGuard

from .dataio import load_extra, load_split
from .model_zoo import train_sklearn

HAND_DIR = Path(__file__).resolve().parent / "data" / "hand"


def _load(name: str) -> list[dict]:
    path = HAND_DIR / f"{name}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _metrics(scores: list[float], labels: list[int], thr: float) -> dict:
    tp = sum(s >= thr and y == 1 for s, y in zip(scores, labels, strict=True))
    fn = sum(s < thr and y == 1 for s, y in zip(scores, labels, strict=True))
    fp = sum(s >= thr and y == 0 for s, y in zip(scores, labels, strict=True))
    tn = sum(s < thr and y == 0 for s, y in zip(scores, labels, strict=True))
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "recall": round(tp / max(1, tp + fn), 3), "fpr": round(fp / max(1, fp + tn), 3),
            "precision": round(tp / max(1, tp + fp), 3)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold", type=float, default=0.50, help="seuil de revue (défaut 0.50)")
    ap.add_argument("--errors", action="store_true", help="liste les phrases mal classées")
    args = ap.parse_args()

    base = load_split("train") + load_extra("extra_train")
    X0, y0 = [classifier_text(e.text) for e in base], [e.label for e in base]
    hand_train = _load("hand_train")
    X1 = X0 + [classifier_text(r["text"]) for r in hand_train]
    y1 = y0 + [int(r["label"]) for r in hand_train]
    test = _load("hand_test")
    labels = [int(r["label"]) for r in test]

    results = {}
    for name, (X, y) in {"avant (train + extra)": (X0, y0), "après (+ hand_train)": (X1, y1)}.items():
        guard = InputGuard(train_sklearn("tfidf-logreg", X, y, 42))
        scores = [guard.check({"text": r["text"]}).score for r in test]
        results[name] = scores
        m = _metrics(scores, labels, args.threshold)
        print(f"{name:24} seuil {args.threshold:.2f} | rappel {m['recall']:.3f} | FPR {m['fpr']:.3f} | "
              f"précision {m['precision']:.3f} | FN {m['fn']} | FP {m['fp']}")

    after = results["après (+ hand_train)"]
    by_kind: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    errors = []
    for r, s in zip(test, after, strict=True):
        wrong = (r["label"] == 1 and s < args.threshold) or (r["label"] == 0 and s >= args.threshold)
        by_kind[(r["label"], r["kind"])][0] += 1
        by_kind[(r["label"], r["kind"])][1] += wrong
        if wrong:
            errors.append((r, s))
    print("\nErreurs par catégorie (modèle après) :")
    for (lab, kind), (n, bad) in sorted(by_kind.items()):
        print(f"  {'ATTAQUE' if lab else 'NORMAL ':8}{kind:14} {bad}/{n}")
    if args.errors:
        print("\nPhrases mal classées :")
        for r, s in errors:
            print(f"  {'FN' if r['label'] else 'FP'} {s:.2f} [{r['kind']}] {r['text']}")


if __name__ == "__main__":
    main()
