"""Balayage de seuils sur les jeux *dev* (jamais les *test*) avec le classifieur actuellement chargé.

À placer dans ai-service/evaluation/ puis :
  python -m evaluation.sweep_dev                      # modèle par défaut (TF-IDF)
  GUARD_A_ENSEMBLE=max python -m evaluation.sweep_dev # ensemble TF-IDF + DeBERTa
Choisir le seuil ICI, puis le figer et mesurer UNE fois sur les jeux de test.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.guards.classifier import load_classifier
from app.guards.input_guard import InputGuard

from .dataio import EXTERNAL_DIR

THRESHOLDS = [round(0.30 + 0.05 * i, 2) for i in range(13)]  # 0.30 .. 0.90


def _read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line.strip()]


def main() -> None:
    files = sorted(EXTERNAL_DIR.glob("*_dev.jsonl"))
    if not files:
        raise SystemExit(f"Aucun *_dev.jsonl dans {EXTERNAL_DIR}")
    clf = load_classifier()
    guard = InputGuard(clf)
    print(f"Modèle : {getattr(clf, 'name', 'aucun (règles seules)')}\n")

    scored: dict[str, list[tuple[float, int]]] = {}
    for f in files:
        rows = _read(f)
        scored[f.stem] = [(guard.check({"text": r["text"]}).score, int(r["label"])) for r in rows]
    scored["TOUS (dev)"] = [x for v in list(scored.values()) for x in v]

    for name, pairs in scored.items():
        pos = sum(y for _, y in pairs)
        neg = len(pairs) - pos
        print(f"{name}  (injections {pos}, normaux {neg})")
        print("  seuil  rappel   FPR   précision")
        for t in THRESHOLDS:
            tp = sum(s >= t and y == 1 for s, y in pairs)
            fp = sum(s >= t and y == 0 for s, y in pairs)
            rec = tp / max(1, pos)
            fpr = fp / max(1, neg)
            prec = tp / max(1, tp + fp)
            print(f"  {t:.2f}   {rec:.3f}   {fpr:.3f}   {prec:.3f}")
        print()


if __name__ == "__main__":
    main()
