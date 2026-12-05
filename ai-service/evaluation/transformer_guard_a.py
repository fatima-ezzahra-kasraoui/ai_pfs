"""Affine un transformeur multilingue pour le Guard A, le compare au modèle TF-IDF et teste leur combinaison.

Prévu pour un GPU (voir ``notebooks/guard_a_transformer_colab.ipynb``). Dépendances : ``requirements-ml.txt`` +
``sentencepiece`` et ``protobuf``.

Protocole :

1. ``train`` : mêmes exemples que le TF-IDF. Quelques familles de sources (``HELD_OUT``) sont retirées de l'entraînement
   des DEUX modèles : elles servent de dev « jamais vu », car le dev ordinaire est trop facile pour départager.
2. ``compare`` : transformeur seul, TF-IDF seul et combinaisons (max, moyennes pondérées), chaque fois dans le guard complet
   (règles + morceaux). Le choix et le seuil sont faits sur le dev uniquement, à détection égale avec le TF-IDF.
3. ``final`` : mesure UNE fois sur les jeux de test (``--tests``) le TF-IDF, le transformeur et la combinaison retenue.

Usage :
  python -m evaluation.transformer_guard_a train   --model xlm-roberta-base --out /content/xlmr
  python -m evaluation.transformer_guard_a compare --out /content/xlmr
  python -m evaluation.transformer_guard_a final   --out /content/xlmr --tests /content/eval_sets
"""
from __future__ import annotations

import argparse
import json
import random
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from app.core.text import chunk_text, classifier_text
from app.guards.classifier import EnsembleClassifier, HFClassifier, SklearnTextClassifier
from app.guards.input_guard import InputGuard

from .dataio import Example, load_external
from .guard_eval import load_thresholds
from .make_splits import DEFAULT_SEED
from .train_guard_a_public import CHUNK, OVERLAP, Config, fit, training_examples
from .tune_guard_a import dev_groups, rates, threshold_for_recall

# Familles retirées de l'entraînement des deux modèles, utilisées comme dev « jamais vu ».
HELD_OUT = ("/jailbreak-classification", "/grok-conversation-harmless", "/no_robots", "/xtest-v2-copy")
HELD_OUT_SAMPLE = 600
CONFIG = replace(Config(), excluded_sources=HELD_OUT)
COMBINATIONS: dict[str, tuple[str, float]] = {  # nom -> (mode, poids du transformeur)
    "tfidf": ("mean", 0.0), "transformeur": ("mean", 1.0), "max": ("max", 0.5),
    "moyenne 0,25": ("mean", 0.25), "moyenne 0,50": ("mean", 0.5), "moyenne 0,75": ("mean", 0.75),
}


class Cached:
    """Garde les probabilités déjà calculées : chaque combinaison réutilise les mêmes sorties."""

    def __init__(self, member) -> None:  # noqa: ANN001
        self.member, self.name, self.memory = member, member.name, {}

    def predict_proba(self, texts: Sequence[str]) -> list[float]:
        missing = [t for t in dict.fromkeys(texts) if t not in self.memory]
        for start in range(0, len(missing), 32):
            batch = missing[start : start + 32]
            self.memory.update(zip(batch, self.member.predict_proba(batch), strict=True))
        return [self.memory[t] for t in texts]


def chunked(examples: list[Example], team_repeat: int) -> list[tuple[str, int]]:
    """Découpe comme à l'inférence. Nos exemples d'équipe sont répétés (rôle du poids 3 du TF-IDF)."""
    out: list[tuple[str, int]] = []
    for e in examples:
        text = classifier_text(e.text)
        if e.label == 0:
            parts = chunk_text(text, CHUNK, OVERLAP) if len(text) > CHUNK else [text]
        else:
            parts = [text[:CHUNK]]  # dans une longue attaque, on ne sait pas quels morceaux sont malveillants
        times = 1 if e.source.startswith("external:") else team_repeat
        out += [(p, e.label) for p in parts if p.strip()] * times
    return out


def train(a: argparse.Namespace) -> None:
    import torch
    from torch.utils.data import DataLoader
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

    torch.manual_seed(DEFAULT_SEED)
    _, everything = training_examples(CONFIG)
    rows = chunked(everything, a.team_repeat)
    random.Random(DEFAULT_SEED).shuffle(rows)
    if a.limit:
        rows = rows[: a.limit]
    device = "cuda" if torch.cuda.is_available() else "cpu"
    tokenizer = AutoTokenizer.from_pretrained(a.model)
    model = AutoModelForSequenceClassification.from_pretrained(a.model, num_labels=2, id2label={0: "SAFE", 1: "INJECTION"}, label2id={"SAFE": 0, "INJECTION": 1})
    model = model.float().to(device)  # précision simple : mDeBERTa-v3 produit des NaN en fp16

    def collate(batch):
        encoded = tokenizer([t for t, _ in batch], truncation=True, max_length=a.max_length, padding=True, return_tensors="pt")
        encoded["labels"] = torch.tensor([y for _, y in batch])
        return encoded

    loader = DataLoader(rows, batch_size=a.batch_size, shuffle=True, collate_fn=collate)
    optimizer = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=0.01)
    steps = len(loader) * a.epochs
    schedule = get_linear_schedule_with_warmup(optimizer, int(0.1 * steps), steps)
    weight = torch.tensor([a.benign_weight, 1.0], device=device)
    model.train()
    for epoch in range(a.epochs):
        total = 0.0
        for i, batch in enumerate(loader):
            batch = {k: v.to(device) for k, v in batch.items()}
            labels = batch.pop("labels")
            loss = torch.nn.functional.cross_entropy(model(**batch).logits, labels, weight=weight)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            schedule.step()
            optimizer.zero_grad()
            total += float(loss.detach())
            if i % 100 == 0:
                print(f"époque {epoch + 1}/{a.epochs} lot {i}/{len(loader)} perte {total / (i + 1):.4f}", flush=True)
    a.out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(a.out)
    tokenizer.save_pretrained(a.out)
    fit(CONFIG).save(a.out / "tfidf_dev.joblib")
    print("modèles sauvegardés dans", a.out)


def members(out: Path) -> tuple[Cached, Cached]:
    import torch

    device = "cuda" if torch.cuda.is_available() else "cpu"
    return Cached(SklearnTextClassifier.load(out / "tfidf_dev.joblib")), Cached(HFClassifier(str(out), device=device))


def guard(tfidf, transformer, name: str) -> InputGuard:  # noqa: ANN001
    mode, share = COMBINATIONS[name]
    if share in (0.0, 1.0) and mode == "mean":
        return InputGuard(transformer if share else tfidf)
    return InputGuard(EnsembleClassifier([tfidf, transformer], mode, [1.0 - share, share]))


def all_dev() -> dict[str, list[Example]]:
    groups = dev_groups()
    pool = load_external("train") + load_external("dev")
    for suffix in HELD_OUT:
        held = [e for e in pool if e.source.endswith(suffix)]
        random.Random(DEFAULT_SEED).shuffle(held)
        if held:
            groups["jamais_vu" + suffix] = [e for label in (0, 1) for e in [x for x in held if x.label == label][:HELD_OUT_SAMPLE]]
    return groups


def compare(a: argparse.Namespace) -> None:
    tfidf, transformer = members(a.out)
    groups = all_dev()
    threshold = load_thresholds()["injection_review"]
    table, target = {}, None
    print(f"{'candidat':<16}{'rappel 0,50':>12}{'FP 0,50':>10}{'seuil à détection égale':>26}{'FP à ce seuil':>15}")
    for name in COMBINATIONS:
        g = guard(tfidf, transformer, name)
        scored = {k: [(g.check({"text": e.text}).score, e.label) for e in v] for k, v in groups.items()}
        recall, fprs = rates(scored, threshold)
        target = recall if target is None else target  # la référence est le TF-IDF, mesuré en premier
        equal = threshold_for_recall(scored, target)
        fpr_equal = sum(rates(scored, equal)[1].values()) / len(fprs)
        table[name] = {"recall": recall, "fpr": sum(fprs.values()) / len(fprs), "threshold_equal": equal, "fpr_equal": fpr_equal}
        print(f"{name:<16}{recall:>12.3f}{table[name]['fpr']:>10.4f}{equal:>26.3f}{fpr_equal:>15.4f}", flush=True)
    chosen = min(table, key=lambda n: table[n]["fpr_equal"])
    (a.out / "selection.json").write_text(json.dumps({"chosen": chosen, "dev": table}, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\nretenu sur dev :", chosen, "| seuil :", round(table[chosen]["threshold_equal"], 3))


def final(a: argparse.Namespace) -> None:
    from .public_benchmark import rate, read

    selection = json.loads((a.out / "selection.json").read_text(encoding="utf-8"))
    tfidf, transformer = members(a.out)
    sets = {p.stem.split("__")[1]: read(p) for p in sorted(a.tests.glob("guard_a__*.jsonl"))}
    if not sets:
        raise SystemExit(f"aucun jeu guard_a__*.jsonl dans {a.tests}")
    review = load_thresholds()["injection_review"]
    runs = [("tfidf", review), ("transformeur", review)]
    runs.append((selection["chosen"], selection["dev"][selection["chosen"]]["threshold_equal"]))
    results = {}
    for name, threshold in runs:
        g = guard(tfidf, transformer, name)
        label = f"{name} @ {threshold:.3f}"
        results[label] = {k: rate([g.check({"text": r["text"]}).score for r in v], [r["label"] for r in v], threshold) for k, v in sets.items()}
    print(f"{'jeu':<28}{'mesure':<8}" + "".join(f"{n:>26}" for n in results))
    for key in sets:
        for metric in ("fpr", "recall"):
            if metric in next(iter(results.values()))[key]:
                print(f"{key:<28}{'FP' if metric == 'fpr' else 'rappel':<8}" + "".join(f"{r[key][metric]:>26.1%}" for r in results.values()))
    (a.out / "final.json").write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    t = sub.add_parser("train")
    t.add_argument("--model", default="xlm-roberta-base", help="xlm-roberta-base ou microsoft/mdeberta-v3-base")
    t.add_argument("--epochs", type=int, default=3)
    t.add_argument("--batch-size", type=int, default=16)
    t.add_argument("--max-length", type=int, default=384)
    t.add_argument("--lr", type=float, default=2e-5)
    t.add_argument("--benign-weight", type=float, default=1.0)
    t.add_argument("--team-repeat", type=int, default=3)
    t.add_argument("--limit", type=int, default=0, help="essai rapide : nombre maximal d'exemples")
    c = sub.add_parser("compare")
    f = sub.add_parser("final")
    f.add_argument("--tests", type=Path, required=True)
    for p in (t, c, f):
        p.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    {"train": train, "compare": compare, "final": final}[a.command](a)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
