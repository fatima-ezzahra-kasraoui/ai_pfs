"""Importe un jeu réel et le découpe en ``train / dev / test`` pour le MÉLANGER à nos données synthétiques.

Rôle de chaque part (le mélange concerne l'entraînement ; la mesure reste séparée) :

* ``<nom>_train.jsonl`` : ajouté à l'entraînement du Guard A, à côté de ``train``, ``extra_train``, ``hand_train``,
  ``plus_train`` (voir ``dataio.training_set``) ;
* ``<nom>_dev.jsonl``   : ajouté aux données de sélection de modèle / calibration du seuil
  (``dataio.heldout_set``), rapporté à part de nos données synthétiques (``byOrigin``) ;
* ``<nom>_test.jsonl``  : JAMAIS lu pour entraîner ni régler ; mesuré uniquement par
  ``python -m evaluation.external_guard_a --source .../<nom>_test.jsonl``.

Garanties :

* découpage stratifié (même part d'injections dans chaque part), déterministe (graine) ;
* quasi-doublons (Jaccard 5-grammes >= 0.8) retirés contre TOUS nos jeux (aucune fuite vers nos mesures
  synthétiques) et entre les trois parts (aucune fuite train -> test) ;
* chaque exemple porte ``source = "external:<nom>"`` : on peut toujours retirer ou pondérer cette source ;
* un ``test`` déjà écrit n'est jamais re-découpé en silence (``--force`` explicite) : sinon des exemples
  du test passeraient dans le train sans qu'on le voie ;
* les fichiers générés sont ignorés par Git (licence des jeux publics) : le dépôt ne garde que ce script, la
  commande et ``manifest.json`` (sha256, effectifs) ; chacun régénère les données à l'identique.

Exemples :

  python -m evaluation.build_external --hf deepset/prompt-injections --hf-split train,test --name deepset
  python -m evaluation.build_external --source jeu.csv --name yanismiraoui --text-col prompt --label-col label \\
      --positive-labels 1 --negative-labels 0
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .dataio import DATA_DIR, EXTERNAL_DIR
from .external_guard_a import NEAR_DUP, _rows_from_file, _rows_from_hf, _sha256, _slug, _split_list, build_cases, dedupe
from .make_splits import DEFAULT_SEED
from .rigorous_eval import load_training_texts

PARTS = ("train", "dev", "test")


def parse_ratios(value: str) -> tuple[float, float, float]:
    parts = [float(v) for v in value.split(",")]
    if len(parts) != 3 or any(p <= 0 for p in parts) or abs(sum(parts) - 1.0) > 1e-6:
        raise SystemExit("--ratios : trois parts strictement positives de somme 1, ex. 0.6,0.2,0.2")
    return parts[0], parts[1], parts[2]


def stratified_split(cases: Sequence[dict[str, Any]], ratios: tuple[float, float, float], seed: int) -> dict[str, list[dict[str, Any]]]:
    """Découpe en train/dev/test en gardant la même proportion d'injections dans chaque part."""
    rng = random.Random(seed)
    parts: dict[str, list[dict[str, Any]]] = {p: [] for p in PARTS}
    for label in (0, 1):
        group = [c for c in cases if c["label"] == label]
        rng.shuffle(group)
        n_train = round(len(group) * ratios[0])
        n_dev = round(len(group) * ratios[1])
        parts["train"] += group[:n_train]
        parts["dev"] += group[n_train:n_train + n_dev]
        parts["test"] += group[n_train + n_dev:]
    for p in PARTS:
        parts[p].sort(key=lambda c: c["id"])
    return parts


def cross_dedupe(parts: dict[str, list[dict[str, Any]]]) -> tuple[dict[str, list[dict[str, Any]]], int]:
    """Retire d'un côté les quasi-doublons entre parts : priorité test > dev > train (le test reste intact)."""
    removed = 0
    kept: dict[str, list[dict[str, Any]]] = {"test": parts["test"]}
    for name in ("dev", "train"):
        ref = [c["text"] for part in kept.values() for c in part]
        survivors, info = dedupe(parts[name], ref)
        removed += info["overlap_with_ours"]
        kept[name] = survivors
    return {p: kept[p] for p in PARTS}, removed


def _other_reference_texts(out_dir: Path) -> list[str]:
    """Textes de tous nos jeux (hors jeux externes) : train, validation, test, extra, hand, plus."""
    skip = {p.resolve() for p in out_dir.rglob("*.jsonl")} if out_dir.exists() else set()
    return load_training_texts(DATA_DIR, skip=skip)


def build(
    rows: list[dict[str, Any]], *, name: str, out_dir: Path, text_col: str, label_col: str, positive: Sequence[str], negative: Sequence[str],
    lang_col: str | None, ratios: tuple[float, float, float], seed: int, force: bool, reference_texts: Sequence[str] | None = None,
    source_sha: str | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    test_path = out_dir / f"{name}_test.jsonl"
    if test_path.exists() and not force:
        raise SystemExit(f"{test_path.name} existe déjà : refus de re-découper (le test serait mélangé au train). Utiliser --force en connaissance de cause.")

    cases, stats = build_cases(rows, text_col=text_col, label_col=label_col, lang_col=lang_col, positive=positive, negative=negative)
    reference = list(reference_texts) if reference_texts is not None else _other_reference_texts(out_dir)
    cases, removed = dedupe(cases, reference)
    parts, removed_cross = cross_dedupe(stratified_split(cases, ratios, seed))
    for p in PARTS:
        labels = {c["label"] for c in parts[p]}
        if labels != {0, 1}:
            raise SystemExit(f"La part « {p} » ne contient pas les deux classes : jeu trop petit ou trop déséquilibré pour ces ratios.")

    manifest_files: dict[str, Any] = {}
    for p in PARTS:
        path = out_dir / f"{name}_{p}.jsonl"
        lines = [
            json.dumps({"id": f"{name}-{p}-{i:05d}", "text": c["text"], "label": c["label"], "source": f"external:{name}", "lang": c["lang"]}, ensure_ascii=False)
            for i, c in enumerate(parts[p])
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        manifest_files[p] = {
            "file": path.name, "total": len(lines), "injection": sum(c["label"] for c in parts[p]),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    entry = {
        "seed": seed, "ratios": list(ratios), "sourceSha256": source_sha, "nearDuplicateJaccard": NEAR_DUP,
        "counts": {**stats, **removed, "crossPartDuplicates": removed_cross}, "files": manifest_files,
    }
    manifest_path = out_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    manifest[name] = entry
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return entry


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--source", type=Path, help="fichier local .jsonl/.json/.csv/.tsv/.parquet")
    src.add_argument("--hf", help="jeu Hugging Face, ex. deepset/prompt-injections (nécessite `pip install datasets`)")
    ap.add_argument("--hf-split", default="train", help="split(s) Hugging Face, séparés par des virgules (ex. train,test)")
    ap.add_argument("--name", help="nom court du jeu (défaut : déduit de la source)")
    ap.add_argument("--text-col", default="text")
    ap.add_argument("--label-col", default="label")
    ap.add_argument("--lang-col")
    ap.add_argument("--positive-labels", default="1")
    ap.add_argument("--negative-labels", default="0")
    ap.add_argument("--ratios", default="0.6,0.2,0.2", help="train,dev,test (somme 1)")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--force", action="store_true", help="autorise à re-découper un jeu déjà importé")
    ap.add_argument("--out-dir", type=Path, default=EXTERNAL_DIR)
    args = ap.parse_args(argv)

    if args.source:
        rows, dataset, sha = _rows_from_file(args.source), args.source.stem, _sha256(args.source)
    else:
        rows = [r for split in _split_list(args.hf_split) for r in _rows_from_hf(args.hf, split)]
        dataset, sha = args.hf, None
    name = _slug(args.name or dataset)
    entry = build(
        rows, name=name, out_dir=args.out_dir, text_col=args.text_col, label_col=args.label_col,
        positive=_split_list(args.positive_labels), negative=_split_list(args.negative_labels), lang_col=args.lang_col,
        ratios=parse_ratios(args.ratios), seed=args.seed, force=args.force, source_sha=sha,
    )
    print(f"Jeu externe « {name} » importé -> {args.out_dir}")
    print("  comptes :", entry["counts"])
    for p, f in entry["files"].items():
        print(f"  {p:<5} {f['total']:>5} ex. dont {f['injection']} injections ({f['file']})")
    print("Entraîner avec le mélange : python -m evaluation.select_best_model --force tfidf-logreg")
    print(f"Mesure finale réelle      : python -m evaluation.external_guard_a --source {args.out_dir / (name + '_test.jsonl')} --name {name}_test")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
