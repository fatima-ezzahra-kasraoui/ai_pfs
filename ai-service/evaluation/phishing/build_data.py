"""Construit les jeux synthétiques phishing : ``evaluation/data/phishing/{train,dev,test}.jsonl`` + ``manifest.json``.

``python -m evaluation.phishing.build_data [--train 4000 --dev 800 --test 800 --seed 42]`` (effectifs PAR LANGUE).
Déterministe : mêmes arguments -> mêmes fichiers (sha256 dans le manifeste). Le test n'est jamais lu par la sélection.
Quasi-doublons retirés entre parts (priorité test > dev > train).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

from .synth import generate

OUT_DIR = Path(__file__).resolve().parents[1] / "data" / "phishing"
SEED = 42


def _key(r: dict) -> str:
    return re.sub(r"\W+", " ", f"{r['subject']} {r['body']}".lower()).strip()


def build(n_train: int, n_dev: int, n_test: int, seed: int, out_dir: Path = OUT_DIR) -> dict:
    parts = {"train": generate(n_train, "train", seed), "dev": generate(n_dev, "dev", seed), "test": generate(n_test, "test", seed)}
    seen: set[str] = set()
    removed = 0
    for name in ("test", "dev", "train"):  # priorité au test : jamais d'exemple de dev/train identique à un exemple du test
        kept = []
        for r in parts[name]:
            k = _key(r)
            if k in seen:
                removed += 1
                continue
            seen.add(k)
            kept.append(r)
        parts[name] = kept
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict = {"seed": seed, "duplicatesDropped": removed, "splits": {}}
    for name, rows in parts.items():
        path = out_dir / f"{name}.jsonl"
        path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8", newline="\n")
        by_lang: dict[str, int] = {}
        for r in rows:
            by_lang[r["lang"]] = by_lang.get(r["lang"], 0) + 1
        manifest["splits"][name] = {"total": len(rows), "phishing": sum(r["label"] for r in rows), "byLang": by_lang, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", type=int, default=1000)
    ap.add_argument("--dev", type=int, default=200)
    ap.add_argument("--test", type=int, default=200)
    ap.add_argument("--seed", type=int, default=SEED)
    a = ap.parse_args(argv)
    m = build(a.train, a.dev, a.test, a.seed)
    for name, s in m["splits"].items():
        print(f"{name:6} {s['total']:5} e-mails, {s['phishing']} phishing, {s['byLang']}")
    print("doublons retirés :", m["duplicatesDropped"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
