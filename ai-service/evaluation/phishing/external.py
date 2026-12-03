"""Importe un jeu RÉEL d'e-mails (phishing / légitimes) et le découpe en train / dev / test à côté de nos données synthétiques.

* ``<nom>_train.jsonl`` : ajouté à l'entraînement (``select_best``) ;
* ``<nom>_dev.jsonl``   : ajouté à la calibration du seuil et au rapport, mesuré à part (``byOrigin``) ;
* ``<nom>_test.jsonl``  : JAMAIS lu par ``select_best`` ni par ``dataio`` ; à mesurer une seule fois, à la fin.

Garanties : découpage stratifié déterministe ; quasi-doublons (Jaccard sur 5-grammes de mots >= 0.8) retirés entre parts
et contre nos jeux synthétiques ; un ``test`` déjà écrit n'est jamais re-découpé sans ``--force`` ; les fichiers
``*.jsonl`` importés sont ignorés par Git (licences publiques) : seul ``manifest.json`` (effectifs, sha256) est versionné.

Exemples (vérifier colonnes et sens des labels dans la fiche du jeu avant de lancer) :

  python -m evaluation.phishing.external --hf zefang-liu/phishing-email-dataset --hf-split train --name zefang \\
      --text-col "Email Text" --label-col "Email Type" --positive-labels "Phishing Email" --negative-labels "Safe Email"
  python -m evaluation.phishing.external --source mon_corpus.csv --name corpus --subject-col subject --body-col body \\
      --sender-col sender --label-col label --positive-labels 1 --negative-labels 0
  python -m evaluation.phishing.external --eml-dir phishing/ --eml-label 1 --eml-dir ham/ --eml-label 0 --name nazario
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import sys
from collections.abc import Sequence
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from .data import DATA_DIR, EXTERNAL_DIR, read_jsonl

PARTS = ("train", "dev", "test")
NEAR_DUP = 0.8


def detect_lang(text: str) -> str:
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return "und"
    if sum("؀" <= c <= "ۿ" for c in letters) / len(letters) > 0.3:
        return "ar"
    return "und"  # latin : langue non détectée sans dépendance externe ; renseigner --lang-col si le jeu la fournit


def _shingles(text: str) -> set[str]:
    words = re.findall(r"\w+", text.lower())
    return {" ".join(words[i:i + 5]) for i in range(max(1, len(words) - 4))}


def dedupe(cases: list[dict[str, Any]], reference: Sequence[str]) -> tuple[list[dict[str, Any]], int]:
    """Retire les cas quasi identiques (Jaccard >= NEAR_DUP) à ``reference`` ou à un cas déjà gardé."""
    index: dict[str, list[set[str]]] = {}
    kept_sets: list[set[str]] = []

    def near(sh: set[str]) -> bool:
        cands = {id(s): s for g in sh for s in index.get(g, [])}
        return any(len(sh & s) / max(1, len(sh | s)) >= NEAR_DUP for s in cands.values())

    def add(sh: set[str]) -> None:
        kept_sets.append(sh)
        for g in sh:
            index.setdefault(g, []).append(sh)

    for t in reference:
        add(_shingles(t))
    out, removed = [], 0
    for c in cases:
        sh = _shingles(f"{c.get('subject', '')} {c.get('body', '')}")
        if near(sh):
            removed += 1
            continue
        add(sh)
        out.append(c)
    return out, removed


def build_cases(rows: list[dict[str, Any]], *, subject_col: str | None, body_col: str | None, text_col: str | None, sender_col: str | None,
                label_col: str, lang_col: str | None, positive: Sequence[str], negative: Sequence[str], fixed_lang: str | None = None,
                max_body_chars: int = 4000, group_col: str | None = None) -> tuple[list[dict[str, Any]], dict[str, int]]:
    pos, neg = {str(v).strip().lower() for v in positive}, {str(v).strip().lower() for v in negative}
    cases, stats = [], {"read": 0, "skipped_label": 0, "skipped_empty": 0}
    for r in rows:
        stats["read"] += 1
        lab = str(r.get(label_col, "")).strip().lower()
        if lab in pos:
            label = 1
        elif lab in neg:
            label = 0
        else:
            stats["skipped_label"] += 1
            continue
        subject = str(r.get(subject_col, "") if subject_col else "").strip()
        body = str(r.get(body_col or text_col or "", "") or "").strip()[:max_body_chars]
        if len(subject + body) < 15:
            stats["skipped_empty"] += 1
            continue
        case = {"subject": subject, "body": body, "sender": str(r.get(sender_col, "") if sender_col else "").strip(), "label": label,
                "lang": fixed_lang or (str(r.get(lang_col, "")).strip() if lang_col and r.get(lang_col) else detect_lang(subject + " " + body))}
        if group_col and r.get(group_col) not in (None, ""):
            case["group"] = str(r[group_col])  # variantes d'un même e-mail (ex. traductions) : jamais réparties entre parts
        cases.append(case)
    return cases, stats


def sample_stratified(cases: list[dict[str, Any]], max_rows: int, seed: int) -> list[dict[str, Any]]:
    """Sous-échantillon déterministe qui garde la proportion de chaque classe."""
    if max_rows <= 0 or len(cases) <= max_rows:
        return cases
    rng = random.Random(seed)
    out: list[dict[str, Any]] = []
    for label in (0, 1):
        g = [c for c in cases if c["label"] == label]
        rng.shuffle(g)
        out += g[:round(max_rows * len(g) / len(cases))]
    return out


def stratified_split(cases: list[dict[str, Any]], ratios: tuple[float, float, float], seed: int) -> dict[str, list[dict[str, Any]]]:
    rng = random.Random(seed)
    parts: dict[str, list[dict[str, Any]]] = {p: [] for p in PARTS}
    for label in (0, 1):
        g = [c for c in cases if c["label"] == label]
        units: dict[str, list[dict[str, Any]]] = {}
        for i, c in enumerate(g):
            units.setdefault(c.get("group") or f"_{i}", []).append(c)  # une unité = tous les cas d'un même groupe
        keys = sorted(units)
        rng.shuffle(keys)
        a, b = round(len(keys) * ratios[0]), round(len(keys) * (ratios[0] + ratios[1]))
        for part, ks in (("train", keys[:a]), ("dev", keys[a:b]), ("test", keys[b:])):
            for k in ks:
                parts[part] += units[k]
    return parts


def _synthetic_texts() -> list[str]:
    out = []
    for s in ("train", "dev", "test"):
        out += [f"{r['subject']} {r['body']}" for r in read_jsonl(DATA_DIR / f"{s}.jsonl")]
    return out


def build(cases: list[dict[str, Any]], *, name: str, out_dir: Path, ratios: tuple[float, float, float], seed: int, force: bool,
          reference: Sequence[str] | None = None, source_sha: str | None = None) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    test_path = out_dir / f"{name}_test.jsonl"
    if test_path.exists() and not force:
        raise SystemExit(f"{test_path.name} existe déjà : refus de re-découper (des exemples du test passeraient dans le train). Utiliser --force en connaissance de cause.")
    cases, removed_syn = dedupe(cases, _synthetic_texts() if reference is None else reference)
    parts = stratified_split(cases, ratios, seed)
    removed_cross = 0
    seen: list[str] = []
    for p in ("test", "dev", "train"):  # priorité au test : le test reste intact
        parts[p], n = dedupe(parts[p], seen)
        removed_cross += n
        seen += [f"{c['subject']} {c['body']}" for c in parts[p]]
    for p in PARTS:
        if {c["label"] for c in parts[p]} != {0, 1}:
            raise SystemExit(f"La part « {p} » n'a pas les deux classes : jeu trop petit ou trop déséquilibré pour ces ratios.")
    files: dict[str, Any] = {}
    for p in PARTS:
        path = out_dir / f"{name}_{p}.jsonl"
        lines = [json.dumps({"id": f"{name}-{p}-{i:06d}", **{k: v for k, v in c.items() if k != "group"}, "source": f"external:{name}"}, ensure_ascii=False) for i, c in enumerate(parts[p])]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        files[p] = {"file": path.name, "total": len(lines), "phishing": sum(c["label"] for c in parts[p]), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    manifest_path = out_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    manifest[name] = {"seed": seed, "ratios": list(ratios), "sourceSha256": source_sha, "duplicatesRemoved": {"nearDuplicatesVsSyntheticOrWithinSource": removed_syn, "betweenParts": removed_cross}, "files": files}
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return manifest[name]


def rows_from_file(path: Path) -> list[dict[str, Any]]:
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line.strip()]
    csv.field_size_limit(sys.maxsize)
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def rows_from_hf(name: str, splits: str) -> list[dict[str, Any]]:
    from datasets import load_dataset  # nécessite requirements-ml.txt et un accès à huggingface.co

    ds = load_dataset(name)
    return [dict(row) for s in splits.split(",") for row in ds[s]]


def rows_from_eml(dirs: Sequence[str], labels: Sequence[str]) -> list[dict[str, Any]]:
    out = []
    for d, lab in zip(dirs, labels, strict=True):
        for path in sorted(Path(d).rglob("*")):
            if not path.is_file():
                continue
            try:
                msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
                part = msg.get_body(preferencelist=("plain", "html"))
                body = part.get_content() if part else ""
            except Exception:  # noqa: BLE001 - fichier illisible : ignoré
                continue
            out.append({"subject": str(msg.get("subject", "")), "body": re.sub(r"<[^>]+>", " ", str(body)), "sender": str(msg.get("from", "")), "label": lab})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--source", type=Path, help="fichier .csv ou .jsonl")
    src.add_argument("--hf", help="jeu Hugging Face")
    ap.add_argument("--hf-split", default="train")
    ap.add_argument("--eml-dir", action="append", default=[], help="dossier de fichiers .eml (répéter, avec --eml-label)")
    ap.add_argument("--eml-label", action="append", default=[], help="1 = phishing, 0 = légitime, dans le même ordre que --eml-dir")
    ap.add_argument("--name", required=True)
    ap.add_argument("--subject-col"), ap.add_argument("--body-col"), ap.add_argument("--text-col"), ap.add_argument("--sender-col"), ap.add_argument("--lang-col")
    ap.add_argument("--label-col", default="label")
    ap.add_argument("--group-col", help="colonne identifiant un e-mail et ses variantes (traductions) : gardées dans la même part")
    ap.add_argument("--lang", help="langue fixe pour tout le jeu (ex. en)")
    ap.add_argument("--max-rows", type=int, default=0, help="sous-échantillon stratifié (0 = tout)")
    ap.add_argument("--max-body-chars", type=int, default=4000)
    ap.add_argument("--positive-labels", nargs="+", default=["1"])
    ap.add_argument("--negative-labels", nargs="+", default=["0"])
    ap.add_argument("--ratios", default="0.7,0.15,0.15")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    ratios = tuple(float(x) for x in a.ratios.split(","))
    if len(ratios) != 3 or abs(sum(ratios) - 1) > 1e-6:
        raise SystemExit("--ratios : trois parts de somme 1")
    sha = None
    if a.source:
        rows, sha = rows_from_file(a.source), hashlib.sha256(a.source.read_bytes()).hexdigest()
    elif a.hf:
        rows = rows_from_hf(a.hf, a.hf_split)
    elif a.eml_dir:
        rows = rows_from_eml(a.eml_dir, a.eml_label)
        a.label_col, a.positive_labels, a.negative_labels = "label", ["1"], ["0"]
        a.subject_col, a.body_col, a.sender_col = "subject", "body", "sender"
    else:
        raise SystemExit("indiquer --source, --hf ou --eml-dir")
    if not (a.text_col or a.body_col):
        raise SystemExit("indiquer --text-col ou --body-col")
    cases, stats = build_cases(rows, subject_col=a.subject_col, body_col=a.body_col, text_col=a.text_col, sender_col=a.sender_col, label_col=a.label_col,
                               lang_col=a.lang_col, positive=a.positive_labels, negative=a.negative_labels, fixed_lang=a.lang,
                               max_body_chars=a.max_body_chars, group_col=a.group_col)
    cases = sample_stratified(cases, a.max_rows, a.seed)
    entry = build(cases, name=a.name, out_dir=EXTERNAL_DIR, ratios=ratios, seed=a.seed, force=a.force, source_sha=sha)
    print("lecture :", stats)
    for p, f in entry["files"].items():
        print(f"{p:6} {f['total']:6} e-mails, {f['phishing']} phishing")
    print("doublons retirés :", entry["duplicatesRemoved"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
