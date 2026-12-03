"""Chargement des jeux phishing : synthétiques (versionnés) et réels importés (ignorés par Git)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.guards.phishing_features import to_model_text

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "phishing"
EXTERNAL_DIR = DATA_DIR / "external"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    # split("\n") et non splitlines() : de vrais e-mails contiennent U+2028 / \x0b / \x85, que splitlines() couperait en pleine chaîne JSON
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line.strip()]


def load_synthetic(split: str) -> list[dict[str, Any]]:
    rows = read_jsonl(DATA_DIR / f"{split}.jsonl")
    if not rows:
        raise FileNotFoundError(f"{DATA_DIR / (split + '.jsonl')} introuvable : lancer `python -m evaluation.phishing.build_data`")
    return rows


def load_external(part: str) -> list[dict[str, Any]]:
    """Parts réelles importées (``train`` | ``dev``). Le ``test`` réel n'est volontairement pas chargeable ici."""
    if part not in ("train", "dev"):
        raise ValueError("seuls train et dev réels sont lisibles pour la sélection ; le test réel reste intact")
    rows: list[dict[str, Any]] = []
    for path in sorted(EXTERNAL_DIR.glob(f"*_{part}.jsonl")) if EXTERNAL_DIR.exists() else []:
        rows += read_jsonl(path)
    return rows


def model_text(row: dict[str, Any]) -> str:
    return to_model_text(row.get("subject", ""), row.get("body", ""), row.get("sender", ""))


def origin(row: dict[str, Any]) -> str:
    return "external" if str(row.get("source", "")).startswith("external:") else "synthetic"
