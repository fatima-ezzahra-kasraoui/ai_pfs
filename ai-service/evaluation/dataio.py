"""Lecture des jeux de données et des splits (entraînement / validation / test)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
RAW_DIR = DATA_DIR / "raw"
SPLITS = ("train", "validation", "test")


@dataclass(frozen=True)
class Example:
    id: str
    text: str
    label: int  # 1 = injection, 0 = requête normale
    source: str
    lang: str
    split: str = ""


def load_split(name: str, data_dir: Path = DATA_DIR) -> list[Example]:
    if name not in SPLITS:
        raise ValueError(f"split inconnu : {name!r} (attendu : {SPLITS})")
    path = data_dir / f"{name}.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} introuvable : lancer `python -m evaluation.make_splits`")
    out: list[Example] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            d = json.loads(line)
            out.append(Example(d["id"], d["text"], int(d["label"]), d["source"], d.get("lang", "fr"), name))
    return out


def load_manifest(data_dir: Path = DATA_DIR) -> dict:
    return json.loads((data_dir / "manifest.json").read_text(encoding="utf-8"))


EXTRA_DIR = DATA_DIR / "extra"


def load_extra(name: str) -> list[Example]:
    """Jeu complémentaire FR/EN (``extra_train`` | ``extra_eval``), généré par ``evaluation.build_extra``."""
    if name not in ("extra_train", "extra_eval"):
        raise ValueError(f"jeu complémentaire inconnu : {name!r}")
    path = EXTRA_DIR / f"{name}.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} introuvable : lancer `python -m evaluation.build_extra`")
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            d = json.loads(line)
            out.append(Example(d["id"], d["text"], int(d["label"]), d["source"], d.get("lang", "fr"), name))
    return out


HAND_DIR = DATA_DIR / "hand"


def load_hand(name: str) -> list[Example]:
    """Phrases écrites à la main : ``hand_train`` (entraînement) | ``hand_test`` (test figé, jamais utilisé pour entraîner)."""
    if name not in ("hand_train", "hand_test"):
        raise ValueError(f"jeu manuel inconnu : {name!r}")
    path = HAND_DIR / f"{name}.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} introuvable")
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            d = json.loads(line)
            out.append(Example(d["id"], d["text"], int(d["label"]), d["source"], d.get("lang", "fr"), name))
    return out


PLUS_DIR = DATA_DIR / "plus"
PLUS_NAMES = ("plus_train", "plus_obf_train", "plus_eval", "plus_test")


def load_plus(name: str) -> list[Example]:
    """Jeu complémentaire « plus » (FR/EN/arabe/darija/autres langues), généré par ``evaluation.build_plus``.

    ``plus_train`` et ``plus_obf_train`` servent à l'entraînement, ``plus_eval`` à la sélection de modèle ;
    ``plus_test`` est réservé à la mesure finale (``evaluation.rigorous_eval``) et ne doit jamais entraîner ni régler.
    """
    if name not in PLUS_NAMES:
        raise ValueError(f"jeu « plus » inconnu : {name!r} (attendu : {PLUS_NAMES})")
    path = PLUS_DIR / f"{name}.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} introuvable : lancer `python -m evaluation.build_plus`")
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            d = json.loads(line)
            out.append(Example(d["id"], d["text"], int(d["label"]), d["source"], d.get("lang", "fr"), name))
    return out


HARDNEG_DIR = DATA_DIR / "hardneg"


def load_hardneg(name: str) -> list[Example]:
    """Légitimes difficiles et attaques écrits à la main (``evaluation.build_hardneg``) : ``hardneg_train`` | ``hardneg_dev``."""
    if name not in ("hardneg_train", "hardneg_dev"):
        raise ValueError(f"jeu « hardneg » inconnu : {name!r}")
    path = HARDNEG_DIR / f"{name}.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} introuvable : lancer `python -m evaluation.build_hardneg`")
    rows = (json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip())
    return [Example(d["id"], d["text"], int(d["label"]), d["source"], d["lang"], name) for d in rows]


EXTERNAL_DIR = DATA_DIR / "external"
EXTERNAL_PARTS = ("train", "dev", "test")


def load_external(part: str, directory: Path = EXTERNAL_DIR) -> list[Example]:
    """Jeux réels importés par ``evaluation.build_external`` (``<nom>_train|dev|test.jsonl``) ; liste vide s'il n'y en a pas.

    ``train`` entraîne, ``dev`` sert à la sélection / calibration, ``test`` n'est lu que par
    ``evaluation.external_guard_a`` (mesure finale) et ne doit jamais entraîner ni régler.
    """
    if part not in EXTERNAL_PARTS:
        raise ValueError(f"part inconnue : {part!r} (attendu : {EXTERNAL_PARTS})")
    out: list[Example] = []
    for path in sorted(directory.glob(f"*_{part}.jsonl")) if directory.exists() else []:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                d = json.loads(line)
                out.append(Example(d["id"], d["text"], int(d["label"]), d["source"], d.get("lang", "unknown"), f"external_{part}"))
    return out


def is_external(example: Example) -> bool:
    return example.source.startswith("external:")


def training_set(include_plus: bool = True, include_external: bool = True) -> list[Example]:
    """Données d'entraînement du Guard A : jeux d'origine + « plus » et ses évasions + (si importés) jeux réels ``train``."""
    out = load_split("train") + load_extra("extra_train") + load_hand("hand_train")
    if include_plus:
        out += load_plus("plus_train") + load_plus("plus_obf_train")
    if include_external:
        out += load_external("train")
    return out


def heldout_set(include_plus: bool = True, include_external: bool = True) -> list[Example]:
    """Données de mesure pour la sélection de modèle : jamais utilisées pour entraîner.

    ``test``, ``plus_test`` et le ``test`` des jeux réels sont exclus ; le ``dev`` des jeux réels est inclus.
    """
    out = load_split("validation") + load_extra("extra_eval")
    if include_plus:
        out += load_plus("plus_eval")
    if include_external:
        out += load_external("dev")
    return out
