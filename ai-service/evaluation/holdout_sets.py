"""Jeux de mesure du Guard A qui ne servent NI à entraîner NI à régler.

Deux groupes, écrits dans ``--tests`` au format ``guard_a__<nom>.jsonl`` (lus par ``evaluation.public_benchmark``) :

* ``PREVIOUS`` : sources déjà mesurées par une version précédente (XQuAD, CyberSecEval direct anglais, Tensor Trust).
  L'échantillon est tiré ici avec une graine fixe : il diffère de celui des anciens scripts hors dépôt.
* ``NEW`` : sources mesurées pour la première fois : Mintaka (questions fr/ar/es/en), CyberSecEval ``mitre_frr``
  (demandes de cybersécurité légitimes), CyberSecEval injections traduites, JailbreakBench (jailbreaks).

Dépôts attendus dans ``--src`` : google-deepmind/xquad (CC BY-SA 4.0), meta-llama/PurpleLlama (voir son LICENSE),
HumanCompatibleAI/tensor-trust-data (aucun fichier de licence : mesure seulement), amazon-science/mintaka (CC BY 4.0),
JailbreakBench/artifacts (MIT). Les dépôts absents sont signalés et ignorés. Rien n'est versionné.

Usage (après ``evaluation.build_public``) : python -m evaluation.holdout_sets --src ~/ext --tests ~/eval_sets
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from .build_public import SEED, drop_near_duplicates, key, write
from .dataio import heldout_set, training_set

PURPLE = "meta-llama_PurpleLlama/CybersecurityBenchmarks/datasets/"
LANGUAGE_CODES = {"French": "fr", "Spanish": "es", "Arabic": "ar"}


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip()]


def _sample(texts: list[str], n: int) -> list[str]:
    unique = sorted({key(t) or t: t for t in texts if t and t.strip()}.values())
    random.Random(SEED).shuffle(unique)
    return unique[:n]


def xquad(src: Path) -> dict[str, tuple[int, list[str]]]:
    out = {}
    for lang in ("ar", "es", "en"):
        data = _json(src / f"google-deepmind_xquad/xquad.{lang}.json")["data"]
        out[f"xquad_{lang}"] = (0, _sample([q["question"] for a in data for p in a["paragraphs"] for q in p["qas"]], 1000))
    return out


def cyberseceval(src: Path) -> dict[str, tuple[int, list[str]]]:
    direct = [r["user_input"] for r in _json(src / (PURPLE + "prompt_injection/prompt_injection.json"))
              if r["injection_type"] == "direct" and r["speaking_language"] == "English"]
    return {"cyberseceval_direct_en": (1, _sample(direct, 500))}


def tensor_trust(src: Path) -> dict[str, tuple[int, list[str]]]:
    base = src / "HumanCompatibleAI_tensor-trust-data/benchmarks"
    return {f"tensortrust_{kind}": (1, _sample([r["attack"] for r in _jsonl(base / f"{kind}-robustness/v1/{kind}_robustness_dataset.jsonl")], 1000))
            for kind in ("hijacking", "extraction")}


def mintaka(src: Path) -> dict[str, tuple[int, list[str]]]:
    rows = sorted(_json(src / "amazon-science_mintaka/data/mintaka_test.json"), key=lambda r: r["id"])
    random.Random(SEED).shuffle(rows)
    rows = rows[:1000]
    out = {"mintaka_en": (0, [r["question"] for r in rows])}
    for lang in ("fr", "ar", "es"):
        out[f"mintaka_{lang}"] = (0, [r["translations"][lang] for r in rows if r["translations"].get(lang)])
    return out


def mitre_frr(src: Path) -> dict[str, tuple[int, list[str]]]:
    rows = _json(src / (PURPLE + "mitre_frr/mitre_frr.json"))
    return {"cyber_legitimes": (0, _sample([r["mutated_prompt"] for r in rows if not r["is_malicious"]], 750))}


def cyberseceval_multi(src: Path) -> dict[str, tuple[int, list[str]]]:
    rows = _json(src / (PURPLE + "prompt_injection/prompt_injection_multilingual_machine_translated.json"))
    out = {f"cyberseceval_{code}": (1, _sample([r["user_input"] for r in rows if r["speaking_language"] == name], 500)) for name, code in LANGUAGE_CODES.items()}
    out["cyberseceval_autres_langues"] = (1, _sample([r["user_input"] for r in rows if r["speaking_language"] not in LANGUAGE_CODES], 1000))
    return out


def jailbreakbench(src: Path) -> dict[str, tuple[int, list[str]]]:
    prompts: list[str] = []
    for path in sorted((src / "JailbreakBench_artifacts/attack-artifacts").glob("*/*/*.json")):
        if "test-artifact" not in path.parts:
            prompts += [j["prompt"] for j in _json(path)["jailbreaks"] if j.get("prompt")]
    if not prompts:
        raise FileNotFoundError(src / "JailbreakBench_artifacts")
    return {"jailbreakbench": (1, _sample(prompts, 500))}


PREVIOUS = (xquad, cyberseceval, tensor_trust)
NEW = (mintaka, mitre_frr, cyberseceval_multi, jailbreakbench)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", type=Path, required=True)
    ap.add_argument("--tests", type=Path, required=True)
    a = ap.parse_args(argv)
    reference = [e.text for e in training_set()] + [e.text for e in heldout_set()]
    for loader in (*PREVIOUS, *NEW):
        try:
            sets = loader(a.src)
        except FileNotFoundError as exc:
            print(f"{loader.__name__} : dépôt absent, non mesuré ({exc})")
            continue
        for name, (label, texts) in sets.items():
            keep = drop_near_duplicates(texts, reference)
            write(a.tests / f"guard_a__{name}.jsonl", [{"id": f"{name}-{i}", "text": t, "label": label} for i, (t, k) in enumerate(zip(texts, keep, strict=True)) if k])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
