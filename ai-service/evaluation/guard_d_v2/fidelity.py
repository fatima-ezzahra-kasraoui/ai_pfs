"""Fidélité de l'intégration : le détecteur de PRODUCTION (``DLP_NER=gliner``) donne-t-il exactement les détections mesurées
pour E4/E8 par le benchmark ? Comparaison sur les splits dev + calibration (le test n'est pas relu).

  HF_HUB_OFFLINE=1 python -m evaluation.guard_d_v2.fidelity
"""
from __future__ import annotations

import json
import os
import time

from .dataset import load
from .systems import build


def main() -> None:
    os.environ.setdefault("DLP_GUARD_D_VERSION", "v2")
    os.environ["DLP_E4_THRESHOLD"] = "0.75"
    from app.guards.output_guard import OutputGuard, try_load_ner

    os.environ["DLP_NER"] = "gliner"
    t0 = time.perf_counter()
    prod = OutputGuard(person_detector=try_load_ner())
    load_s = time.perf_counter() - t0
    bench = build(("E4",))["E4"].guard
    examples = [e for e in load() if e.split in {"dev", "calibration"}]
    diff = []
    for ex in examples:
        a = [(f.kind, f.start, f.end) for f in prod.find_full(ex.text)[0]]
        b = [(f.kind, f.start, f.end) for f in bench.find_full(ex.text)[0]]
        if a != b:
            diff.append(ex.id)
    out = {"examples": len(examples), "identical": len(examples) - len(diff), "different_ids": diff,
           "detector": getattr(prod.person_detector, "name", "?"), "load_s": round(load_s, 2)}
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
