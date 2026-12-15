"""Tableau unique E1-E8 à partir des exécutions séparées (un processus par système : mémoire et chargement mesurés isolément).

  python -m evaluation.guard_d_v2.aggregate guard_d_v2_test_20261215_single_E*.json --out guard_d_v2_test_20261215_E1-E8
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .run import RESULTS_DIR


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--calibration", default="calibration_20261215.json")
    args = ap.parse_args()
    systems: dict = {}
    meta: dict = {}
    for f in sorted(args.files):
        rep = json.loads((RESULTS_DIR / f).read_text(encoding="utf-8"))
        meta = {k: rep[k] for k in ("split", "n", "date", "machine")}
        systems.update(rep["systems"])
    systems = dict(sorted(systems.items()))
    cal_file = RESULTS_DIR / args.calibration
    cal = json.loads(cal_file.read_text(encoding="utf-8")) if cal_file.exists() else {"systems": {}}
    for k, r in systems.items():  # seuils figés sur la calibration (les exécutions antérieures n'enregistraient pas ``extra``)
        base = cal.get("e8_base") if k == "E8" else k
        if not (r.get("extra") or {}).get("threshold") and base in cal["systems"]:
            r["extra"] = {**(r.get("extra") or {}), "threshold": cal["systems"][base]["chosen"], **({"base": base} if k == "E8" else {})}
    head = ("| Système | Modèle | Seuil | P | R | Micro-F1 | Macro-F1 | P personne | R personne | F1 personne | FPR légitime | "
            "Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |")
    lines = [f"# Guard D V2 — E1 à E8, split `{meta['split']}` ({meta['n']} exemples)", "",
             f"Machine : {meta['machine']} · CPU uniquement · un processus par système", "", head, "|" + "---|" * 18]
    for k, r in systems.items():
        if r.get("status") == "not_run":
            lines.append(f"| {k} | {r['model']} | non mesuré : {r['reason'][:60]} |" + " |" * 15)
            continue
        p = r["families"].get("person", {})
        th = (r.get("extra") or {}).get("threshold", "")
        lines.append(f"| {k} {r['label']} | {r['model']} | {th} | {r['micro']['precision']:.3f} | {r['micro']['recall']:.3f} | "
                     f"{r['micro']['f1']:.3f} | {r['macro_f1']:.3f} | {p.get('precision', '')} | {p.get('recall', '')} | {p.get('f1', '')} | "
                     f"{r['legit_fpr']:.3f} ({r['legit_n']}) | {r['critical_recall']} ({r['critical_n']}) | {r['residual_leak_rate']} | "
                     f"{r['decision_accuracy']:.3f} | {r['latency_ms']['p50']} | {r['latency_ms']['p95']} | {r['load_s']} | {r['rss_delta_mb']} |")
    langs = sorted({lang for r in systems.values() if r.get("status") != "not_run" for lang in r["by_language"]})
    lines += ["", "## F1 par langue (toutes familles)", "", "| Système | " + " | ".join(langs) + " |", "|---|" + "---|" * len(langs)]
    for k, r in systems.items():
        if r.get("status") != "not_run":
            lines.append(f"| {k} | " + " | ".join(str(r["by_language"].get(lang, {}).get("f1", "")) for lang in langs) + " |")
    out = RESULTS_DIR / args.out
    out.with_suffix(".json").write_text(json.dumps({**meta, "systems": systems}, ensure_ascii=False, indent=1), encoding="utf-8")
    out.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
