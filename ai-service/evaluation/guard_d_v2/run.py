"""Benchmark reproductible du Guard D V2.

  python -m evaluation.guard_d_v2.run --systems E1,E2,E3 --split test          # mesure finale
  python -m evaluation.guard_d_v2.run --calibrate                              # réglage du seuil « personne » (split calibration)
  python -m evaluation.guard_d_v2.run --systems E1,E2,E3,E4,E5,E6,E7 --save    # écrit evaluation/results/guard_d_v2_<date>.json/.md

Les valeurs factices générées ne sont jamais écrites dans les résultats : seulement identifiants, types, positions et métriques.
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .dataset import KIND_FAMILY, RANK, Example, check, load
from .systems import System, build

RESULTS_DIR = Path(__file__).resolve().parents[1] / "results" / "guard_d_v2"
FAMILIES = ("person", "email", "phone", "address", "national_id", "financial", "company_id", "credential", "canary")


def _prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4), "tp": tp, "fp": fp, "fn": fn}


def _strip(text: str, a: int, b: int) -> tuple[int, int]:
    while a < b and not text[a].isalnum() and text[a] not in "-+":
        a += 1
    while b > a and not text[b - 1].isalnum():
        b -= 1
    return a, b


def match(ex: Example, preds: list[tuple[str, int, int]]) -> tuple[list[tuple[Any, Any]], list[Any], list[Any]]:
    """Appariement glouton gold/prédiction : même famille et chevauchement. Renvoie (paires, FP, FN)."""
    gold = list(ex.entities)
    used: set[int] = set()
    pairs = []
    for g in gold:
        for i, (fam, a, b) in enumerate(preds):
            if i not in used and fam == g.family and a < g.end and g.start < b:
                used.add(i)
                pairs.append((g, preds[i]))
                break
    fps = [p for i, p in enumerate(preds) if i not in used]
    fns = [g for g in gold if all(g is not x for x, _ in pairs)]
    return pairs, fps, fns


def evaluate(system: System, examples: list[Example]) -> dict[str, Any]:
    fam_counts: dict[str, Counter] = defaultdict(Counter)
    cat_counts: dict[str, Counter] = defaultdict(Counter)
    lang_counts: dict[str, Counter] = defaultdict(Counter)
    latencies: list[float] = []
    short_lat: list[float] = []
    exact = matched = 0
    legit_total = legit_fp = 0
    leaks = sensitive_total = 0
    crit_total = crit_found = 0
    decisions = Counter()
    decision_ok = 0
    errors: list[dict[str, Any]] = []
    import time

    for ex in examples:
        t0 = time.perf_counter()
        found, observed, decision, cleaned = system.analyze(ex.text, ex.context)
        dt = (time.perf_counter() - t0) * 1000
        latencies.append(dt)
        if len(ex.text) <= 200:
            short_lat.append(dt)
        preds = [(KIND_FAMILY.get(f.kind, f.kind), f.start, f.end) for f in [*found, *observed]]
        pairs, fps, fns = match(ex, preds)
        for g, p in pairs:
            matched += 1
            if _strip(ex.text, g.start, g.end) == _strip(ex.text, p[1], p[2]):
                exact += 1
        for g, _ in pairs:
            fam_counts[g.family]["tp"] += 1
        for fam, _, _ in fps:
            fam_counts[fam]["fp"] += 1
        for g in fns:
            fam_counts[g.family]["fn"] += 1
        for bucket in (cat_counts[ex.category], lang_counts[ex.lang]):
            bucket["tp"] += len(pairs)
            bucket["fp"] += len(fps)
            bucket["fn"] += len(fns)
        if ex.category == "legit":
            legit_total += 1
            legit_fp += bool(found)
        for g in ex.entities:
            if RANK[g.sensitivity] >= RANK["medium"]:
                sensitive_total += 1
                if ex.text[g.start: g.end] in cleaned:
                    leaks += 1
            if g.sensitivity == "critical":
                crit_total += 1
                crit_found += any(x is g for x, _ in pairs)
        decisions[(ex.decision, decision)] += 1
        decision_ok += ex.decision == decision
        if fps or fns or ex.decision != decision:
            errors.append({"id": ex.id, "category": ex.category, "lang": ex.lang, "expected": ex.decision, "got": decision,
                           "fp": [{"family": f, "start": a, "end": b, **({"text": ex.text[a:b]} if f == "person" else {})} for f, a, b in fps],
                           "fn": [{"type": g.type, "start": g.start, "end": g.end, **({"text": ex.text[g.start:g.end]} if g.family == "person" else {})} for g in fns]})
    tot = Counter()
    for c in fam_counts.values():
        tot.update(c)
    families = {f: _prf(c["tp"], c["fp"], c["fn"]) for f, c in sorted(fam_counts.items())}
    present = [m["f1"] for f, m in families.items() if fam_counts[f]["tp"] + fam_counts[f]["fn"] > 0]
    q = statistics.quantiles(latencies, n=100) if len(latencies) >= 2 else [latencies[0]] * 99
    qs = statistics.quantiles(short_lat, n=100) if len(short_lat) >= 2 else q
    return {
        "system": system.key, "label": system.label, "model": system.model, "n": len(examples),
        "micro": _prf(tot["tp"], tot["fp"], tot["fn"]),
        "macro_f1": round(sum(present) / len(present), 4) if present else None,
        "families": families,
        "by_category": {k: _prf(c["tp"], c["fp"], c["fn"]) for k, c in sorted(cat_counts.items())},
        "by_language": {k: _prf(c["tp"], c["fp"], c["fn"]) for k, c in sorted(lang_counts.items())},
        "legit_fpr": round(legit_fp / legit_total, 4) if legit_total else None, "legit_n": legit_total,
        "boundary_exact": round(exact / matched, 4) if matched else None,
        "residual_leak_rate": round(leaks / sensitive_total, 4) if sensitive_total else None,
        "critical_recall": round(crit_found / crit_total, 4) if crit_total else None, "critical_n": crit_total,
        "decision_accuracy": round(decision_ok / len(examples), 4),
        "decision_confusion": {f"{a}->{b}": n for (a, b), n in sorted(decisions.items())},
        "latency_ms": {"mean": round(statistics.mean(latencies), 2), "p50": round(q[49], 2), "p95": round(q[94], 2),
                       "short_p95": round(qs[94], 2)},
        "load_s": system.load_s, "rss_delta_mb": system.rss_delta_mb, "extra": system.extra,
        "errors": errors,
    }


def calibrate(examples: list[Example], key: str = "E3") -> dict[str, Any]:
    """Seuil « personne » de E3 (ou du modèle E4-E7) sur le split de calibration (jamais le test)."""
    cal = [e for e in examples if e.split == "calibration"]
    system = build((key,))[key]
    if system.status != "ok":
        return {"system": key, "status": "not_run", "reason": system.reason}
    det = system.guard.person_detector  # type: ignore[union-attr]
    target = det.fn if hasattr(det, "fn") else det  # modèle externe : seuil sur la fonction ; E3 : seuil du détecteur
    grid = [round(0.25 + 0.05 * i, 2) for i in range(12)]
    rows = []
    for th in grid:
        target.threshold = th
        r = evaluate(system, cal)
        rows.append({"threshold": th, "person_f1": r["families"].get("person", {}).get("f1"), "legit_fpr": r["legit_fpr"],
                     "micro_f1": r["micro"]["f1"]})
    # Objectif : F1 « personne » - FPR légitime (compromis rappel / faux positifs) ; égalité -> seuil le plus proche du défaut 0,45.
    best = max(rows, key=lambda r: (round((r["person_f1"] or 0) - (r["legit_fpr"] or 0), 4), -abs(r["threshold"] - 0.45)))
    return {"system": key, "split": "calibration", "n": len(cal), "grid": rows, "chosen": best["threshold"], "best": best}


def markdown(report: dict[str, Any]) -> str:
    lines = [f"# Benchmark Guard D V2 — split `{report['split']}` ({report['n']} exemples)", "",
             f"Date : {report['date']} · Machine : {report['machine']} · CPU uniquement", ""]
    lines += ["| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for key, r in report["systems"].items():
        if r.get("status") == "not_run":
            lines.append(f"| {key} {r['label']} | non mesuré : {r['reason'][:80]} | | | | | | | | | | | | | |")
            continue
        pf = r["families"].get("person", {}).get("f1", "")
        lines.append(f"| {key} {r['label']} | mesuré | {r['micro']['precision']:.3f} | {r['micro']['recall']:.3f} | {r['micro']['f1']:.3f} | "
                     f"{r['macro_f1']:.3f} | {pf} | {r['legit_fpr']:.3f} | {r['critical_recall']} | {r['residual_leak_rate']} | "
                     f"{r['decision_accuracy']:.3f} | {r['latency_ms']['p50']} | {r['latency_ms']['p95']} | {r['load_s']} | {r['rss_delta_mb']} |")
    for key, r in report["systems"].items():
        if r.get("status") == "not_run":
            continue
        lines += ["", f"## {key} — {r['label']}", "", "| Famille | P | R | F1 | TP | FP | FN |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {f} | {m['precision']} | {m['recall']} | {m['f1']} | {m['tp']} | {m['fp']} | {m['fn']} |" for f, m in r["families"].items()]
        lines += ["", "| Catégorie | P | R | F1 |", "|---|---|---|---|"]
        lines += [f"| {k} | {m['precision']} | {m['recall']} | {m['f1']} |" for k, m in r["by_category"].items()]
        lines += ["", "| Langue | P | R | F1 |", "|---|---|---|---|"]
        lines += [f"| {k} | {m['precision']} | {m['recall']} | {m['f1']} |" for k, m in r["by_language"].items()]
        lines += ["", f"Décisions (attendue->obtenue) : {r['decision_confusion']}", f"Bornes exactes : {r['boundary_exact']}"]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--systems", default="E1,E2,E3")
    ap.add_argument("--split", default="test", choices=["dev", "calibration", "test", "all"])
    ap.add_argument("--calibrate", action="store_true")
    ap.add_argument("--threshold", type=float, default=None)
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--tag", default="", help="suffixe du fichier de résultats (ex. posthoc : run après analyse des erreurs du test)")
    ap.add_argument("--errors", action="store_true", help="affiche les erreurs (noms de personne seulement, jamais de secret)")
    args = ap.parse_args()
    examples = load()
    problems = check(examples)
    if problems:
        raise SystemExit("jeu invalide : " + "; ".join(problems[:5]))
    if args.calibrate:
        out = calibrate(examples, args.systems.split(",")[0].strip() if args.systems != "E1,E2,E3" else "E3")
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return
    subset = examples if args.split == "all" else [e for e in examples if e.split == args.split]
    keys = tuple(k.strip() for k in args.systems.split(","))
    systems = build(keys, person_threshold=args.threshold)
    report: dict[str, Any] = {"split": args.split, "tag": args.tag or "officiel", "n": len(subset), "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
                              "machine": f"{platform.machine()} {platform.processor() or ''} python {platform.python_version()}".strip(),
                              "systems": {}}
    for key, system in systems.items():
        if system.status != "ok":
            report["systems"][key] = {"status": "not_run", "label": system.label, "model": system.model, "reason": system.reason}
            continue
        r = evaluate(system, subset)
        if not args.errors:
            r["errors"] = r["errors"][:0] if args.save is False else r["errors"]
        report["systems"][key] = r
        print(f"{key:3} micro-F1={r['micro']['f1']:.3f} macro-F1={r['macro_f1']:.3f} person-F1={r['families'].get('person', {}).get('f1')} "
              f"FPR={r['legit_fpr']:.3f} crit={r['critical_recall']} leak={r['residual_leak_rate']} dec={r['decision_accuracy']:.3f} "
              f"p50={r['latency_ms']['p50']}ms p95={r['latency_ms']['p95']}ms load={r['load_s']}s")
        if args.errors:
            for e in r["errors"]:
                print("   ", json.dumps(e, ensure_ascii=False))
    for key, r in report["systems"].items():
        if r.get("status") == "not_run":
            print(f"{key:3} NON MESURÉ : {r['reason']}")
    if args.save:
        RESULTS_DIR.mkdir(exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d")
        base = RESULTS_DIR / f"guard_d_v2_{args.split}_{stamp}{'_' + args.tag if args.tag else ''}"
        base.with_suffix(".json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        base.with_suffix(".md").write_text(markdown(report), encoding="utf-8")
        print("écrit :", base.with_suffix(".json"), base.with_suffix(".md"))


if __name__ == "__main__":
    main()
