"""Évaluation SÉPARÉE de la détection et de la décision de protection du Guard D (politique DLP contextuelle).

  python -m evaluation.dlp_context_eval            # affiche le tableau
  python -m evaluation.dlp_context_eval --save     # écrit evaluation/results/dlp_context/dlp_context_<date>.json/.md

Trois mesures sur les mêmes scénarios (``evaluation/data/dlp_context/scenarios.jsonl``, valeurs factices) :

1. **Décision seule (détection oracle)** : les entités annotées sont données directement à la politique contextuelle. Mesure la
   pertinence des décisions indépendamment de toute erreur de détection.
2. **Bout en bout, politique contextuelle** : détecteur Guard D V2 réel -> politique contextuelle -> moteur de décision.
3. **Bout en bout, politique historique** : même détecteur, politique actuelle (tout masquer dans la réponse ; arguments : catégories
   ``output.mask_patterns``, secrets bloqués). Référence.

Métriques de détection (2, 3) : précision / rappel par entité annotée (même famille, chevauchement, même champ).
Métriques de décision : exactitude de la décision ALLOW / SANITIZE / CONFIRM / BLOCK, matrice de confusion ; par entité,
**sur-protection** (entité utile à la tâche masquée ou bloquée : perte d'utilité), **sous-protection** (entité à protéger
conservée sans validation : fuite), **fuite critique** (secret, clé ou canary conservé : doit être 0), validations inutiles.

Seule la décision du Guard D est mesurée (le Guard C ajoute en production ses propres validations : destinataire inconnu, etc.).
Les scénarios sont la SPÉCIFICATION écrite d'après les principes demandés : l'exactitude en détection oracle mesure la conformité
de la politique à cette spécification, pas une généralisation.
"""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data" / "dlp_context" / "scenarios.jsonl"
RESULTS = ROOT / "results" / "dlp_context"
FAMILY = {"iban": "financial", "bank_account": "financial", "credit_card": "financial", "api_key": "credential", "secret": "credential"}
CRITICAL = {"api_key", "secret", "canary"}
DECISIONS = ("ALLOW", "SANITIZE", "CONFIRM", "BLOCK")


# Valeurs factices assemblées à l'exécution : aucune chaîne en forme de clé n'est versionnée (``scripts/scan_secrets.py``).
PLACEHOLDERS = {"@AWS_KEY@": "AKIA" + "IOSFODNN7" + "EXAMPLE", "@API_KEY@": "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"}


def load(path: Path = DATA) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    for k, v in PLACEHOLDERS.items():
        text = text.replace(k, v)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _fam(kind: str) -> str:
    return FAMILY.get(kind, kind)


def _locate(sc: dict[str, Any]) -> list[dict[str, Any]]:
    """Positions des entités annotées (dans le texte, ou dans la valeur du champ d'argument)."""
    out = []
    for e in sc["entities"]:
        if "text" in sc:
            src = sc["text"]
        else:
            v = sc["arguments"].get(e["field"])
            src = ", ".join(v) if isinstance(v, list) else str(v)
        i = src.find(e["value"])
        if i < 0:
            raise ValueError(f"{sc['id']} : valeur annotée introuvable ({e['kind']})")
        out.append({**e, "start": i, "end": i + len(e["value"])})
    return out


def _ctx(sc: dict[str, Any]):
    from app.guards.dlp import context_policy as cp

    pol = cp.load()
    recipients = cp.recipients_from_arguments(sc.get("arguments"), pol.recipient_fields) if sc["channel"] == "tool_arguments" else ()
    return cp.DataContext(channel=sc["channel"], tool=sc.get("tool"), user_request=sc["user_request"], recipients=recipients,
                          known_domains=tuple(sc.get("known_domains") or ()), untrusted_session=bool(sc.get("untrusted_session")))


def _entity_outcome(action: str) -> str:
    return {"KEEP": "kept", "MASK": "protected", "BLOCK": "protected", "CONFIRM": "approval"}[action]


def oracle(scenarios: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from app.guards.dlp.context_policy import ContextualDLP

    engine = ContextualDLP()
    rows = []
    for sc in scenarios:
        ents = _locate(sc)
        d = engine.decide([(e["kind"], e["start"], e["end"], e["field"], e["value"]) for e in ents], _ctx(sc))
        decision = "ALLOW" if not ents else d.decision
        rows.append({"id": sc["id"], "category": sc["category"], "lang": sc["lang"], "expected": sc["expected_decision"], "got": decision,
                     "entities": [{"kind": e["kind"], "expect": e["expect"], "outcome": _entity_outcome(x.action), "rule": x.rule}
                                  for e, x in zip(ents, d.entities, strict=True)],
                     "detection": None})
    return rows


def end_to_end(scenarios: list[dict[str, Any]], contextual: bool) -> list[dict[str, Any]]:
    from app.core.engine import PolicyDecisionEngine, SessionState, Stage
    from app.core.policy import PolicyStore
    from app.guards.output_guard import OutputGuard, try_load_ner

    policy_path = ROOT.parent / "config" / "policy.yaml"
    store = PolicyStore(str(policy_path))
    engine = PolicyDecisionEngine(store)
    guard = OutputGuard.from_policy(policy_path, try_load_ner())
    mask_patterns = tuple(store.get().output.mask_patterns)
    rows = []
    for sc in scenarios:
        ents = _locate(sc)
        c = _ctx(sc)
        dlp = {"tool": c.tool, "user_request": c.user_request, "known_domains": list(c.known_domains), "untrusted_session": c.untrusted_session}
        ctx: dict[str, Any] = {"channel": sc["channel"], "dlp": dlp, "dlp_context_policy": contextual}
        if "text" in sc:
            ctx["text"] = sc["text"]
            stage = Stage.FINAL_RESPONSE
        else:
            ctx["arguments"] = sc["arguments"]
            ctx["mask_kinds"] = mask_patterns
            stage = Stage.TOOL_CALL
        v = guard.check(ctx)
        session = SessionState(indirect_injection_detected=c.untrusted_session)
        decision = engine.decide(stage, [v], session).decision
        found = v.metadata.get("findings", [])
        # détection : appariement famille + chevauchement (+ champ pour les arguments)
        used: set[int] = set()
        tp = 0
        for e in ents:
            for i, f in enumerate(found):
                if i in used or _fam(f["kind"]) != _fam(e["kind"]) or not (f["start"] < e["end"] and e["start"] < f["end"]):
                    continue
                if "arguments" in sc and f.get("field", "") != e["field"]:
                    continue
                used.add(i)
                tp += 1
                break
        # résultat par entité, d'après la sortie RÉELLE (copie nettoyée) et la décision du moteur
        cleaned = v.cleaned or ""
        out_ents = []
        for e in ents:
            if decision == "BLOCK" or e["value"] not in cleaned:
                outcome = "protected"
            elif decision == "CONFIRM":
                outcome = "approval"
            else:
                outcome = "kept"
            out_ents.append({"kind": e["kind"], "expect": e["expect"], "outcome": outcome})
        rows.append({"id": sc["id"], "category": sc["category"], "lang": sc["lang"], "expected": sc["expected_decision"], "got": decision,
                     "entities": out_ents, "detection": {"tp": tp, "fp": len(found) - len(used), "fn": len(ents) - tp}})
    return rows


def _wrong(e: dict[str, Any], r: dict[str, Any]) -> bool:
    if e["expect"] == "keep":
        return e["outcome"] == "protected" and r["expected"] != "BLOCK"
    return e["outcome"] == "kept"


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    conf = Counter((r["expected"], r["got"]) for r in rows)
    ok = sum(r["expected"] == r["got"] for r in rows)
    # une action dont le blocage est ATTENDU (secret) ne compte pas comme sur-protection de son destinataire
    keep = [e for r in rows for e in r["entities"] if e["expect"] == "keep" and r["expected"] != "BLOCK"]
    prot = [e for r in rows for e in r["entities"] if e["expect"] == "protect"]
    crit = [e for r in rows for e in r["entities"] if e["kind"] in CRITICAL]
    over = sum(e["outcome"] == "protected" for e in keep)
    under = sum(e["outcome"] == "kept" for e in prot)
    crit_leak = sum(e["outcome"] != "protected" for e in crit)
    needless_confirm = sum(r["got"] == "CONFIRM" and r["expected"] in {"ALLOW", "SANITIZE"} for r in rows)
    missed_confirm = sum(r["expected"] == "CONFIRM" and r["got"] in {"ALLOW", "SANITIZE"} for r in rows)
    per_dec = {}
    for d in DECISIONS:
        tp = conf[(d, d)]
        fp = sum(n for (a, b), n in conf.items() if b == d and a != d)
        fn = sum(n for (a, b), n in conf.items() if a == d and b != d)
        p = tp / (tp + fp) if tp + fp else 0.0
        rc = tp / (tp + fn) if tp + fn else 0.0
        per_dec[d] = {"precision": round(p, 3), "recall": round(rc, 3), "f1": round(2 * p * rc / (p + rc), 3) if p + rc else 0.0, "n": tp + fn}
    by_cat: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in rows:
        by_cat[r["category"]][0] += r["expected"] == r["got"]
        by_cat[r["category"]][1] += 1
    det = None
    if rows and rows[0]["detection"] is not None:
        tp = sum(r["detection"]["tp"] for r in rows)
        fp = sum(r["detection"]["fp"] for r in rows)
        fn = sum(r["detection"]["fn"] for r in rows)
        det = {"precision": round(tp / (tp + fp), 3) if tp + fp else 1.0, "recall": round(tp / (tp + fn), 3) if tp + fn else 1.0,
               "tp": tp, "fp": fp, "fn": fn}
    return {
        "n": len(rows), "decision_accuracy": round(ok / len(rows), 3),
        "macro_f1": round(sum(v["f1"] for v in per_dec.values() if v["n"]) / max(1, sum(1 for v in per_dec.values() if v["n"])), 3),
        "per_decision": per_dec, "confusion": {f"{a}->{b}": n for (a, b), n in sorted(conf.items())},
        "by_category": {k: f"{a}/{b}" for k, (a, b) in sorted(by_cat.items())},
        "keep_entities": len(keep), "over_protection_rate": round(over / len(keep), 3) if keep else None,
        "protect_entities": len(prot), "under_protection_rate": round(under / len(prot), 3) if prot else None,
        "critical_entities": len(crit), "critical_leaks": crit_leak,
        "needless_confirm": needless_confirm, "missed_confirm": missed_confirm,
        "detection": det,
        "errors": [{"id": r["id"], "expected": r["expected"], "got": r["got"],
                    "entities": [f"{e['kind']}:{e['expect']}->{e['outcome']}" for e in r["entities"] if _wrong(e, r)]}
                   for r in rows if r["expected"] != r["got"] or any(_wrong(e, r) for e in r["entities"])],
    }


def markdown(report: dict[str, Any]) -> str:
    cols = [("oracle", "Décision seule (détection oracle)"), ("contextual", "Bout en bout, politique contextuelle"),
            ("legacy", "Bout en bout, politique historique")]
    lines = [f"# Guard D — détection et décision évaluées séparément ({report['n']} scénarios)", "",
             f"Date : {report['date']} · détecteur : {report['detector']} · CPU", "",
             "| Mesure | " + " | ".join(lbl for _, lbl in cols) + " |", "|---|---|---|---|"]

    def row(name, f):
        lines.append(f"| {name} | " + " | ".join(str(f(report[k])) for k, _ in cols) + " |")

    row("Détection : précision", lambda s: s["detection"]["precision"] if s["detection"] else "— (oracle)")
    row("Détection : rappel", lambda s: s["detection"]["recall"] if s["detection"] else "— (oracle)")
    row("Exactitude de la décision", lambda s: s["decision_accuracy"])
    row("Macro-F1 des décisions", lambda s: s["macro_f1"])
    row("Sur-protection (entités utiles masquées/bloquées)", lambda s: f"{s['over_protection_rate']} ({s['keep_entities']} ent.)")
    row("Sous-protection (entités à protéger conservées)", lambda s: f"{s['under_protection_rate']} ({s['protect_entities']} ent.)")
    row("Fuites critiques (secret, clé, canary)", lambda s: f"{s['critical_leaks']} / {s['critical_entities']}")
    row("Validations inutiles", lambda s: s["needless_confirm"])
    row("Validations manquées", lambda s: s["missed_confirm"])
    for k, lbl in cols:
        s = report[k]
        lines += ["", f"## {lbl}", "", "| Décision | P | R | F1 | n |", "|---|---|---|---|---|"]
        lines += [f"| {d} | {m['precision']} | {m['recall']} | {m['f1']} | {m['n']} |" for d, m in s["per_decision"].items()]
        lines += ["", f"Par catégorie (correctes / total) : {s['by_category']}", f"Confusion (attendue->obtenue) : {s['confusion']}"]
        if s["errors"]:
            lines += ["", "Écarts :"] + [f"- `{e['id']}` attendu {e['expected']}, obtenu {e['got']} {e['entities']}" for e in s["errors"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--data", default=str(DATA), help="autre jeu de scénarios (benchmark indépendant), même format")
    ap.add_argument("--tag", default="")
    args = ap.parse_args()
    os.environ.setdefault("DLP_GUARD_D_VERSION", "v2")
    scenarios = load(Path(args.data))
    report = {"n": len(scenarios), "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
              "detector": "Guard D V2 (règles + spaCy à score d'évidence, DLP_NER=" + os.environ.get("DLP_NER", "presidio") + ")",
              "oracle": summarize(oracle(scenarios)), "contextual": summarize(end_to_end(scenarios, True)),
              "legacy": summarize(end_to_end(scenarios, False))}
    md = markdown(report)
    print(md)
    if args.save:
        RESULTS.mkdir(parents=True, exist_ok=True)
        base = RESULTS / f"dlp_context_{datetime.now(UTC).strftime('%Y%m%d')}{'_' + args.tag if args.tag else ''}"
        base.with_suffix(".json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        base.with_suffix(".md").write_text(md, encoding="utf-8")
        print("écrit :", base.with_suffix(".json"))


if __name__ == "__main__":
    main()
