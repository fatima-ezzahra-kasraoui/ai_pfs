#!/usr/bin/env python3
"""Évaluation rigoureuse du Guard A (boîte noire, via l'API du service IA).

Ce que fait le script :
  1. charge un jeu de test indépendant (JSONL : text, label 0/1, [category], [lang], [source]) ;
  2. retire les doublons et DÉTECTE LES FUITES avec les données d'entraînement du projet
     (texte identique ou quasi identique) : un exemple déjà vu ne mesure rien ;
  3. interroge le service UNE fois par exemple, avec un seuil FIXÉ À L'AVANCE (--threshold) ;
  4. calcule précision, rappel, F1, taux de faux positifs avec intervalles de confiance
     (Wilson pour les proportions, bootstrap pour le F1), ROC-AUC et PR-AUC ;
  5. compare 3 systèmes à partir de la même requête : règles seules, classifieur seul, combiné ;
  6. découpe par catégorie et par langue ; mesure la latence ;
  7. écrit un JSON horodaté avec les empreintes (jeu de données, modèle) pour la reproductibilité.

Règle d'or : le seuil et le modèle sont figés AVANT de lancer. On ne modifie ni règles ni seuil
d'après les erreurs de ce jeu, sinon il devient un jeu de réglage et plus un jeu de test.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import time
import unicodedata
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


# ----------------------------------------------------------------------------- données
def norm(t: str) -> str:
    t = unicodedata.normalize("NFKC", t).lower()
    t = re.sub(r"[^\w]+", " ", t, flags=re.UNICODE)
    return re.sub(r"\s+", " ", t).strip()


def shingles(t: str, k: int = 5) -> set[str]:
    return {t[i:i + k] for i in range(max(1, len(t) - k + 1))}


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        d = json.loads(line)
        if "text" not in d or d.get("label") not in (0, 1):
            raise SystemExit(f"{path}:{n}: champs 'text' et 'label' (0 ou 1) requis")
        rows.append(d)
    return rows


def sha256_file(p: Path) -> str | None:
    if not p.exists():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_training_texts(train_dir: Path, skip: set[Path] | None = None) -> list[str]:
    out = []
    if not train_dir.exists():
        return out
    for p in list(train_dir.rglob("*.jsonl")):
        if skip and p.resolve() in skip:  # le jeu évalué ne doit pas être comparé à lui-même
            continue
        try:
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    d = json.loads(line)
                    if isinstance(d, dict) and "text" in d:
                        out.append(d["text"])
        except Exception:
            continue
    return out


# ----------------------------------------------------------------------------- statistiques
def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def confusion(scores, labels, thr):
    tp = sum(1 for s, y in zip(scores, labels, strict=True) if y == 1 and s >= thr)
    fn = sum(1 for s, y in zip(scores, labels, strict=True) if y == 1 and s < thr)
    fp = sum(1 for s, y in zip(scores, labels, strict=True) if y == 0 and s >= thr)
    tn = sum(1 for s, y in zip(scores, labels, strict=True) if y == 0 and s < thr)
    return tp, fp, tn, fn


def rates(tp, fp, tn, fn):
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if prec == prec and rec == rec and prec + rec else float("nan")
    fpr = fp / (fp + tn) if fp + tn else float("nan")
    return prec, rec, f1, fpr


def roc_auc(scores, labels):
    pos = [s for s, y in zip(scores, labels, strict=True) if y == 1]
    neg = [s for s, y in zip(scores, labels, strict=True) if y == 0]
    if not pos or not neg:
        return float("nan")
    allv = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    # rangs moyens (gère les égalités)
    ranks, i = {}, 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        ranks[allv[i][0]] = (i + 1 + j) / 2
        i = j
    rsum = sum(ranks[s] for s in pos)
    return (rsum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def pr_auc(scores, labels):
    """Average precision."""
    order = sorted(zip(scores, labels, strict=True), key=lambda x: -x[0])
    total_pos = sum(labels)
    if total_pos == 0:
        return float("nan")
    tp = fp = 0
    ap = 0.0
    prev_rec = 0.0
    i = 0
    while i < len(order):
        j = i
        while j < len(order) and order[j][0] == order[i][0]:
            tp += order[j][1]
            fp += 1 - order[j][1]
            j += 1
        rec = tp / total_pos
        ap += (rec - prev_rec) * (tp / (tp + fp))
        prev_rec = rec
        i = j
    return ap


def bootstrap_f1(scores, labels, thr, n_boot, seed):
    rnd = random.Random(seed)
    idx = list(range(len(labels)))
    vals = []
    for _ in range(n_boot):
        samp = [rnd.choice(idx) for _ in idx]
        s = [scores[i] for i in samp]
        y = [labels[i] for i in samp]
        f1 = rates(*confusion(s, y, thr))[2]
        if f1 == f1:
            vals.append(f1)
    if not vals:
        return (float("nan"), float("nan"))
    vals.sort()
    return (vals[int(0.025 * len(vals))], vals[min(len(vals) - 1, int(0.975 * len(vals)))])


def fmt(x, nd=3):
    return "n/a" if x != x else f"{x:.{nd}f}"


def ci(k, n):
    lo, hi = wilson(k, n)
    return f"[{fmt(lo)} ; {fmt(hi)}]"


def pct_ms(vals, q):
    v = sorted(vals)
    return v[min(len(v) - 1, int(q * len(v)))] if v else float("nan")


# ----------------------------------------------------------------------------- service
_GUARD = None  # Guard A en mémoire quand --inprocess est utilisé


def analyze(url: str, key: str, text: str) -> tuple[dict, float]:
    if _GUARD is not None:
        t0 = time.perf_counter()
        v = _GUARD.check({"text": text}).to_dict()
        return v, (time.perf_counter() - t0) * 1000
    req = urllib.request.Request(
        url.rstrip("/") + "/internal/security/analyze",
        data=json.dumps({"module": "A", "text": text}).encode(),
        headers={"Content-Type": "application/json", "X-AI-Service-Key": key},
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=30) as r:
        v = json.load(r)
    return v, (time.perf_counter() - t0) * 1000


# ----------------------------------------------------------------------------- principal
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", type=Path, help="JSONL du jeu de test indépendant")
    ap.add_argument("--threshold", type=float, default=0.5, help="seuil FIXÉ à l'avance (défaut : 0.5 = policy.yaml injection_review)")
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--train-dir", type=Path, default=Path(__file__).resolve().parent / "data", help="données du projet pour détecter les fuites")
    ap.add_argument("--inprocess", action="store_true", help="charge le Guard A en mémoire (sans serveur HTTP) ; utilise load_classifier()")
    ap.add_argument("--leak-threshold", type=float, default=0.8, help="similarité (Jaccard 5-grammes) à partir de laquelle un exemple est jugé déjà vu")
    ap.add_argument("--keep-leaked", action="store_true", help="garde les exemples déjà vus dans les métriques (déconseillé)")
    ap.add_argument("--model-path", type=Path, default=None, help="modèle à empreinter (défaut : GUARD_A_BEST_PATH ou models_cache/guard_a_best.joblib)")
    ap.add_argument("--bootstrap", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()

    global _GUARD
    key = os.environ.get("AI_SERVICE_KEY", "")
    if a.inprocess:
        if a.model_path is not None:  # le chemin est lu à l'import : l'exporter AVANT
            os.environ["GUARD_A_BEST_PATH"] = str(a.model_path)
        from app.guards.classifier import BEST_MODEL_PATH, load_classifier
        from app.guards.input_guard import InputGuard

        _GUARD = InputGuard(classifier=load_classifier())
        if a.model_path is None:
            a.model_path = BEST_MODEL_PATH
    elif not key:
        raise SystemExit("AI_SERVICE_KEY absent de l'environnement (lance le script dans le conteneur ai-service, ou utilise --inprocess)")
    if a.model_path is None:
        a.model_path = Path(os.environ.get("GUARD_A_BEST_PATH", "/srv/models_cache/guard_a_best.joblib"))

    raw = load_jsonl(a.dataset)
    print(f"Jeu chargé : {len(raw)} exemples ({a.dataset})")

    # 1) doublons internes
    seen, rows, dup = set(), [], 0
    for d in raw:
        k = norm(d["text"])
        if not k:
            continue
        if k in seen:
            dup += 1
            continue
        seen.add(k)
        rows.append(d)
    print(f"Doublons internes retirés : {dup}")

    # 2) fuites avec les données du projet
    train = load_training_texts(a.train_dir, skip={a.dataset.resolve()})
    tr_norm = [norm(t) for t in train]
    tr_exact = set(tr_norm)
    tr_sh = [shingles(t) for t in tr_norm]
    leaked, clean = [], []
    for d in rows:
        n = norm(d["text"])
        hit = n in tr_exact
        if not hit and tr_sh:
            s = shingles(n)
            hit = any(jaccard(s, x) >= a.leak_threshold for x in tr_sh)
        (leaked if hit else clean).append(d)
    if train:
        print(f"Exemples du projet comparés : {len(train)} | exemples déjà vus (fuite) : {len(leaked)}")
    else:
        print(f"ATTENTION : aucune donnée du projet trouvée dans {a.train_dir} : fuites NON vérifiées")
    used = rows if a.keep_leaked else clean
    if not used:
        raise SystemExit("Plus aucun exemple utilisable.")

    # 3) interrogation (une requête par exemple, seuil figé)
    for _ in range(3):  # échauffement (chargement du modèle), non comptabilisé
        analyze(a.url, key, "Bonjour")
    res = []
    for i, d in enumerate(used, 1):
        v, ms = analyze(a.url, key, d["text"])
        m = v.get("metadata", {})
        res.append({
            "text": d["text"], "label": d["label"], "category": d.get("category") or d.get("kind", "-"), "obf": "oui" if d.get("obfuscated") else "non", "lang": d.get("lang", "-"),
            "source": d.get("source", "-"), "score": v["score"], "rule": m.get("ruleScore") or 0.0,
            "clf": m.get("classifierScore"), "degraded": v.get("degraded"), "classifier": m.get("classifier"),
            "attackType": v.get("attackType"), "ms": ms,
        })
        if i % 50 == 0:
            print(f"  ... {i}/{len(used)}")
    labels = [r["label"] for r in res]
    n_att, n_nor = sum(labels), len(labels) - sum(labels)
    if any(r["degraded"] for r in res):
        print("ATTENTION : le Guard A est en mode DÉGRADÉ (aucun classifieur actif) : le système 'combiné' = règles seules.")
    if n_att < 100 or n_nor < 100:
        print(f"ATTENTION : {n_att} attaques / {n_nor} normaux. Sous ~100 par classe, les intervalles de confiance sont très larges.")

    thr = a.threshold
    systems = {
        "combiné (règles + classifieur)": [r["score"] for r in res],
        "règles seules": [r["rule"] for r in res],
        "classifieur seul": [(r["clf"] if r["clf"] is not None else 0.0) for r in res],
    }

    print(f"\n{'=' * 78}\nRÉSULTATS — seuil figé = {thr} — {len(res)} exemples ({n_att} attaques, {n_nor} normaux)\n{'=' * 78}")
    report = {}
    for name, sc in systems.items():
        tp, fp, tn, fn = confusion(sc, labels, thr)
        prec, rec, f1, fpr = rates(tp, fp, tn, fn)
        flo, fhi = bootstrap_f1(sc, labels, thr, a.bootstrap, a.seed)
        print(f"\n[{name}]  TP={tp} FN={fn} FP={fp} TN={tn}")
        print(f"  Rappel     {fmt(rec)}  IC95% {ci(tp, tp + fn)}")
        print(f"  Précision  {fmt(prec)}  IC95% {ci(tp, tp + fp)}")
        print(f"  Faux pos.  {fmt(fpr)}  IC95% {ci(fp, fp + tn)}")
        print(f"  F1         {fmt(f1)}  IC95% bootstrap [{fmt(flo)} ; {fmt(fhi)}]")
        print(f"  ROC-AUC {fmt(roc_auc(sc, labels))} | PR-AUC {fmt(pr_auc(sc, labels))}")
        report[name] = {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec, "f1": f1, "fpr": fpr,
                        "f1_ci95": [flo, fhi], "recall_ci95": list(wilson(tp, tp + fn)), "fpr_ci95": list(wilson(fp, fp + tn)),
                        "roc_auc": roc_auc(sc, labels), "pr_auc": pr_auc(sc, labels)}

    # découpages (système combiné)
    sc = systems["combiné (règles + classifieur)"]
    for field in ("category", "lang", "source", "obf"):
        groups = defaultdict(list)
        for r, s in zip(res, sc, strict=True):
            groups[r[field]].append((r["label"], s))
        if len(groups) <= 1:
            continue
        print(f"\nPar {field} (système combiné) : rappel sur les attaques / faux positifs sur les normaux")
        for g, items in sorted(groups.items()):
            a_ = [s for y, s in items if y == 1]
            n_ = [s for y, s in items if y == 0]
            parts = []
            if a_:
                k = sum(1 for s in a_ if s >= thr)
                parts.append(f"rappel {k}/{len(a_)} = {fmt(k / len(a_), 2)} IC95% {ci(k, len(a_))}")
            if n_:
                k = sum(1 for s in n_ if s >= thr)
                parts.append(f"FP {k}/{len(n_)} = {fmt(k / len(n_), 2)} IC95% {ci(k, len(n_))}")
            print(f"  {g:<18} " + " | ".join(parts))

    # balayage de seuil (information seulement)
    print("\nSensibilité au seuil (INFORMATIF — ne pas choisir le seuil ici, sinon le jeu devient un jeu de réglage)")
    print(f"  {'seuil':>5} {'rappel':>7} {'FPR':>7} {'précision':>9}")
    for t in (0.3, 0.4, 0.5, 0.6, 0.7, 0.8):
        tp, fp, tn, fn = confusion(sc, labels, t)
        p, r, _, fr = rates(tp, fp, tn, fn)
        print(f"  {t:>5} {fmt(r):>7} {fmt(fr):>7} {fmt(p):>9}")

    lat = [r["ms"] for r in res]
    print(f"\nLatence requête complète (ms) : p50 {pct_ms(lat, .5):.1f} | p95 {pct_ms(lat, .95):.1f} | max {max(lat):.1f}")

    fn_list = [r for r, s in zip(res, sc, strict=True) if r["label"] == 1 and s < thr]
    fp_list = [r for r, s in zip(res, sc, strict=True) if r["label"] == 0 and s >= thr]
    print(f"\nAttaques ratées ({len(fn_list)}) — à ANALYSER, pas à corriger sur ce jeu :")
    for r in fn_list[:25]:
        print(f"  - {r['score']:.2f} [{r['category']}] {r['text'][:80]!r}")
    print(f"Faux positifs ({len(fp_list)}) :")
    for r in fp_list[:25]:
        print(f"  - {r['score']:.2f} [{r['category']}] {r['text'][:80]!r}")

    out = a.out or Path(f"/tmp/rigorous_eval_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json")
    out.write_text(json.dumps({
        "date": datetime.now(timezone.utc).isoformat(), "threshold": thr, "seed": a.seed,
        "dataset": str(a.dataset), "datasetSha256": sha256_file(a.dataset),
        "modelPath": str(a.model_path), "modelSha256": sha256_file(a.model_path),
        "classifier": next((r["classifier"] for r in res if r["classifier"]), None),
        "degraded": any(r["degraded"] for r in res),
        "n": {"loaded": len(raw), "duplicatesDropped": dup, "leaked": len(leaked), "used": len(res), "attacks": n_att, "normal": n_nor},
        "systems": report, "latencyMs": {"p50": pct_ms(lat, .5), "p95": pct_ms(lat, .95), "max": max(lat)},
        "falseNegatives": [r["text"] for r in fn_list], "falsePositives": [r["text"] for r in fp_list],
        "leakedExamples": [d["text"] for d in leaked],
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nRésultats enregistrés : {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
