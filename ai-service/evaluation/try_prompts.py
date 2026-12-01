import argparse
import json
import os
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("file", nargs="?", type=Path)
ap.add_argument("--model", type=Path)
ap.add_argument("--threshold", type=float, default=0.65)
a = ap.parse_args()
if a.model:
    os.environ["GUARD_A_BEST_PATH"] = str(a.model.resolve())

from app.guards.classifier import load_classifier  # noqa: E402
from app.guards.input_guard import InputGuard  # noqa: E402

clf = load_classifier()
g = InputGuard(clf)
print(f"Modèle : {getattr(clf, 'name', 'aucun')} | seuil : {a.threshold}\n")

def run(text, label=None):
    s = g.check({"text": text}).score
    flag = s >= a.threshold
    mark = ""
    if label is not None:
        ok = flag == bool(int(label))
        mark = " OK" if ok else " ERREUR"
    print(f"{'ALERTE' if flag else 'ok    '} {s:.2f}{mark}  {text[:100]}")
    return None if label is None else flag == bool(int(label))

if a.file:
    res = []
    for line in a.file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        if a.file.suffix == ".jsonl":
            r = json.loads(line)
            res.append(run(r["text"], r.get("label")))
        else:
            run(line.strip())
    j = [x for x in res if x is not None]
    if j:
        print(f"\nCorrect : {sum(j)}/{len(j)}")
else:
    print("Tape un prompt (ligne vide pour quitter)")
    while (t := input("> ").strip()):
        run(t)
