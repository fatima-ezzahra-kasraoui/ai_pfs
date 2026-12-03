"""Convertit le corpus public « English-Arabic Phishing Email Corpus » (SaidSalloum, GPL-3.0) en un CSV prêt pour ``external``.

Le dépôt contient deux CSV (``phishing-bilingual.csv``, ``legit-bilingual.csv``) avec une colonne anglaise et une colonne arabe.
Les en-têtes ne sont pas fiables (dans le fichier légitime ils sont inversés) : la langue est donc détectée par l'alphabet de
chaque cellule. Chaque e-mail donne DEUX lignes (anglais, arabe) liées par une colonne ``group`` : ``external`` ne sépare jamais
les deux versions entre train et test.

  git clone https://github.com/SaidSalloum/English-Arabic-Phishing-Email-Corpus
  python -m evaluation.phishing.prepare_bilingual English-Arabic-Phishing-Email-Corpus bilingual.csv
  python -m evaluation.phishing.external --source bilingual.csv --name bilingual --body-col body --lang-col lang \\
      --label-col label --group-col group --positive-labels 1 --negative-labels 0
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path


def is_arabic(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    return bool(letters) and sum("؀" <= c <= "ۿ" for c in letters) / len(letters) > 0.5


def convert(repo: Path, out: Path) -> int:
    rows = []
    for fname, label in (("phishing-bilingual.csv", 1), ("legit-bilingual.csv", 0)):
        with (repo / fname).open(encoding="utf-8-sig", newline="") as fh:
            for i, r in enumerate(csv.DictReader(fh)):
                cells = [v for k, v in r.items() if k and not k.lower().startswith("no") and v]
                for text in cells:
                    rows.append({"group": f"{fname}-{i}", "label": label, "lang": "ar" if is_arabic(text) else "en", "body": text.strip()})
    with out.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["group", "label", "lang", "body"])
        w.writeheader()
        w.writerows(rows)
    return len(rows)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        raise SystemExit(__doc__)
    print(convert(Path(args[0]), Path(args[1])), "lignes écrites")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
