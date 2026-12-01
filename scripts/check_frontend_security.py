#!/usr/bin/env python3
"""Controle de securite du frontend (AS-S4-025, NF08), execute en CI.

Echoue si le code de production (hors tests) du frontend contient :
  - un rendu HTML non echappe (dangerouslySetInnerHTML, innerHTML, outerHTML, insertAdjacentHTML, document.write) ;
  - une evaluation dynamique de code (eval, new Function) ;
  - un acces au stockage du navigateur en dehors de src/preferences.ts (themes uniquement).
Usage : python scripts/check_frontend_security.py [dossier src]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

FORBIDDEN = {
    "rendu HTML non echappe": re.compile(r"dangerouslySetInnerHTML|\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write\s*\("),
    "evaluation dynamique": re.compile(r"\beval\s*\(|new\s+Function\s*\("),
}
STORAGE = re.compile(r"\b(localStorage|sessionStorage|indexedDB)\b")
STORAGE_ALLOWED = {"preferences.ts"}
SECRET_KEYS = re.compile(r"token|password|secret|bearer|api[_-]?key", re.I)


def is_test(path: Path) -> bool:
    return ".test." in path.name or "test" in path.parts


def comment_free(text: str) -> str:
    """Retire les commentaires : une mention documentaire n'est pas un usage."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def main(root: Path) -> int:
    problems: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.suffix not in {".ts", ".tsx", ".js", ".jsx"} or is_test(path):
            continue
        code = comment_free(path.read_text(encoding="utf-8"))
        for label, pattern in FORBIDDEN.items():
            for match in pattern.finditer(code):
                line = code.count("\n", 0, match.start()) + 1
                problems.append(f"{path}:{line}: {label} ({match.group(0)})")
        if path.name not in STORAGE_ALLOWED:
            for match in STORAGE.finditer(code):
                line = code.count("\n", 0, match.start()) + 1
                problems.append(f"{path}:{line}: acces au stockage du navigateur interdit ({match.group(0)})")
        elif SECRET_KEYS.search(code.replace("agentshield.theme", "")):
            problems.append(f"{path}: un mot evoquant un secret apparait dans le module de preferences")
    if problems:
        print("Controle de securite du frontend en echec :")
        print("\n".join(f"  - {p}" for p in problems))
        return 1
    print("Frontend : aucun rendu HTML non echappe, aucune evaluation dynamique, stockage limite aux preferences.")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("frontend/src")))
