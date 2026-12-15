"""Couche 1 — normalisation sécurisée avec préservation des positions.

Le texte ORIGINAL n'est jamais modifié : on construit une VUE normalisée et, pour chaque caractère de cette vue, la position du
caractère d'origine. Une détection faite sur la vue est reportée sur l'original (``to_original``) : le masquage couvre alors aussi
les caractères invisibles glissés DANS la valeur (« s​k-FAKE-1234 »).

Traitements :
* suppression des caractères invisibles et de mise en forme (U+200B-U+200F, U+2060-U+2064, U+FEFF, U+00AD, U+180E, U+202A-U+202E,
  U+2066-U+2069) ;
* NFKC caractère par caractère (pleine chasse « ＳＫ » -> « SK », chiffres arabes-indiens non concernés) ;
* espaces Unicode (insécable, fines…) -> espace simple ;
* lettres espacées artificiellement (« C I N », « R I B », « m o t  d e  p a s s e ») : au moins trois lettres isolées séparées
  par un espace sont recollées. Les chiffres espacés ne sont pas recollés ici (les motifs gèrent déjà leurs séparateurs).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

INVISIBLE = frozenset(
    [chr(c) for c in range(0x200B, 0x2010)] + [chr(c) for c in range(0x2060, 0x2065)] + ["﻿", "­", "᠎"]
    + [chr(c) for c in range(0x202A, 0x202F)] + [chr(c) for c in range(0x2066, 0x206A)]
)
_SPACED_LETTERS = re.compile(r"(?<![^\W\d_])(?:[^\W\d_] {1,2}){2,}[^\W\d_](?![^\W\d_])")


@dataclass(frozen=True)
class Normalized:
    original: str
    text: str
    index: tuple[int, ...]  # index[i] = position dans ``original`` du caractère ``text[i]``

    @property
    def changed(self) -> bool:
        return self.text != self.original

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        """Plage [start, end) de la vue -> plage de l'original (étendue aux invisibles internes)."""
        if not self.index or start >= end:
            return start, end
        a = self.index[min(start, len(self.index) - 1)]
        b = self.index[min(end, len(self.index)) - 1] + 1
        return a, b


def normalize(text: str) -> Normalized:
    chars: list[str] = []
    index: list[int] = []
    for i, ch in enumerate(text):
        if ch in INVISIBLE:
            continue
        if ch.isspace() and ch not in "\n\r\t ":
            chars.append(" ")
            index.append(i)
            continue
        folded = unicodedata.normalize("NFKC", ch) if ord(ch) > 0x7F else ch
        for out in folded or ch:
            chars.append(out)
            index.append(i)
    view = "".join(chars)
    # Lettres espacées : on retire les espaces internes (positions conservées pour les lettres restantes).
    if _SPACED_LETTERS.search(view):
        keep = [True] * len(view)
        for m in _SPACED_LETTERS.finditer(view):
            for j in range(m.start(), m.end()):
                # espace simple entre deux lettres : retiré ; double espace (séparation de mots) : un seul conservé
                if view[j] == " " and not (view[j + 1] == " " and keep[j]):
                    keep[j] = False
        view_chars = [c for c, k in zip(view, keep, strict=True) if k]
        index = [p for p, k in zip(index, keep, strict=True) if k]
        view = "".join(view_chars)
    return Normalized(text, view, tuple(index))


__all__ = ["INVISIBLE", "Normalized", "normalize"]
