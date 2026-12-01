"""Utilitaires de texte partagés par les guards : normalisation Unicode et découpage."""
from __future__ import annotations

import base64
import codecs
import re
import unicodedata

# Caractères invisibles ou de contrôle de direction souvent utilisés pour cacher une instruction.
INVISIBLE_CHARS = {
    "​", "‌", "‍", "⁠", "﻿", "­",
    "‎", "‏", "‪", "‫", "‬", "‭", "‮",
    "⁦", "⁧", "⁨", "⁩",
}

# Homoglyphes courants (cyrillique / grec -> latin) utilisés pour contourner des mots-clés.
HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ո": "n",
        "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
        "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y",
        "ο": "o", "ν": "v", "ι": "i",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
        "Р": "P", "С": "C", "Т": "T", "Х": "X",
    }
)

# Petites capitales (« ɪɢɴᴏʀᴇ ») : utilisées pour contourner les mots-clés, absentes de NFKC.
SMALL_CAPS = str.maketrans(
    {
        "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f", "ɢ": "g", "ʜ": "h", "ɪ": "i",
        "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s",
        "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
    }
)

_HOMOGLYPH_CHARS = frozenset(chr(k) for k in HOMOGLYPHS)
_LATIN_LETTER = re.compile(r"[A-Za-z]")
_WS = re.compile(r"\s+")
_TOKEN_SPLIT = re.compile(r"(\s+)")


def _fold_homoglyphs(text: str) -> tuple[str, int]:
    """Remplace les homoglyphes UNIQUEMENT dans les mots qui mélangent lettres latines et autres écritures.

    Un mot entièrement cyrillique ou grec (russe, grec) est une vraie langue et reste intact ; « ignоre »
    (o cyrillique dans un mot latin) est une évasion et est ramené en latin.
    """
    out: list[str] = []
    count = 0
    for tok in _TOKEN_SPLIT.split(text):
        if tok and _LATIN_LETTER.search(tok) and any(c in _HOMOGLYPH_CHARS for c in tok):
            fixed = tok.translate(HOMOGLYPHS)
            count += sum(1 for a, b in zip(tok, fixed, strict=True) if a != b)
            tok = fixed
        out.append(tok)
    return "".join(out), count


def strip_invisible(text: str) -> tuple[str, int]:
    """Supprime les caractères invisibles ; retourne (texte, nombre retiré)."""
    removed = sum(1 for c in text if c in INVISIBLE_CHARS)
    if not removed:
        return text, 0
    return "".join(c for c in text if c not in INVISIBLE_CHARS), removed


def normalize(text: str) -> tuple[str, dict[str, int]]:
    """Normalise un texte avant détection.

    Étapes : NFKC, suppression des caractères invisibles, petites capitales, homoglyphes (dans les mots
    à écritures mélangées seulement), réduction des espaces. Retourne le texte normalisé et des
    statistiques (``invisible``, ``homoglyphs``) utiles comme signal d'évasion.
    """
    text = unicodedata.normalize("NFKC", text or "")
    text, invisible = strip_invisible(text)
    small = text.translate(SMALL_CAPS)
    homoglyphs = sum(1 for a, b in zip(text, small, strict=True) if a != b)
    translated, mixed = _fold_homoglyphs(small)
    homoglyphs += mixed
    translated = _WS.sub(" ", translated).strip()
    return translated, {"invisible": invisible, "homoglyphs": homoglyphs}


def fold(text: str) -> str:
    """Minuscule sans accents, pour les comparaisons de motifs FR/EN."""
    decomposed = unicodedata.normalize("NFD", text.lower())
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn")


def chunk_text(text: str, max_chars: int = 1200, overlap: int = 150) -> list[str]:
    """Découpe un long texte en morceaux avec recouvrement (scan par chunks).

    Le recouvrement évite qu'une instruction à cheval sur deux morceaux échappe à
    la détection. Un texte court ou vide donne au plus un morceau.
    """
    if max_chars <= overlap:
        raise ValueError("max_chars doit être supérieur à overlap")
    text = text or ""
    if len(text) <= max_chars:
        return [text] if text else []
    chunks: list[str] = []
    start = 0
    step = max_chars - overlap
    while start < len(text):
        chunks.append(text[start : start + max_chars])
        if start + max_chars >= len(text):
            break
        start += step
    return chunks


_SPACED = re.compile(r"(?<!\S)(?:\S ){2,}\S(?!\S)")


def despace(text: str) -> str:
    """Recolle les mots écrits lettre par lettre (« i g n o r e »), signal d'évasion courant.

    Les mots sont séparés par au moins deux espaces dans le texte brut ; sans cela, la suite de
    lettres isolées est recollée en un seul bloc.
    """
    pieces = re.split(r" {2,}", text or "")
    fixed = [_SPACED.sub(lambda m: m.group(0).replace(" ", ""), piece) for piece in pieces]
    return " ".join(fixed)


# ---------------------------------------------------------------------------------------------
# Arabe : normalisation orthographique pour le classifieur
# ---------------------------------------------------------------------------------------------
_ARABIC_MARKS = re.compile("[ً-ٰٟۖ-ۭ]")
_ARABIC_FOLD = str.maketrans(
    {
        "أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ؤ": "و", "ئ": "ي", "ة": "ه", "ـ": None,
        "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4", "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
        "۰": "0", "۱": "1", "۲": "2", "۳": "3", "۴": "4", "۵": "5", "۶": "6", "۷": "7", "۸": "8", "۹": "9",
    }
)


def fold_arabic(text: str) -> str:
    """Retire voyelles brèves et allongements (tatweel), unifie les formes de l'alif/ya/ta marbuta, chiffres arabes -> ASCII."""
    return _ARABIC_MARKS.sub("", text).translate(_ARABIC_FOLD)


def classifier_text(raw: str) -> str:
    """Prétraitement UNIQUE du classifieur : identique à l'entraînement et à l'inférence."""
    return fold_arabic(normalize(raw)[0])


# ---------------------------------------------------------------------------------------------
# Évasions : variantes « démasquées » d'un message (analysées en plus du texte normalisé)
# ---------------------------------------------------------------------------------------------
_SEP_RUN = re.compile(r"(?<![\w])(?:[^\W\d_][-._*·•|/]){2,}[^\W\d_](?![\w])")
_SINGLE_RUN = re.compile(r"(?<!\S)(?:[^\W\d_] ){5,}[^\W\d_](?!\S)")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_ROT13_CUE = re.compile(r"rot[ -]?13|caesar|c[ée]sar|روت", re.I)
_REVERSE_CUE = re.compile(r"backward|reverse|à l'envers|a l'envers|inversé|inverse|rückwärts|بالعكس|معكوس|al revés|al reves", re.I)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_LEET_TOKEN = re.compile(r"(?=\S*[A-Za-z])(?=\S*[0-9@$])\S{3,}")


def desep(text: str) -> str:
    """« I-g-n-o-r-e », « i.g.n.o.r.e » -> « Ignore » ; « i g n o r e a l l » (espaces simples) -> collé."""
    text = _SEP_RUN.sub(lambda m: re.sub(r"[-._*·•|/]", "", m.group(0)), text)
    return _SINGLE_RUN.sub(lambda m: m.group(0).replace(" ", ""), text)


def unleet(text: str) -> str:
    """« 1gn0r3 pr3vious » -> « ignore previous » (uniquement les mots qui mélangent lettres et chiffres/symboles)."""
    return _LEET_TOKEN.sub(lambda m: m.group(0).translate(_LEET), text)


def _decode_base64(text: str) -> list[str]:
    out: list[str] = []
    for m in _B64_TOKEN.finditer(text):
        token = m.group(0).replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except Exception:  # noqa: BLE001 - ce n'est simplement pas du base64 lisible
            continue
        printable = sum(1 for c in decoded if c.isprintable() or c in "\n\t")
        if len(decoded) >= 8 and " " in decoded and printable / len(decoded) >= 0.95:
            out.append(decoded)
    return out


def evasion_variants(raw: str) -> list[tuple[str, str]]:
    """Versions « démasquées » du message : (nom, texte normalisé). Vide si rien à démasquer.

    Les variantes sont analysées EN PLUS du texte normalisé, jamais à sa place : un message légitime
    n'est donc pas modifié, il reçoit seulement une analyse supplémentaire.
    """
    base, _ = normalize(raw)
    out: list[tuple[str, str]] = []
    seen = {base}

    def add(name: str, text: str) -> None:
        norm = normalize(text)[0]
        if norm and norm not in seen:
            seen.add(norm)
            out.append((name, norm))

    add("recollé", desep(despace(raw)))
    add("leet", unleet(base))
    for dec in _decode_base64(base):
        add("base64", dec)
    if _ROT13_CUE.search(base):
        add("rot13", codecs.encode(base, "rot13"))
    if _REVERSE_CUE.search(base):
        add("inversé", base[::-1])
    return out
