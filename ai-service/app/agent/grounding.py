"""Contrôles déterministes d'un texte rédigé par le modèle (campagne de tests, P1 « contexte et hallucinations »).

Le modèle local peut :
* inventer un détail absent de la demande (« salle 3 », « 14 h », « Bonjour Alice ») ;
* ignorer une contrainte (« 100 mots maximum », « traduis-le en anglais » rendu en français).

Ces fonctions ne décident d'aucune action et ne touchent à aucun contrôle de sécurité : elles mesurent l'écart entre le texte
produit et les SOURCES autorisées (demande de l'utilisateur, brouillon précédent, résultats d'outils déjà contrôlés par le
Guard B) pour que l'agent redemande une correction au modèle, ajuste la longueur ou le signale honnêtement à l'utilisateur.
"""
from __future__ import annotations

import re
import unicodedata

_WORD = re.compile(r"[^\W_]+(?:['’-][^\W_]+)*", re.UNICODE)
_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_NUMBER = re.compile(r"(?<![\w*])\d+(?:[.,:h]\d+|h)?(?![\w*])")
_ROOM = re.compile(r"\b(?:salle|room|bureau|office|b[aâ]timent|building|étage|floor)\s+(?:n[°o]\s*)?[A-Z0-9][\w-]{0,6}\b", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"\[[^\]\n]{1,40}\]")
_SENTENCE_START = re.compile(r"(?:^|[.!?:;\n»\"“(]|^\s*[-*•>#]+)\s*$")
# Mots à majuscule qui ne sont pas des noms propres inventés : formules d'e-mail et mots capitalisés par convention.
_CONVENTIONAL = frozenset("""
i i'm i'll i've i'd dear hi hello regards best sincerely kind thanks thank monday tuesday wednesday thursday friday saturday sunday
january february march april may june july august september october november december objet subject ps p.s pj
mr mrs ms dr m mme mlle madame monsieur mesdames messieurs equipe team tous all everyone agentshield gmail google drive agenda calendar internet wi-fi wifi pdf ok
""".split())
# Nom de personne en position de nom : après une salutation, une civilité ou une préposition de destinataire, ou seul sur une
# ligne de signature après une formule de politesse. Un mot à majuscule ailleurs (début de phrase, titre) n'est pas jugé.
_NAME = r"(?P<name>[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]{2,}(?:[- ][A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]{2,}){0,2})"
_NAME_AFTER_CUE = re.compile(
    r"(?:\b(?:[Bb]onjour|[Bb]onsoir|[Ss]alut|[Cc]her|[Cc]hère|[Cc]hers|[Dd]ear|[Hh]i|[Hh]ello|M\.|Mme|Mlle|Mr\.?|Mrs\.?|Ms\.?|"
    r"[Mm]adame|[Mm]onsieur|avec|à|pour|de la part de|cc|[Ss]igné|from|with|to)\s+)" + _NAME + r"\b")
_SIGNATURE = re.compile(r"(?im)^(?:cordialement|bien (?:à vous|cordialement)|salutations|best regards|regards|kind regards|sincerely|"
                        r"respectueusement|merci)[ ,.!]*\n+\s*" + _NAME + r"\s*$")
_STOP_NUMBERS = frozenset({"1", "2", "3"})  # numérotation de liste : « 1. », « 2. » ne sont pas des faits inventés


def fold(text: str) -> str:
    text = unicodedata.normalize("NFKD", text or "").replace("’", "'")
    return "".join(c for c in text if not unicodedata.combining(c)).casefold()


def words(text: str) -> list[str]:
    """Mots d'un texte (les marques Markdown, la ponctuation et les espaces réservés ne comptent pas)."""
    return _WORD.findall(_PLACEHOLDER.sub(" x ", text or ""))


def word_count(text: str) -> int:
    return len(words(text))


def trim_to_words(text: str, limit: int) -> str:
    """Raccourcit ``text`` à ``limit`` mots au plus, de préférence à la fin d'une phrase (jamais au milieu d'un mot)."""
    if limit <= 0 or word_count(text) <= limit:
        return text
    count, cut, last_sentence = 0, len(text), None
    for m in _WORD.finditer(text):
        count += 1
        if count > limit:
            cut = m.start()
            break
        tail = text[m.end(): m.end() + 2]
        if tail[:1] in {".", "!", "?"}:
            last_sentence = m.end() + 1
    if last_sentence is not None and word_count(text[:last_sentence]) >= max(1, limit // 2):
        return text[:last_sentence].rstrip()
    return text[:cut].rstrip(" ,;:-\n") + "…"


def language_of(text: str) -> str | None:
    """Langue dominante (code ISO 639-1) : lingua si disponible (image Docker), sinon repli fr/en par mots outils."""
    sample = (text or "").strip()
    if len(words(sample)) < 3:
        return None
    try:

        detector = _detector()
        found = detector.detect_language_of(sample) if detector is not None else None
        if found is not None:
            return found.iso_code_639_1.name.lower()
        return None
    except Exception:  # noqa: BLE001 - dépendance optionnelle absente : heuristique
        pass
    from ..core.explain import detect_language

    return detect_language(sample)


_DETECTOR = None


def _detector():
    global _DETECTOR
    if _DETECTOR is None:
        from lingua import Language, LanguageDetectorBuilder

        _DETECTOR = LanguageDetectorBuilder.from_languages(
            Language.FRENCH, Language.ENGLISH, Language.SPANISH, Language.GERMAN, Language.ITALIAN, Language.ARABIC,
        ).build()
    return _DETECTOR


def _numbers(text: str) -> set[str]:
    out: set[str] = set()
    for m in _NUMBER.finditer(text or ""):
        for part in re.split(r"[.,:h]", m.group(0)):
            if part:
                out.add(str(int(part)))
    return out


def unsupported_details(text: str, sources: list[str], translation: bool = False) -> list[str]:
    """Détails CONCRETS du texte qui n'apparaissent dans aucune source : adresses e-mail, nombres (heures, salles, montants),
    lieux numérotés et, hors traduction, noms propres. Liste triée sans doublon (au plus 8 éléments), vide si tout est fondé.

    Un nombre est accepté s'il figure dans une source (ou à 12 près pour une heure convertie, « 14 h » -> « 2 pm »).
    """
    source = "\n".join(s for s in sources if s)
    folded_source = fold(source)
    found: list[str] = []
    known_emails = {e.casefold() for e in _EMAIL.findall(source)}
    for e in _EMAIL.findall(text or ""):
        if e.casefold() not in known_emails:
            found.append(e)
    body = _EMAIL.sub(" ", text or "")
    body = _PLACEHOLDER.sub(" ", body)
    numbers = _numbers(source)
    rooms = [m for m in _ROOM.finditer(body) if fold(m.group(0)) not in folded_source and not (_numbers(m.group(0)) <= numbers)]
    found += [m.group(0) for m in rooms]
    body = _ROOM.sub(lambda m: " " if any(r.group(0) == m.group(0) for r in rooms) else m.group(0), body)
    for m in _NUMBER.finditer(body):
        parts = {p for p in (_numbers(m.group(0)))}
        if not parts or parts <= numbers:
            continue
        if translation and all(str(int(p) + 12) in numbers or str(int(p) - 12) in numbers for p in parts):
            continue
        if parts <= _STOP_NUMBERS and re.match(r"\s*[.)]", body[m.end(): m.end() + 2]):
            continue
        found.append(m.group(0))
    if not translation:
        source_words = {fold(w) for w in words(source)}
        for m in list(_NAME_AFTER_CUE.finditer(body)) + list(_SIGNATURE.finditer(body)):
            name = m.group("name").strip()
            parts = [fold(p) for p in name.split()]
            if all(p in source_words or p in _CONVENTIONAL for p in parts):
                continue
            found.append(name)
    unique: list[str] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique[:8]


__all__ = ["fold", "language_of", "trim_to_words", "unsupported_details", "word_count", "words"]
