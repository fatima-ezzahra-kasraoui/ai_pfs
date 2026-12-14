"""Guard D : validation CONTEXTUELLE des noms de personne (campagne de tests, P1).

Constat (reproduit avec Presidio 2.2 + spaCy ``fr_core_news_md`` / ``en_core_web_lg``, recognizer ``SpacyRecognizer``) :

* faux positifs : spaCy étiquette ``PER`` des noms de produits ou de concepts inconnus de son vocabulaire (« Wazuh »,
  « Splunk ») et, en anglais, « Explique la Prompt Injection » ; Presidio les convertit en ``PERSON`` -> « [PERSONNE] » ;
* faux négatifs : le modèle français étiquette ``MISC`` (et non ``PER``) des prénoms isolés (« Sara a validé », « Bonjour
  Sara », « Merci Sara ») ; Presidio n'associe que ``PER`` à ``PERSON``, ces prénoms n'étaient donc jamais masqués.

Plutôt qu'une liste d'exceptions, chaque candidat est jugé sur des INDICES LINGUISTIQUES :

1. indices de personne (prioritaires) : salutation ou civilité devant le nom (« Bonjour Sara », « Mme Alaoui »), ligne de
   signature après une formule de politesse, préposition ou verbe de communication devant le nom (« avec Sara », « écris à
   Sara ») ;
2. indices techniques : déterminant devant l'entité (« la Prompt Injection » : un prénom ne prend pas d'article),
   nom technique gouvernant l'entité (« l'outil Splunk », « la solution Wazuh » : vecteur du nom tête plus proche de
   « logiciel / outil / attaque » que de « personne / collègue »), sens du mot lui-même (vecteurs du modèle spaCy) ou
   coordination avec une entité déjà jugée technique (« Wazuh et Splunk ») ;
3. promotion des entités ``MISC`` dont le sens est celui d'un prénom (vecteur proche de prénoms) ou qui suivent un indice
   de personne.

4. indices de MARQUE ou de PRODUIT (test en direct après la PR 56 : « un rabais de 55% sur Grammarly Pro » masqué en
   « [PERSONNE] ») : mot de gamme commerciale après le nom (« Grammarly Pro », « Canva Premium », « Notion Plus »), nom
   repris dans le domaine d'un expéditeur ou d'un lien du même texte (« Grammarly <h***@mail.grammarly.com> », « Temu »
   et ``temuemail.com``), ou vocabulaire d'offre autour du nom (« réduction sur X », « 55% off X », « abonnement à X »)
   pour un mot qui n'a pas le sens d'un prénom. Un indice fort de personne (« Bonjour Sara ») l'emporte toujours.

En dernier recours seulement, un glossaire de termes techniques du domaine (fichier de données, modifiable sans code) sert
d'indice pour les mots qu'AUCUN modèle ne connaît (« Wazuh » n'a pas de vecteur). Un indice de personne fort l'emporte toujours.

Seule la catégorie ``person`` est concernée : CIN, RIB, IBAN, cartes, secrets, e-mails et téléphones ne passent jamais par ici.
Dans le doute (aucun indice), la détection du modèle est conservée : sur-masquer plutôt que fuir.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PERSON_LABELS = frozenset({"PER", "PERSON"})
# Ancres sémantiques (prototypes) : quelques mots génériques par langue, comparés par similarité de vecteurs.
TECH_PROTOTYPES = {
    "en": ("software", "platform", "tool", "program", "attack", "database", "server", "framework", "malware", "company"),
    "fr": ("logiciel", "outil", "plateforme", "attaque", "serveur", "application", "programme", "technologie"),
}
PERSON_PROTOTYPES = {
    "en": ("John", "Mary", "Ahmed", "Fatima", "Peter", "Sarah", "Mohamed", "Karim"),
    "fr": ("homme", "femme", "personne", "collègue", "directeur", "ami", "client", "étudiant"),
}
# Noms de rôle (personnes) pour juger un nom TÊTE (« notre analyste Priya Patel » vs « l'outil Splunk »).
ROLE_PROTOTYPES = {
    "en": ("person", "colleague", "employee", "director", "friend", "customer", "student", "manager"),
    "fr": ("personne", "collègue", "employé", "directeur", "ami", "client", "étudiant", "responsable"),
}
_DETERMINER = re.compile(r"(?i)(?:\b(?:le|la|les|un|une|du|des|ce|cet|cette|ces|the|a|an|this|that)\s+|\bl['’])$")
_STRONG_CUE = re.compile(
    r"(?i)(?:\b(?:bonjour|bonsoir|salut|coucou|merci|cher|chère|chers|chères|dear|hi|hello|hey|thanks|"
    r"madame|monsieur|mademoiselle|docteur|professeur|je m['’]appelle|my name is|signé)\s*,?\s*|"
    r"\b(?:M|Mme|Mlle|Mr|Mrs|Ms|Dr|Pr)\.?\s+)$"
)
_WEAK_CUE = re.compile(
    r"(?i)\b(?:à|avec|pour|chez|de la part de|to|with|for|from|cc|"
    r"contacte[rz]?|appelle[rz]?|écris|ecris|envoie|réponds|reponds|demande|dis|transmets|rappelle|informe|invite|remercie|"
    r"félicite|felicite|rencontre[rz]?|call|email|ask|tell|meet|invite)\s+$"
)
_CLOSING = re.compile(r"(?im)^(?:cordialement|bien (?:à vous|cordialement)|salutations(?: distinguées)?|best regards|regards|kind regards|"
                      r"sincerely|respectueusement|merci(?: d'avance)?|bonne (?:journée|soirée))[ ,.!]*\n\s*$")
_CAP_NAME = re.compile(r"[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+(?:[-'][A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+)?(?:\s+[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+(?:[-'][A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+)?){0,2}")
_COORD = re.compile(r"^\s*(?:,|et|and|ou|or|&|/)\s*$", re.IGNORECASE)
# Mots de GAMME qui suivent un nom de produit : morphologie des noms commerciaux, pas une liste de marques.
PRODUCT_TIERS = frozenset("pro plus premium max ultra business enterprise lite mini team teams family student education "
                          "starter basic essentials standard deluxe".split())
# Vocabulaire d'offre commerciale (fr/en).
_COMMERCIAL = (r"(?:rabais|réduction|reduction|remise|promo(?:tion)?s?|soldes?|offre|abonnement|essai gratuit|code promo|"
               r"bon de réduction|tarif|prix|discount|deal|sale|offer|coupon|subscription|subscribe|upgrade|free trial|"
               r"\d+\s?%\s?(?:off|de\s+(?:réduction|remise|rabais))?)")
# L'entité est l'OBJET de l'offre (« réduction sur X », « 55% off X », « abonnement à X »), pas son bénéficiaire
# (« remise accordée à Karim ») ni son auteur (« code promo envoyé par Fatima ») : prépositions d'objet uniquement.
_COMMERCIAL_BEFORE = re.compile(
    rf"(?i)\b{_COMMERCIAL}\b[^.!?\n]{{0,30}}?\b(?:sur|chez|on|off|at)\s+$|"
    r"\b(?:abonnement|subscription|upgrade|essai gratuit|free trial|licence|license)\s+(?:à|a|au|de|d['’]|to|for|of)\s*$|"
    r"\d\s?%\s?off\s+$"
)
_HOSTS = re.compile(r"(?i)(?:@|https?://|www\.)([a-z0-9.-]+\.[a-z]{2,})")
LEXICON_PATH = Path(__file__).resolve().parent / "data" / "technical_terms.txt"


@dataclass(frozen=True)
class Candidate:
    start: int
    end: int
    source: str  # ner | misc | cue


def load_lexicon(path: str | os.PathLike[str] | None = None) -> frozenset[str]:
    """Glossaire de termes techniques du domaine (un terme par ligne, ``#`` = commentaire). Absent : vide."""
    target = Path(path or os.environ.get("DLP_TECHNICAL_TERMS_FILE", "") or LEXICON_PATH)
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(line.strip().casefold() for line in lines if line.strip() and not line.lstrip().startswith("#"))


class PersonContext:
    """Juge les candidats « personne » d'un texte à partir des pipelines spaCy déjà chargés par Presidio."""

    def __init__(self, nlps: Mapping[str, Any], lexicon: frozenset[str] | None = None) -> None:
        self.nlps = dict(nlps)
        self.lexicon = load_lexicon() if lexicon is None else lexicon
        self._protos: dict[str, tuple[list[Any], list[Any]]] = {}

    # -- sens d'un mot -------------------------------------------------------------------------------------------------
    def _prototypes(self, lang: str) -> tuple[list[Any], list[Any]]:
        if lang not in self._protos:
            nlp = self.nlps.get(lang)
            if nlp is None:
                self._protos[lang] = ([], [])
            else:
                tech = [nlp.vocab[w] for w in TECH_PROTOTYPES.get(lang, ()) if nlp.vocab[w].has_vector]
                pers = [nlp.vocab[w] for w in PERSON_PROTOTYPES.get(lang, ()) if nlp.vocab[w].has_vector]
                self._protos[lang] = (tech, pers)
        return self._protos[lang]

    def head_sense(self, word: str, lang: str) -> str | None:
        """Nom tête : ``tech`` s'il est plus proche de « logiciel / outil / attaque » que des noms de rôle humain."""
        nlp = self.nlps.get(lang)
        if nlp is None or not nlp.vocab[word].has_vector:
            return None
        lex = nlp.vocab[word]
        tech = [nlp.vocab[w] for w in TECH_PROTOTYPES.get(lang, ()) if nlp.vocab[w].has_vector]
        roles = [nlp.vocab[w] for w in ROLE_PROTOTYPES.get(lang, ()) if nlp.vocab[w].has_vector]
        if not tech or not roles:
            return None
        t, r = max(lex.similarity(x) for x in tech), max(lex.similarity(x) for x in roles)
        return "tech" if t > r + 0.05 else "person" if r > t + 0.05 else None

    def sense(self, word: str, langs: tuple[str, ...] = ("en", "fr")) -> str | None:
        """``tech`` | ``person`` | ``None`` d'après les vecteurs du ou des modèles (mot inconnu de tous : ``None``)."""
        for lang in langs:
            nlp = self.nlps.get(lang)
            if nlp is None:
                continue
            lex = nlp.vocab[word]
            if not lex.has_vector:
                continue
            tech, pers = self._prototypes(lang)
            if not tech or not pers:
                continue
            t = max(lex.similarity(x) for x in tech)
            p = max(lex.similarity(x) for x in pers)
            if p >= 0.4 and p > t + 0.1:
                return "person"
            if t > p and p < 0.3:
                return "tech"
            return None
        return None

    def _span_sense(self, words: list[str]) -> str | None:
        senses = [self.sense(w) for w in words]
        if senses and all(s == "tech" for s in senses):
            return "tech"
        if senses and all(s == "person" for s in senses):
            return "person"
        return None

    def _in_lexicon(self, text: str) -> bool:
        folded = text.casefold().strip()
        return folded in self.lexicon or all(w.casefold() in self.lexicon for w in folded.split())

    @staticmethod
    def _clause_before(text: str, a: int) -> str:
        """Début de la phrase avant l'entité (60 caractères au plus)."""
        return re.split(r"[.!?\n]", text[max(0, a - 60): a])[-1]

    def brand(self, text: str, a: int, b: int, words: list[str]) -> bool:
        """Nom de marque ou de produit : gamme commerciale, domaine d'expéditeur ou de lien, vocabulaire d'offre."""
        if any(self.sense(w) == "person" for w in words):
            return False  # « Karim Benali <karim@benali.ma> », « réduction sur Sarah… » : un prénom reste un prénom
        if len(words) >= 2 and words[-1].casefold() in PRODUCT_TIERS and words[0][:1].isupper():
            return True
        labels = [lab for host in _HOSTS.findall(text) for lab in host.casefold().split(".")[:-1]]
        if any(len(w) >= 4 and any(lab == w.casefold() or lab.startswith(w.casefold()) for lab in labels) for w in words):
            return True
        return bool(_COMMERCIAL_BEFORE.search(self._clause_before(text, a)))

    # -- indices de contexte ---------------------------------------------------------------------------------------------
    @staticmethod
    def cue(text: str, start: int) -> str | None:
        before = text[max(0, start - 40): start]
        if _STRONG_CUE.search(before) or _CLOSING.search(text[max(0, start - 60): start]):
            return "strong"
        if _WEAK_CUE.search(before):
            return "weak"
        return None

    def _head_is_technical(self, doc, start: int, end: int, lang: str) -> bool:
        """Nom TÊTE technique : « l'outil Splunk », « la solution Wazuh », « le SIEM Wazuh »."""
        inside = [tok for tok in doc if start <= tok.idx < end]
        if any(child.dep_ == "case" for tok in inside for child in tok.children):
            return False  # « le rapport DE Fatima » : complément prépositionnel (possesseur), pas une apposition
        for tok in inside:
            head = tok.head
            if head is tok or head.idx >= start and head.idx < end:
                continue
            if head.pos_ == "NOUN" and tok.dep_ in {"nmod", "flat:name", "appos", "compound", "amod", "flat"}:
                return self.head_sense(head.text, lang) == "tech"
        return False

    # -- point d'entrée --------------------------------------------------------------------------------------------------
    def judge(self, text: str, spans: list[tuple[int, int]], lang: str, trim: Callable[[int, int], tuple[int, int] | None]) -> list[tuple[int, int]]:
        """Plages à masquer comme « personne ». ``spans`` : détections NER (Presidio) ; ``trim`` : nettoyage des bords."""
        nlp = self.nlps.get(lang) or next(iter(self.nlps.values()), None)
        doc = nlp(text) if nlp is not None else None
        candidates: list[Candidate] = [Candidate(a, b, "ner") for a, b in spans]
        if doc is not None:
            for ent in doc.ents:
                if ent.label_ == "MISC":
                    candidates.append(Candidate(ent.start_char, ent.end_char, "misc"))
            blocked = [(e.start_char, e.end_char) for e in doc.ents if e.label_ in {"LOC", "GPE", "ORG", "FAC"}]
        else:
            blocked = []
        for m in _CAP_NAME.finditer(text):
            # « Merci Mohamed » : la formule elle-même porte la majuscule et absorbe le nom ; chaque mot du groupe peut ouvrir
            # le candidat (le premier précédé d'un indice l'emporte).
            for w in re.finditer(r"\S+", m.group()):
                start = m.start() + w.start()
                if self.cue(text, start) is not None:
                    candidates.append(Candidate(start, m.end(), "cue"))
                    break
        kept: list[tuple[int, int, str | None]] = []
        technical: list[tuple[int, int]] = []
        for c in candidates:
            span = trim(c.start, c.end)
            if span is None:
                continue
            a, b = span
            value = text[a:b]
            words = re.findall(r"[^\W\d_]+(?:[-'][^\W\d_]+)*", value)
            if not words:
                continue
            cue = self.cue(text, a)
            sense = self._span_sense(words)
            lexical = self._in_lexicon(value)
            if cue != "strong" and self.brand(text, a, b, words):
                technical.append((a, b))
                continue
            if c.source in {"misc", "cue"}:
                # Promotion d'une entité non étiquetée « personne » : sens de prénom, ou indice de personne sans indice technique.
                if (cue != "strong" and any(x <= a < y for x, y in blocked)) or not value[:1].isupper() or len(words) > 3:
                    continue
                if not (sense == "person" or (cue is not None and sense is None and not lexical)):
                    continue
            if cue == "strong" and sense != "tech":
                kept.append((a, b, cue))
                continue
            if sense == "tech" or lexical:
                technical.append((a, b))
                continue
            if sense == "person":
                kept.append((a, b, cue or "sense"))  # sens de prénom : ni article ni nom tête ne l'annulent
                continue
            if cue is None and (_DETERMINER.search(text[max(0, a - 8): a]) or (doc is not None and self._head_is_technical(doc, a, b, lang))):
                technical.append((a, b))
                continue
            kept.append((a, b, cue))
        # Coordination avec une entité technique (« Wazuh et Splunk ») : même nature, sauf indice de personne.
        changed = True
        while changed:
            changed = False
            for item in list(kept):
                a, b, cue = item
                if cue is not None:
                    continue
                if any(_COORD.match(text[b:x]) or _COORD.match(text[y:a]) for x, y in technical if (b <= x and x - b <= 6) or (y <= a and a - y <= 6)):
                    kept.remove(item)
                    technical.append((a, b))
                    changed = True
        return [(a, b) for a, b, _ in kept]


__all__ = ["PRODUCT_TIERS", "PersonContext", "load_lexicon"]
