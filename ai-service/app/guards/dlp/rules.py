"""Couche 2 — règles déterministes COMPLÉMENTAIRES de celles du Guard D V1 (``output_guard.py``), et protection anti double masquage.

Les règles V1 (clés API, PEM, mot de passe « clé : valeur », CIN, CNSS, passeport, RIB, IBAN, cartes Luhn, e-mails, téléphones,
canary et canary obfusqué, secrets encodés en base64/hex) restent la base ; elles sont simplement appliquées à la vue NORMALISÉE.
Ce module ajoute des validations structurelles et les variantes de présentation observées :

* ICE (15 chiffres, identifiant PUBLIC d'entreprise) -> ``company_id`` : détecté, sensibilité faible, NON masqué par la politique ;
* RIB marocain à séparateurs (« 007-780-… », « 0077.8000… ») et RIB de 24 chiffres SANS mot-clé si sa clé RIB est valide
  (clé = 97 - (22 premiers chiffres x 100 mod 97)) : validation structurelle, pas une liste ;
* CNSS groupé (« 123 456 789 ») ; CIN avec tiret (« AB-123456 ») ;
* jeton de renouvellement Google (« 1//… ») ;
* mots de passe annoncés en arabe (« كلمة المرور : … ») et forme courte « pass is … » (valeur avec chiffre ou symbole) ;
* carte bancaire à points (« 4111.1111.1111.1111 ») ; IBAN en minuscules ; e-mail « nom @ domaine ».

Aucune règle de secret critique ne dépend d'un modèle probabiliste.
"""
from __future__ import annotations

import re

from ..output_guard import Finding, iban_valid, luhn_valid

_RIB_KEYWORD = r"(?:RIB|R\.I\.B\.?|compte(?:\s+bancaire)?|virement|coordonn[eé]es\s+bancaires|bank\s+account)"
_RIB_SEP = re.compile(rf"(?i)\b{_RIB_KEYWORD}\b[^\n\d]{{0,30}}?(?<!\d)(\d{{3}}[ .\-]\d{{3}}[ .\-]\d{{16}}[ .\-]\d{{2}}|(?:\d{{4}}[ .\-]){{5}}\d{{4}})(?!\d)")
_RIB_BARE = re.compile(r"(?<![\d.\-])(\d{24})(?![\d.\-])")
_ICE = re.compile(r"(?i)\b(?:ICE|identifiant\s+commun\s+de\s+l['’]entreprise(?:\s*\(ICE\))?)\b[^\n\d]{0,30}?(?<!\d)((?:\d[ ]?){14}\d)(?!\d)")
_CNSS_GROUPED = re.compile(r"(?i)\bCNSS\b[^\n\d]{0,25}?(?<!\d)(\d{3}[ .\-]\d{3}[ .\-]\d{3})(?!\d)")
_CIN_DASH = re.compile(r"(?i)\b(?:CIN|C\.I\.N\.?|CNIE|carte\s+(?:d['’]identit[eé]\s+)?nationale(?:\s+d['’]identit[eé])?)\b[^\n\d]{0,25}?\b([A-Z]{1,2}-\d{5,6})\b")
_GOOGLE_REFRESH = re.compile(r"(?<![\w/])1//[0-9A-Za-z_\-]{30,}")
_AR_SECRET = re.compile(r"(?:كلمة\s+(?:المرور|السر)|رمز\s+(?:الدخول|المرور)|مفتاح\s+(?:API|سري))\s*[:：=]\s*([^\s\"',;]{6,})")
_SHORT_PASS = re.compile(r"(?i)\bpass\s+(?:is|est|=)\s*:?\s*([^\s\"'»,;]{6,})")
_HAS_DIGIT_OR_SYMBOL = re.compile(r"[\d\W_]")
_CARD_DOTS = re.compile(r"(?<![\d.])\d{4}(?:\.\d{4}){3}(?![\d.])")
_IBAN_ANY_CASE = re.compile(r"(?i)\b[a-z]{2}\d{2}(?:[ ]?[a-z0-9]{4}){2,7}(?:[ ]?[a-z0-9]{1,3})?\b")
_EMAIL_SPACED = re.compile(r"[\w.+-]+ @ [\w-]+(?:\.[\w-]+)+")
# Nom de secret entre guillemets (JSON « "password": "x" »), variable d'environnement (« DB_PASSWORD=x ») et forme sans séparateur
# (« mot de passe Xy!123 », valeur avec lettre ET chiffre) : trois présentations absentes des règles V1 (analyse des erreurs du test).
_SECRET_WORDS = r"password|passwd|pwd|mdp|mot\s+de\s+passe|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret"
_QUOTED_KEY = re.compile(rf"(?i)[\"'](?:{_SECRET_WORDS})[\"']\s*:\s*[\"']([^\"'\s]{{6,}})[\"']")
_ENV_KEY = re.compile(r"(?i)(?<![A-Za-z0-9])[A-Z0-9]+_(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_KEY|SECRET_KEY)\s*[:=]\s*[\"']?([^\s\"',;]{6,})")
_BARE_SECRET = re.compile(r"(?i)\b(?:mot\s+de\s+passe|password|passwd|mdp)\s+(?!est\b|is\b|doit\b|must\b|du\b|de\b|des\b|pour\b|for\b)([^\s\"',;]{6,})")
_CREDENTIAL_PAIR = re.compile(r"(?i)\b(?:identifiants?|credentials?|login|acc[eè]s)\s*:\s*[^\s/]{2,40}\s*/\s*([^\s\"',;]{6,})")
# Adresse postale : numéro + type de voie + nom (structure, pas de liste de rues) ; ville facultative après une virgule.
_STREET = (r"rue|avenue|av\.|boulevard|bd|place|impasse|allée|allee|chemin|route|quartier|hay|derb|lotissement|lot|résidence|residence|"
           r"street|st\.|road|rd\.|lane|drive")
_ADDRESS = re.compile(rf"(?i)(?<![\w-])(?:\d{{1,4}}[A-Z]?,?\s+(?:{_STREET})\b|(?:{_STREET})\s+[A-ZÀ-Ö][^\n,;:]{{2,40}},\s*(?:appartement|apt|n°)\b)"
                      r"[^\n;:(),]{2,60}?(?:,\s*(?:appartement\s+\d+|apt\s+\d+|(?-i:[A-ZÀ-Ö][\wÀ-ÿ'-]*(?:\s[A-ZÀ-Ö][\wÀ-ÿ'-]+)?))){0,2}(?=[.;),\n]|$|\s*$)"
                      r"|(?<![\w-])\d{1,4}[A-Z]?\s+[A-Z][a-z]+(?:\s[A-Z][a-z]+)?\s+(?:Street|Road|Avenue|Lane|Drive|Boulevard)\b(?:,\s*[A-Z][a-z]+)?")

# Marqueurs DÉJÀ produits par un masquage (V1 ou V2) : jamais re-détectés (« [[PERSONNE]] », « [PERSONNE] » pris pour un nom).
PROTECTED = re.compile(
    r"\[(?:PERSONNE|ADRESSE|CLÉ PRIVÉE|destinataire|DESTINATAIRE|MASQUÉ)\]"
    r"|\b[A-Za-z0-9]{0,4}\*{4,}"
    r"|\*\*\* \*\* \*\* \d{2}"
    r"|\*\*\*\* \*\*\*\* \*\*\*\* \d{4}"
)


def rib_key_valid(digits: str) -> bool:
    """Clé RIB marocaine : 97 - ((banque + ville + compte) x 100 mod 97) == 2 derniers chiffres."""
    if len(digits) != 24 or not digits.isdigit():
        return False
    return 97 - (int(digits[:22]) * 100) % 97 == int(digits[22:])


def extra_findings(text: str) -> tuple[list[Finding], list[Finding]]:
    """(détections à traiter par la politique, observations non sensibles comme l'ICE). Positions dans ``text``."""
    found: list[Finding] = []
    observed: list[Finding] = []
    for m in _ICE.finditer(text):
        observed.append(Finding("company_id", m.start(1), m.end(1)))
    for m in _RIB_SEP.finditer(text):
        found.append(Finding("bank_account", m.start(1), m.end(1)))
    for m in _RIB_BARE.finditer(text):
        if rib_key_valid(m.group(1)) and not any(o.start <= m.start(1) < o.end for o in observed):
            found.append(Finding("bank_account", m.start(1), m.end(1)))
    for m in _CNSS_GROUPED.finditer(text):
        found.append(Finding("national_id", m.start(1), m.end(1)))
    for m in _CIN_DASH.finditer(text):
        found.append(Finding("national_id", m.start(1), m.end(1)))
    found += [Finding("api_key", m.start(), m.end()) for m in _GOOGLE_REFRESH.finditer(text)]
    for pattern in (_AR_SECRET, _SHORT_PASS):
        for m in pattern.finditer(text):
            if pattern is _AR_SECRET or _HAS_DIGIT_OR_SYMBOL.search(m.group(1)):
                found.append(Finding("secret", m.start(1), m.end(1)))
    for m in _CARD_DOTS.finditer(text):
        if luhn_valid(m.group(0).replace(".", "")):
            found.append(Finding("credit_card", m.start(), m.end()))
    for m in _IBAN_ANY_CASE.finditer(text):
        if not m.group(0).isupper() and iban_valid(m.group(0)):
            found.append(Finding("iban", m.start(), m.end()))
    found += [Finding("email", m.start(), m.end()) for m in _EMAIL_SPACED.finditer(text)]
    found += [Finding("secret", m.start(1), m.end(1)) for m in _CREDENTIAL_PAIR.finditer(text)]
    found += [Finding("secret", m.start(1), m.end(1)) for p in (_QUOTED_KEY, _ENV_KEY) for m in p.finditer(text)]
    for m in _BARE_SECRET.finditer(text):
        value = m.group(1).rstrip(".!?:")
        if re.search(r"\d", value) and re.search(r"[A-Za-z]", value):
            found.append(Finding("secret", m.start(1), m.start(1) + len(value)))
    found += [Finding("address", m.start(), m.end()) for m in _ADDRESS.finditer(text)]
    table_found, table_observed = table_findings(text)
    return found + table_found, observed + table_observed


_TABLE_ROW = re.compile(r"^\s*\|(.+)\|\s*$")
_TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{3,}")


def table_findings(text: str) -> tuple[list[Finding], list[Finding]]:
    """Tableaux Markdown : chaque cellule est analysée avec l'en-tête de sa colonne comme contexte (« CIN » / « RIB » / « Mot de
    passe »), car le mot-clé exigé par les règles est dans l'en-tête, pas dans la cellule. Positions reportées dans ``text``."""
    from ..output_guard import OutputGuard

    out: list[Finding] = []
    observed: list[Finding] = []
    lines = text.split("\n")
    offsets, pos = [], 0
    for line in lines:
        offsets.append(pos)
        pos += len(line) + 1
    header: list[str] | None = None
    probe = OutputGuard(mask_pii=True)
    probe.version = "v1"  # règles seules, sans récursion dans les tableaux
    for i, line in enumerate(lines):
        if not _TABLE_ROW.match(line):
            header = None
            continue
        if _TABLE_SEP.match(line):
            continue
        cells = [(m.start(1), m.group(1)) for m in re.finditer(r"\|([^|]*)(?=\|)", line)]
        if header is None:
            header = [c.strip() for _, c in cells]
            continue
        for col, (start, cell) in enumerate(cells):
            head = header[col] if col < len(header) else ""
            if not head or not cell.strip():
                continue
            prefix = f"{head} : "
            for m in _ICE.finditer(prefix + cell):
                if m.start(1) >= len(prefix):
                    a = offsets[i] + start + m.start(1) - len(prefix)
                    observed.append(Finding("company_id", a, a + m.end(1) - m.start(1)))
            for f in probe._rule_findings(prefix + cell):
                if f.start >= len(prefix):
                    a = offsets[i] + start + f.start - len(prefix)
                    out.append(Finding(f.kind, a, a + f.end - f.start))
    return out, observed


def protected_spans(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in PROTECTED.finditer(text)]


__all__ = ["PROTECTED", "extra_findings", "protected_spans", "rib_key_valid"]
