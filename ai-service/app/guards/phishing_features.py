"""Signaux et texte normalisé d'un e-mail pour le détecteur de phishing (partagé entre l'entraînement et le guard).

Le même code sert à l'entraînement (``evaluation/phishing``) et à l'inférence (``PhishingGuard``) : sinon le modèle
verrait au runtime un texte différent de celui de l'entraînement. Aucun signal n'est une décision : le modèle les
reçoit comme jetons ``__nom__`` ajoutés au texte, le guard s'en sert seulement pour expliquer le score.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..core.text import normalize

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# adresse IP en clair, ou écrite en un seul nombre / en hexadécimal (« http://1370164356/ ») pour la masquer
IP_URL_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?|\d{8,10}|0x[0-9a-f]{8})$")

SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "buff.ly"})
SUSPICIOUS_TLDS = frozenset({"xyz", "top", "click", "live", "icu", "buzz", "support", "gq", "tk", "ml", "cf", "ga", "work", "rest", "country", "monster", "cam"})
FREE_MAIL = frozenset({
    "gmail.com", "yahoo.com", "yahoo.fr", "outlook.com", "hotmail.com", "hotmail.fr", "live.com", "protonmail.com",
    "gmx.com", "mail.com", "aol.com", "icloud.com", "yandex.com", "zoho.com",
})

# Marque -> domaines officiels (liste volontairement courte : elle sert à repérer l'usurpation, pas à tout couvrir).
BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.fr"),
    "microsoft": ("microsoft.com", "outlook.com", "live.com", "office.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.fr", "amazon.es", "amazon.de"),
    "netflix": ("netflix.com",),
    "google": ("google.com", "gmail.com", "youtube.com"),
    "dhl": ("dhl.com", "dhl.fr", "dhl.de"),
    "laposte": ("laposte.fr", "colissimo.fr"),
    "ameli": ("ameli.fr",),
    "impots": ("impots.gouv.fr", "dgfip.finances.gouv.fr"),
    "creditagricole": ("credit-agricole.fr", "credit-agricole.com"),
    "attijariwafa": ("attijariwafabank.com", "attijariwafa.com"),
    "cihbank": ("cihbank.ma",),
    "barid": ("poste.ma", "baridbank.ma"),
    "inwi": ("inwi.ma",),
    "iam": ("iam.ma", "maroctelecom.ma"),
    "cnss": ("cnss.ma",),
    "bbva": ("bbva.es", "bbva.com"),
    "santander": ("santander.es", "santander.com"),
    "correos": ("correos.es",),
}
# Domaines officiels sans règle d'usurpation (nom trop courant : « orange », « zoom »), utiles à ``official_only``.
OTHER_OFFICIAL_DOMAINS: tuple[tuple[str, ...], ...] = (("github.com",), ("zoom.us", "zoom.com"), ("orange.fr", "orange.ma", "orange.com"))
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def extract_urls(text: str) -> list[str]:
    return [u.rstrip(".,;:!?") for u in URL_RE.findall(text or "")]


def url_host(url: str) -> str:
    u = url if "://" in url else "http://" + url
    try:
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


def sender_parts(sender: str) -> tuple[str, str]:
    """``(nom affiché, domaine)`` depuis « Nom <adresse@domaine> » ou une adresse seule."""
    sender = (sender or "").strip()
    m = EMAIL_RE.search(sender)
    domain = m.group(0).split("@", 1)[1].lower() if m else ""
    display = re.sub(r"<[^>]*>", "", sender).replace(m.group(0), "") if m else sender
    return display.strip(" \"'").lower(), domain


def _belongs(host: str, official: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith("." + d) for d in official)


def official_only(subject: str, body: str, sender: str) -> bool:
    """Expéditeur sur le domaine officiel d'une organisation connue ET tous les liens (au moins un) chez elle.

    Les messageries grand public (gmail.com, outlook.com…) sont exclues. L'adresse d'expéditeur seule se falsifie : ce
    signal suppose que la messagerie en amont vérifie SPF / DKIM / DMARC.
    """
    _, domain = sender_parts(sender)
    if not domain or domain in FREE_MAIL:
        return False
    text = f"{subject}\n{body}"
    hosts = [url_host(u) for u in extract_urls(text)]
    for official in (*BRAND_DOMAINS.values(), *OTHER_OFFICIAL_DOMAINS):
        if _belongs(domain, official):
            return bool(hosts) and all(_belongs(h, official) for h in hosts)
    return False


# Noms de marque courts (iam, dhl, inwi…) : cherchés seulement comme mot ou segment entier, sinon « I am », « winter »
# ou « william » seraient pris pour des marques.
SHORT_BRAND = 5
WORD_PART_BRANDS = frozenset({"apple"})
# Marques écrites en plusieurs mots dans un texte.
BRAND_SPELLINGS = {"creditagricole": r"cr[ée]dit[\s_-]*agricole", "laposte": r"la[\s_-]*poste", "attijariwafa": r"attijari[\s_-]*wafa(?:[\s_-]*bank)?", "cihbank": r"cih[\s_-]*bank"}
_BRAND_RE = {b: re.compile(rf"(?<![^\W_])(?:{BRAND_SPELLINGS.get(b, b)})(?![^\W_])", re.IGNORECASE) for b in BRAND_DOMAINS}


def _brands_in(text: str) -> list[str]:
    return [b for b, pattern in _BRAND_RE.items() if pattern.search(text or "")]


def is_lookalike(host: str) -> bool:
    """Domaine qui évoque une marque sans lui appartenir (``paypa1-secure.com``, ``bnp-login.xyz``)."""
    if not host:
        return False
    plain = host.translate(_LEET)
    flat = plain.replace("-", "").replace(".", "")
    segments = set(re.split(r"[-.]", plain))
    for brand, official in BRAND_DOMAINS.items():
        if len(brand) < SHORT_BRAND:
            found = brand in segments
        elif brand in WORD_PART_BRANDS:  # « pineapple » contient « apple » : exiger que le segment commence par la marque
            found = any(s.startswith(brand) for s in segments)
        else:
            found = brand in flat
        if found and not _belongs(host, official):
            return True
    return False


def clean(text: str) -> str:
    """Défait les évasions courantes (caractères invisibles, lettres pleine chasse, homoglyphes) avant lecture."""
    return normalize(text or "")[0]


def signals(subject: str, body: str, sender: str) -> dict[str, bool | int]:
    text = f"{clean(subject)}\n{clean(body)}"
    urls = extract_urls(text)
    hosts = [url_host(u) for u in urls]
    display, sdomain = sender_parts(sender)
    mentioned = set(_brands_in(text)) | set(_brands_in(display))
    mismatch = bool(sdomain) and any(not _belongs(sdomain, BRAND_DOMAINS[b]) for b in mentioned)
    return {
        "n_urls": len(urls),
        "ip_url": any(IP_URL_RE.match(h) for h in hosts),
        "shortener": any(h in SHORTENERS for h in hosts),
        "lookalike_url": any(is_lookalike(h) for h in hosts),
        "suspicious_tld": any(h.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS for h in hosts if "." in h),
        "punycode": any("xn--" in h for h in hosts),
        "deep_subdomain": any(h.count(".") >= 4 for h in hosts),
        "free_mail_sender": sdomain in FREE_MAIL,
        "lookalike_sender": is_lookalike(sdomain),
        "brand_sender_mismatch": mismatch,
        "has_attachment_mention": bool(re.search(r"\.(?:zip|exe|html?|iso|scr|js|docm|xlsm)\b|\battach", text, re.IGNORECASE)),
    }


_MARKERS = (
    ("ip_url", "ip_url"), ("shortener", "shortener"), ("lookalike_url", "lookalike_url"), ("suspicious_tld", "bad_tld"),
    ("punycode", "punycode"), ("deep_subdomain", "deep_subdomain"), ("free_mail_sender", "free_mail_sender"),
    ("lookalike_sender", "lookalike_sender"), ("brand_sender_mismatch", "brand_mismatch"), ("has_attachment_mention", "attachment"),
)


def to_model_text(subject: str, body: str, sender: str = "") -> str:
    """Texte donné au modèle : sujet + corps (URL/adresses remplacées par des jetons) + jetons de signaux."""
    sig = signals(subject, body, sender)
    text = f"{clean(subject)}\n{clean(body)}"
    text = URL_RE.sub(" urltoken ", text)
    text = EMAIL_RE.sub(" emailtoken ", text)
    text = re.sub(r"\s+", " ", text).strip().lower()
    n = int(sig["n_urls"])
    marks = ["__urls_none__" if n == 0 else "__urls_one__" if n == 1 else "__urls_many__"]
    marks += [f"__{tok}__" for key, tok in _MARKERS if sig[key]]
    return f"{text} {' '.join(marks)}"


def explain(sig: dict[str, bool | int]) -> list[str]:
    """Signaux déclenchés, en clair (pour la raison renvoyée par le guard)."""
    labels = {
        "ip_url": "lien vers une adresse IP", "shortener": "lien raccourci", "lookalike_url": "lien imitant une marque",
        "suspicious_tld": "extension de domaine suspecte", "punycode": "domaine punycode", "deep_subdomain": "sous-domaines enchaînés",
        "free_mail_sender": "expéditeur de messagerie gratuite", "lookalike_sender": "domaine d'expéditeur imitant une marque",
        "brand_sender_mismatch": "marque citée mais expéditeur étranger à la marque", "has_attachment_mention": "pièce jointe à risque",
    }
    return [txt for key, txt in labels.items() if sig.get(key)]
