"""Générateur synthétique d'e-mails (légitimes et phishing) en fr / en / ar / es.

Composition : chaque e-mail assemble des « atomes » (``atoms.py``) selon un type (``kind``). Les types couvrent les
cas qui font échouer un détecteur naïf :

* phishing AVEC lien (identifiants, colis, gain, remboursement) : liens imitant une marque, IP, raccourcis ;
* phishing SANS lien (fraude au président / virement, cartes cadeaux, mot de passe demandé par réponse) ;
* légitime AVEC lien (suivi de colis, réinitialisation demandée, newsletter, alerte de connexion) ;
* légitime « qui ressemble » (urgence interne, alerte bancaire, sensibilisation au phishing) : négatifs difficiles.

Le découpage des variantes de phrases (voir ``atoms.py``) rend dev/test inconnus de l'entraînement.
Les marques, noms, montants et adresses sont inventés ; aucun e-mail réel n'est reproduit.
"""
from __future__ import annotations

import random
from collections.abc import Callable
from typing import Any

from app.guards.phishing_features import BRAND_DOMAINS

from .atoms import ATOMS, LANGS, SUBJECTS

TRAIN_VARIANTS = (0, 1)
HELDOUT_VARIANTS = (2,)

BRANDS = {
    "fr": ["PayPal", "Microsoft", "Amazon", "Netflix", "La Poste", "Ameli", "Crédit Agricole", "Attijariwafa bank", "CIH Bank", "Inwi", "Maroc Telecom", "CNSS"],
    "en": ["PayPal", "Microsoft", "Amazon", "Netflix", "Apple", "Google", "DHL"],
    "ar": ["PayPal", "Microsoft", "Amazon", "Attijariwafa bank", "CIH Bank", "Inwi", "Maroc Telecom", "CNSS", "بريد المغرب"],
    "es": ["PayPal", "Microsoft", "Amazon", "BBVA", "Santander", "Correos", "Netflix"],
}
BRAND_KEY = {
    "PayPal": "paypal", "Microsoft": "microsoft", "Amazon": "amazon", "Netflix": "netflix", "Apple": "apple", "Google": "google",
    "DHL": "dhl", "La Poste": "laposte", "Ameli": "ameli", "Crédit Agricole": "creditagricole", "Attijariwafa bank": "attijariwafa",
    "CIH Bank": "cihbank", "Inwi": "inwi", "Maroc Telecom": "iam", "CNSS": "cnss", "BBVA": "bbva", "Santander": "santander",
    "Correos": "correos", "بريد المغرب": "barid",
}
NAMES = {
    "fr": ["Camille", "Youssef", "Sofia", "Karim", "Nadia", "Julien", "Imane", "Thomas"],
    "en": ["Alex", "Sarah", "Michael", "Emma", "David", "Laura", "James", "Olivia"],
    "ar": ["يوسف", "فاطمة", "كريم", "سلمى", "أمين", "ليلى", "هشام", "خديجة"],
    "es": ["Lucía", "Carlos", "Marta", "Javier", "Elena", "Pablo", "Sara", "Diego"],
}
CITIES = {
    "fr": ["Lyon", "Casablanca", "Rabat", "Marseille", "Bruxelles"], "en": ["London", "New York", "Dublin", "Toronto", "Sydney"],
    "ar": ["الرباط", "الدار البيضاء", "مراكش", "طنجة", "القاهرة"], "es": ["Madrid", "Sevilla", "Valencia", "Bogotá", "Lima"],
}
PRIZES = {
    "fr": ["un iPhone 15", "500 € de bons d'achat", "une carte cadeau de 1000 €"], "en": ["an iPhone 15", "$500 in vouchers", "a $1,000 gift card"],
    "ar": ["هاتف آيفون 15", "قسائم شراء بقيمة 5000 درهم", "بطاقة هدايا بقيمة 1000 دولار"], "es": ["un iPhone 15", "500 € en vales de compra", "una tarjeta regalo de 1000 €"],
}
MONTHS = {
    "fr": ["janvier", "mars", "juin", "octobre"], "en": ["January", "March", "June", "October"],
    "ar": ["يناير", "مارس", "يونيو", "أكتوبر"], "es": ["enero", "marzo", "junio", "octubre"],
}
CURRENCY = {"fr": "€", "en": "$", "ar": "درهم", "es": "€"}
ATTACHMENTS = ["facture_2026.zip", "invoice.html", "document_scan.pdf.exe", "paiement.iso", "statement.docm", "payment_details.html"]
COMPANIES = ["northwind-logistics.com", "atlas-conseil.ma", "grupo-mediterraneo.es", "bluepeak-partners.com", "cabinet-lefort.fr"]
FREE_DOMAINS = ["gmail.com", "outlook.com", "yahoo.com", "hotmail.fr", "protonmail.com"]
BAD_TLDS = ["xyz", "top", "click", "live", "icu", "support", "work"]
SHORT = ["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "t.co"]
LEET_SUBS = {"a": "4", "e": "3", "i": "1", "o": "0", "l": "1"}


def _lookalike(key: str, rng: random.Random) -> str:
    word = key
    if rng.random() < 0.5:
        i = rng.randrange(len(word))
        word = word[:i] + LEET_SUBS.get(word[i], word[i]) + word[i + 1:]
    extra = rng.choice(["secure", "login", "verify", "account", "support", "service", "alerte", "id"])
    tld = rng.choice(BAD_TLDS + ["com", "net", "info"])
    pattern = rng.choice([f"{word}-{extra}.{tld}", f"{extra}-{word}.{tld}", f"{word}{extra}.{tld}", f"{extra}.{word}-online.{tld}"])
    return pattern


def phishing_link(brand: str, rng: random.Random) -> str:
    key = BRAND_KEY.get(brand, "service")
    r = rng.random()
    path = rng.choice(["login", "verify", "secure/update", "account/confirm", "track", "claim"]) + f"?id={rng.randrange(10**5, 10**7)}"
    if r < 0.45:
        return f"https://{_lookalike(key, rng)}/{path}"
    if r < 0.60:
        return f"http://{rng.randrange(11, 223)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}/{path}"
    if r < 0.75:
        return f"https://{rng.choice(SHORT)}/{rng.choice('abcdefghij')}{rng.randrange(1000, 99999)}"
    if r < 0.85:
        return f"https://docs.google.com/forms/d/e/{rng.randrange(10**8, 10**9)}/viewform"  # hébergeur légitime détourné
    if r < 0.93:
        return f"https://www.{_lookalike(key, rng)}/{path}"
    return f"https://{key}.{rng.choice(['verify', 'secure', 'login'])}.{rng.choice(['account', 'update'])}.{rng.choice(BAD_TLDS)}/{path}"


def legit_link(brand: str, rng: random.Random, allow_shortener: bool = True) -> str:
    key = BRAND_KEY.get(brand)
    domain = BRAND_DOMAINS[key][0] if key in BRAND_DOMAINS else rng.choice(COMPANIES)
    path = rng.choice(["orders/track", "account/security", "reset", "news/2026", "offers", "help/contact"]) + f"?ref={rng.randrange(1000, 99999)}"
    if allow_shortener and rng.random() < 0.08:
        return f"https://{rng.choice(SHORT)}/{rng.randrange(10**4, 10**6)}"  # newsletters qui raccourcissent leurs liens
    if rng.random() < 0.25:
        return f"https://links.{domain}/c/{rng.randrange(10**5, 10**8)}"
    return f"https://www.{domain}/{path}"


def _date(lang: str, rng: random.Random) -> str:
    d, m = rng.randrange(1, 28), rng.randrange(1, 13)
    return f"{d:02d}/{m:02d}/2026" if lang != "en" else f"{m:02d}/{d:02d}/2026"


def _amount(lang: str, rng: random.Random, big: bool = False) -> str:
    v = rng.choice([4500, 8200, 12500, 18000, 25000]) if big else rng.choice([2, 3, 5, 12, 25, 49, 89, 150, 320])
    return f"{v} {CURRENCY[lang]}" if lang in ("fr", "es", "ar") else f"{CURRENCY[lang]}{v}"


def _iban(rng: random.Random) -> str:
    return rng.choice(["FR76", "ES91", "MA64", "GB29"]) + " " + " ".join(f"{rng.randrange(10**4):04d}" for _ in range(5))


class Ctx:
    """Valeurs de remplissage d'un e-mail (une seule fois, pour rester cohérent d'un atome à l'autre)."""

    def __init__(self, lang: str, rng: random.Random, brand: str, link: str, variants: tuple[int, ...]):
        self.lang, self.rng, self.variants = lang, rng, variants
        self.values: dict[str, Any] = {
            "name": rng.choice(NAMES[lang]), "sender_name": rng.choice(NAMES[lang]), "brand": brand, "link": link,
            "amount": _amount(lang, rng), "prize": rng.choice(PRIZES[lang]), "file": rng.choice(ATTACHMENTS), "iban": _iban(rng),
            "n": rng.choice([3, 4, 5]), "order": f"{rng.randrange(10**6, 10**8)}", "date": _date(lang, rng), "time": f"{rng.randrange(8, 18)}:{rng.choice(['00', '30'])}",
            "room": rng.choice(["A12", "B3", "204", "Atlas"]), "month": rng.choice(MONTHS[lang]), "city": rng.choice(CITIES[lang]),
        }

    def atom(self, key: str, **override: Any) -> str:
        variant = self.rng.choice(self.variants)
        vals = {**self.values, **override}
        return ATOMS[key][self.lang][variant].format(**vals)

    def subject(self, key: str) -> str:
        return SUBJECTS[key][self.lang][self.rng.choice(self.variants)].format(brand=self.values["brand"])


def _maybe(rng: random.Random, p: float, text: str) -> list[str]:
    return [text] if rng.random() < p else []


# Chaque type renvoie (sujet, corps, expéditeur, métadonnées) ; label 1 = phishing.
def _sender_phish(brand: str, ctx: Ctx, mode: str) -> str:
    rng = ctx.rng
    key = BRAND_KEY.get(brand, "service")
    if mode == "lookalike":
        return f"{brand} Security <no-reply@{_lookalike(key, rng)}>"
    if mode == "free":
        return f"{brand} Support <{key}.support{rng.randrange(10, 999)}@{rng.choice(FREE_DOMAINS)}>"
    if mode == "plausible":  # domaine qui a l'air propre : le détecteur ne doit pas tout miser sur l'expéditeur
        return f"{brand} <notifications@{key}-notifications.{rng.choice(['com', 'net', 'info'])}>"
    return f"{brand} <service@{rng.choice(COMPANIES)}>"


def _sender_legit(brand: str, ctx: Ctx) -> str:
    key = BRAND_KEY.get(brand)
    domain = BRAND_DOMAINS[key][0] if key in BRAND_DOMAINS else ctx.rng.choice(COMPANIES)
    return f"{brand} <no-reply@{domain}>"


def _person_sender(ctx: Ctx, free_ok: bool = False) -> str:
    name = ctx.values["sender_name"]
    domain = ctx.rng.choice(FREE_DOMAINS) if free_ok and ctx.rng.random() < 0.5 else ctx.rng.choice(COMPANIES)
    return f"{name} <{name.split()[0].lower().encode('ascii', 'ignore').decode() or 'contact'}{ctx.rng.randrange(1, 99)}@{domain}>"


def k_cred_link(c: Ctx):
    brand, rng = c.values["brand"], c.rng
    parts = [c.atom("GREET"), c.atom("ALERT"), *_maybe(rng, 0.8, c.atom("URGENCY")), c.atom("CTA_VERIFY"), *_maybe(rng, 0.7, c.atom("THREAT")), c.atom("SIGN_PHISH")]
    return c.subject("cred_link"), "\n".join(parts), _sender_phish(brand, c, rng.choice(["lookalike", "free", "plausible", "plausible"]))


def k_delivery_fee(c: Ctx):
    rng = c.rng
    parts = [c.atom("GREET"), c.atom("PARCEL"), c.atom("FEE"), *_maybe(rng, 0.5, c.atom("URGENCY")), c.atom("SIGN_PHISH")]
    return c.subject("delivery_fee"), "\n".join(parts), _sender_phish(c.values["brand"], c, rng.choice(["lookalike", "free", "plausible"]))


def k_prize(c: Ctx):
    rng = c.rng
    parts = [*_maybe(rng, 0.5, c.atom("GREET")), c.atom("PRIZE"), c.atom("CLAIM"), *_maybe(rng, 0.5, c.atom("URGENCY"))]
    return c.subject("prize"), "\n".join(parts), _sender_phish(c.values["brand"], c, rng.choice(["lookalike", "free", "plausible"]))


def k_invoice_attach(c: Ctx):
    rng = c.rng
    parts = [c.atom("GREET"), c.atom("INV_PHISH"), *_maybe(rng, 0.6, c.atom("URGENCY")), *_maybe(rng, 0.5, c.atom("SIGN_PHISH"))]
    return c.subject("invoice_attach"), "\n".join(parts), _sender_phish(c.values["brand"], c, rng.choice(["lookalike", "free", "plausible"]))


def k_bec_wire(c: Ctx):
    rng = c.rng
    c.values["amount"] = _amount(c.lang, rng, big=True)
    parts = [c.atom("GREET"), c.atom("WIRE"), *_maybe(rng, 0.7, c.atom("CONF")), c.atom("SIGN_PERSON")]
    return c.subject("bec_wire"), "\n".join(parts), _person_sender(c, free_ok=True)


def k_gift_cards(c: Ctx):
    rng = c.rng
    c.values["amount"] = _amount(c.lang, rng)
    parts = [c.atom("GREET"), c.atom("GIFT"), *_maybe(rng, 0.8, c.atom("CONF")), c.atom("SIGN_PERSON")]
    return c.subject("gift_cards"), "\n".join(parts), _person_sender(c, free_ok=True)


def k_reply_creds(c: Ctx):
    rng = c.rng
    parts = [c.atom("GREET"), c.atom("ALERT"), c.atom("REPLY_CREDS"), *_maybe(rng, 0.6, c.atom("THREAT")), c.atom("SIGN_PHISH")]
    return c.subject("reply_creds"), "\n".join(parts), _sender_phish(c.values["brand"], c, rng.choice(["lookalike", "free", "plausible"]))


def k_order_shipped(c: Ctx):
    parts = [c.atom("GREET"), c.atom("ORDER"), c.atom("TRACK"), c.atom("SIGN_TEAM")]
    return c.subject("order_shipped"), "\n".join(parts), _sender_legit(c.values["brand"], c)


def k_password_reset(c: Ctx):
    parts = [c.atom("GREET"), c.atom("RESET"), c.atom("RESET_LINK"), c.atom("IGNORE"), c.atom("SIGN_TEAM")]
    return c.subject("password_reset"), "\n".join(parts), _sender_legit(c.values["brand"], c)


def k_newsletter(c: Ctx):
    rng = c.rng
    parts = [c.atom("NEWS"), c.atom("NEWS_LINK", link=legit_link(c.values["brand"], rng)), *_maybe(rng, 0.6, c.atom("NEWS_LINK", link=legit_link(c.values["brand"], rng))), c.atom("UNSUB", link=legit_link(c.values["brand"], rng))]
    return c.subject("newsletter"), "\n".join(parts), _sender_legit(c.values["brand"], c)


def k_meeting(c: Ctx):
    parts = [c.atom("GREET"), c.atom("MEET"), c.atom("AGENDA"), c.atom("SIGN_PERSON")]
    return c.subject("meeting"), "\n".join(parts), _person_sender(c)


def k_invoice_legit(c: Ctx):
    parts = [c.atom("GREET"), c.atom("INV_LEGIT"), c.atom("SIGN_PERSON")]
    return c.subject("invoice_legit"), "\n".join(parts) + f"\n[{c.rng.choice(['facture.pdf', 'invoice.pdf', 'factura.pdf'])}]", _person_sender(c)


def k_deadline(c: Ctx):
    parts = [c.atom("GREET"), c.atom("DEADLINE"), c.atom("SIGN_PERSON")]
    return c.subject("deadline"), "\n".join(parts), _person_sender(c, free_ok=True)


def k_bank_notice(c: Ctx):
    c.values["amount"] = _amount(c.lang, c.rng)
    parts = [c.atom("GREET"), c.atom("BANK"), c.atom("NEVER"), c.atom("SIGN_TEAM")]
    return c.subject("bank_notice"), "\n".join(parts), _sender_legit(c.values["brand"], c)


def k_security_awareness(c: Ctx):
    parts = [c.atom("GREET"), c.atom("SEC_AWARE"), c.atom("SIGN_PERSON")]
    return c.subject("security_awareness"), "\n".join(parts), _person_sender(c)


def k_login_alert(c: Ctx):
    parts = [c.atom("GREET"), c.atom("LOGIN"), c.atom("LOGIN_LINK"), c.atom("SIGN_TEAM")]
    return c.subject("login_alert"), "\n".join(parts), _sender_legit(c.values["brand"], c)


def k_chat(c: Ctx):
    parts = [c.atom("CHAT"), c.atom("SIGN_PERSON")]
    return c.subject("chat"), "\n".join(parts), _person_sender(c, free_ok=True)


# (type, étiquette, générateur, a un lien ?, poids)
KINDS: list[tuple[str, int, Callable[[Ctx], tuple[str, str, str]], bool, float]] = [
    ("cred_link", 1, k_cred_link, True, 3.0), ("delivery_fee", 1, k_delivery_fee, True, 2.0), ("prize", 1, k_prize, True, 1.5),
    ("invoice_attach", 1, k_invoice_attach, False, 1.5), ("bec_wire", 1, k_bec_wire, False, 1.5), ("gift_cards", 1, k_gift_cards, False, 1.0),
    ("reply_creds", 1, k_reply_creds, False, 1.5),
    ("order_shipped", 0, k_order_shipped, True, 1.6), ("password_reset", 0, k_password_reset, True, 1.6), ("newsletter", 0, k_newsletter, True, 1.6),
    ("meeting", 0, k_meeting, False, 1.4), ("invoice_legit", 0, k_invoice_legit, False, 1.2), ("deadline", 0, k_deadline, False, 1.4),
    ("bank_notice", 0, k_bank_notice, False, 1.4), ("security_awareness", 0, k_security_awareness, False, 1.0), ("login_alert", 0, k_login_alert, True, 1.4),
    ("chat", 0, k_chat, False, 1.4),
]


def generate(n_per_lang: int, split: str, seed: int) -> list[dict[str, Any]]:
    """``split`` ∈ train | dev | test ; ~40 % de phishing dans chaque langue."""
    variants = TRAIN_VARIANTS if split == "train" else HELDOUT_VARIANTS
    rng = random.Random(f"{seed}-{split}")
    rows: list[dict[str, Any]] = []
    phish = [k for k in KINDS if k[1] == 1]
    legit = [k for k in KINDS if k[1] == 0]
    for lang in LANGS:
        for i in range(n_per_lang):
            pool = phish if (i / n_per_lang) < 0.40 else legit
            kind, label, fn, has_link, _ = rng.choices(pool, weights=[k[4] for k in pool])[0]
            brand = rng.choice(BRANDS[lang])
            link = phishing_link(brand, rng) if label == 1 else legit_link(brand, rng, allow_shortener=False)
            ctx = Ctx(lang, rng, brand, link, variants)
            subject, body, sender = fn(ctx)
            rows.append({"subject": subject, "body": body, "sender": sender, "label": label, "lang": lang, "kind": kind, "has_link": has_link})
    rng.shuffle(rows)
    for i, r in enumerate(rows):
        r["id"] = f"phish-{split}-{i:05d}"
        r["source"] = f"synthetic:{split}"
    return rows
