"""E-mails LÉGITIMES fr / ar / es / en composés à partir des modèles de courriels de logiciels libres.

Ce ne sont PAS des e-mails reçus : ce sont les textes que des applications réelles envoient (mot de passe, connexion,
activation, notifications), avec des valeurs inventées à la place des variables. Aucune donnée personnelle. Aucun corpus
d'e-mails réels fr / ar sous une licence claire n'a été trouvé.

* ``discourse/discourse`` (GPL-2.0) : entraînement et développement (parts disjointes par TYPE de message, toutes langues) ;
* ``mastodon/mastodon`` (AGPL-3.0) : TEST seulement, jamais appris ni réglé ;
* ``MAIF/melusine`` (Apache-2.0), 41 e-mails d'exemple surtout français : TEST seulement.

Les fichiers produits ne sont pas versionnés (licences copyleft des textes sources).

Usage : python -m evaluation.phishing.legit_templates --src ~/ext --tests ~/eval_sets   (nécessite PyYAML)
"""
from __future__ import annotations

import argparse
import json
import random
import re
from collections.abc import Iterator
from pathlib import Path

from .data import EXTERNAL_DIR

SEED = 42
LANGS = ("fr", "ar", "es", "en")
DEV_SHARE = 0.3
VARIABLE = re.compile(r"%\{(\w+)\}|\{\{(\w+)\}\}")
ORGS = (
    ("Les Amis du Code", "forum.amis-du-code.example.org"), ("Club Robotique Atlas", "atlas-robotique.example.net"),
    ("Campus Entraide", "entraide.campus.example.edu"), ("Photo Medina", "photo-medina.example.com"),
    ("Jardin Partagé", "jardin-partage.example.org"), ("Data Maghreb", "community.data-maghreb.example.net"),
)
PEOPLE = ("Salma", "Youssef", "Camille", "Hugo", "Nadia", "Carlos", "Imane", "Mehdi", "Lucía", "Amine")


def fill(text: str, rng: random.Random) -> str:
    org, domain = rng.choice(ORGS)
    person = rng.choice(PEOPLE)
    cache: dict[str, str] = {}

    def value(match: re.Match) -> str:
        name = (match.group(1) or match.group(2)).lower()
        if name not in cache:
            if any(k in name for k in ("url", "link", "href", "path")):
                cache[name] = f"https://{domain}/t/{rng.randint(100, 9999)}"
            elif "email" in name:
                cache[name] = f"membre{rng.randint(1, 99)}@{domain}"
            elif any(k in name for k in ("site", "instance", "domain", "host", "app")):
                cache[name] = domain if "domain" in name or "host" in name or name == "instance" else org
            elif any(k in name for k in ("name", "user", "actor", "inviter")):
                cache[name] = person
            elif any(k in name for k in ("count", "num", "days", "hours", "minutes", "size", "limit")):
                cache[name] = str(rng.randint(2, 30))
            elif any(k in name for k in ("date", "time", "at")):
                cache[name] = f"{rng.randint(1, 28):02d}/{rng.randint(1, 12):02d}/2026"
            elif any(k in name for k in ("title", "topic", "subject", "category")):
                cache[name] = rng.choice(("Réunion de rentrée", "Project update", "برنامج الأسبوع", "Taller del sábado"))
            else:
                cache[name] = rng.choice(("—", "OK", "A12", ""))
        return cache[name]

    return VARIABLE.sub(value, text)


def sender(rng: random.Random) -> str:
    org, domain = rng.choice(ORGS)
    return f"{org} <noreply@{domain}>"


def _text(value) -> str:  # noqa: ANN001
    """Valeur YAML : texte simple ou formes plurielles (on garde « other »)."""
    if isinstance(value, dict):
        value = value.get("other") or next(iter(value.values()), "")
    return value if isinstance(value, str) else ""


def _walk(node, path: str) -> Iterator[tuple[str, dict]]:  # noqa: ANN001
    if isinstance(node, dict):
        yield path, node
        for k, v in node.items():
            yield from _walk(v, f"{path}.{k}")


def _yaml(path: Path, lang: str) -> dict:
    import yaml

    return yaml.safe_load(path.read_text(encoding="utf-8"))[lang]


def discourse(src: Path, lang: str) -> dict[str, tuple[str, str]]:
    data = _yaml(src / f"discourse_discourse/config/locales/server.{lang}.yml", lang)
    out = {}
    for key, node in _walk(data, ""):
        subject, body = _text(node.get("subject_template")), _text(node.get("text_body_template"))
        if subject.strip() and len(body.strip()) >= 40:
            out[key] = (subject, body)
    return out


def mastodon(src: Path, lang: str) -> dict[str, tuple[str, str]]:
    base = src / "mastodon_mastodon/config/locales"
    out = {}
    for prefix, root in (("user", _yaml(base / f"{lang}.yml", lang).get("user_mailer", {})), ("devise", _yaml(base / f"devise.{lang}.yml", lang)["devise"]["mailer"])):
        for key, node in _walk(root, prefix):
            subject = _text(node.get("subject"))
            body = "\n".join(t for k, v in node.items() if k != "subject" and (t := _text(v)))
            if subject.strip() and len(body.strip()) >= 40:
                out[key] = (subject, body)
    return out


def rows(name: str, items: list[tuple[str, str, str, str]], rng: random.Random) -> list[dict]:
    out = []
    for i, (lang, key, subject, body) in enumerate(items):
        local = random.Random(f"{SEED}-{key}-{lang}")
        out.append({"id": f"{name}-{i:05d}", "subject": fill(subject, local)[:500], "body": fill(body, local)[:4000], "sender": sender(rng),
                    "label": 0, "lang": lang, "kind": "template", "source": f"external:{name}"})
    return out


def write(path: Path, data: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in data), encoding="utf-8", newline="\n")
    print(f"{path.name:<38}{len(data):>6} e-mails légitimes")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", type=Path, required=True)
    ap.add_argument("--tests", type=Path, required=True)
    a = ap.parse_args(argv)
    rng = random.Random(SEED)

    templates = {lang: discourse(a.src, lang) for lang in LANGS}
    keys = sorted(set().union(*templates.values()))
    random.Random(SEED).shuffle(keys)
    cut = int(len(keys) * (1 - DEV_SHARE))
    for part, chosen in (("train", keys[:cut]), ("dev", keys[cut:])):
        items = [(lang, k, *templates[lang][k]) for k in chosen for lang in LANGS if k in templates[lang]]
        write(EXTERNAL_DIR / f"legit_discourse_{part}.jsonl", rows(f"legit_discourse_{part}", items, rng))

    items = [(lang, k, *v) for lang in LANGS for k, v in sorted(mastodon(a.src, lang).items())]
    write(a.tests / "phishing__legit_mastodon.jsonl", rows("legit_mastodon", items, rng))

    emails = json.loads((a.src / "MAIF_melusine/melusine/data/emails.json").read_text(encoding="utf-8"))
    write(a.tests / "phishing__legit_melusine.jsonl", [
        {"id": f"melusine-{i:03d}", "subject": str(e.get("header", "")), "body": str(e.get("body", ""))[:4000], "sender": str(e.get("from", "")),
         "label": 0, "lang": "fr", "source": "external:melusine"} for i, e in enumerate(emails)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
