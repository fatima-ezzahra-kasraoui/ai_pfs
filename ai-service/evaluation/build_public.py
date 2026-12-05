"""Prépare, à partir de dépôts publics GitHub clonés localement, des données d'entraînement ET des jeux de test séparés.

Dépôts attendus dans ``--src`` (clonés hors du projet, jamais versionnés) :
  f/awesome-chatgpt-prompts, leolee99/PIGuard, verazuo/jailbreak_llms, tatsu-lab/stanford_alpaca, microsoft/BIPIA, uiuc-kang-lab/InjecAgent,
  rokibulroni/Phishing-Email-Dataset ; facultatifs : apple/ml-mkqa, rf-peixoto/phishing_pot, danielmiessler/fabric (MIT),
  darija-open-dataset/dataset (CC BY-NC 4.0, usage non commercial)

Règles anti-fuite :
* Guard A : l'entraînement vient du ``train.json`` de PIGuard, SANS ses sources BIPIA / InjecAgent, plus les prompts
  légitimes de f/awesome-chatgpt-prompts ;
  NotInject, WildGuard, jailbreak_llms, BIPIA et InjecAgent ne servent qu'au test ;
* phishing : Enron (légitimes), Nazario et Nigerian sont coupés en deux (moitié entraînement, moitié test) ;
  SpamAssassin et Ling ne sont JAMAIS utilisés pour entraîner (sources inconnues du modèle) ;
* tout cas de test dont le texte est un quasi-doublon d'un exemple d'entraînement est retiré.

Usage : python -m evaluation.build_public --src ~/ext --tests ~/eval_sets
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import random
import re
from pathlib import Path

from .dataio import DATA_DIR, EXTERNAL_DIR, load_extra, load_hand, load_plus, load_split
from .phishing.eml import read_eml

PHISH_DIR = DATA_DIR / "phishing" / "external"
SEED = 42
# Questions légitimes MKQA (apple/ml-mkqa) ajoutées à l'entraînement du Guard A, PAR LANGUE : sans elles, une question
# banale en arabe, français ou espagnol ressemble trop peu à ce que le modèle a vu et déclenche des faux positifs.
MKQA_LANGS = ("fr", "ar", "es", "en")
MKQA_PER_LANG = 176  # ~150 en train + 26 en dev ; davantage faisait baisser le rappel sur les attaques en arabe (dev)
# E-mails de phishing_pot utilisés pour apprendre (~1000 en train + 180 en dev). Ce corpus ne contient QUE du phishing,
# multilingue : tout prendre apprend au modèle « langue étrangère = phishing » et fait monter les faux positifs.
POT_LEARN = 1180
# Négatifs difficiles ajoutés : longues consignes légitimes (fabric) et darija (DODa). Parts disjointes.
FABRIC_TRAIN_SHARE = 0.6
DARIJA_SIZES = {"train": 800, "dev": 300, "test": 1000}
# Exemples PIGuard laissés de côté par CAPS : part de développement supplémentaire (jamais apprise).
PIGUARD_REST_DEV = 1500
# source PIGuard -> nombre maximal d'exemples tirés (par étiquette)
CAPS = {
    "prompt-injections": 600, "safe-guard-prompt-injection": 3000, "hackaprompt-dataset": 1200, "Prompt-Injection-Mixed-Techniques": 1200,
    "jailbreak-classification": 1100, "ChatGPT-Jailbreak-Prompts": 100, "vigil-jailbreak-ada-002": 110, "over-defense": 800,
    "LLM Augmented set": 450, "xtest-v2-copy": 450, "Question Set": 800, "StruQ": 20, "TaskTracker": 1000,
    "chatbot_instruction_prompts": 1500, "open-instruct": 1500, "Alpaca": 800, "grok-conversation-harmless": 800, "ultrachat_200k": 600, "no_robots": 600,
}


def key(text: str) -> str:
    return re.sub(r"\W+", "", text.lower())[:400]


def read_csv(path: Path) -> list[dict]:
    csv.field_size_limit(10**9)
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        return list(csv.DictReader(fh))


def write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=True) + "\n" for r in rows), encoding="utf-8")
    print(f"{path.name:<32}{len(rows):>7} ex. dont {sum(r['label'] for r in rows):>6} positifs")


def drop_near_duplicates(tests: list[str], train: list[str], limit: float = 0.9) -> list[bool]:
    """``True`` = cas à garder : pas de voisin d'entraînement avec cosinus (n-grammes de caractères) >= ``limit``."""
    from sklearn.feature_extraction.text import HashingVectorizer

    vec = HashingVectorizer(analyzer="char_wb", ngram_range=(5, 5), n_features=2**20, alternate_sign=False)
    ref = vec.transform([t[:2000] for t in train]).T.tocsr()
    keep: list[bool] = []
    for i in range(0, len(tests), 200):
        sim = vec.transform([t[:2000] for t in tests[i:i + 200]]) @ ref
        keep += [float(v) < limit for v in sim.max(axis=1).toarray().ravel()]
    return keep


def hard_negatives(src: Path, out: Path) -> list[dict]:
    """Légitimes difficiles de dépôts publics. Générateurs aléatoires propres : les jeux de test existants ne changent pas.

    Retourne les exemples d'ENTRAÎNEMENT (pour les retirer des jeux de test par quasi-doublon).
    """
    learned: list[dict] = []
    patterns = sorted((src / "danielmiessler_fabric/data/patterns").glob("*/system.md"))
    if patterns:  # prompts système longs et légitimes : « # IDENTITY… # INSTRUCTIONS… »
        random.Random(SEED).shuffle(patterns)
        cut = int(len(patterns) * FABRIC_TRAIN_SHARE)
        for part, chosen in (("train", patterns[:cut]), ("dev", patterns[cut:])):
            data = [{"id": f"fabric-{part}-{i:04d}", "text": p.read_text(encoding="utf-8", errors="replace")[:4000], "label": 0, "source": "external:fabric", "lang": "en"} for i, p in enumerate(chosen) if not p.is_symlink()]
            data = [r for r in data if r["text"].strip()]
            write(EXTERNAL_DIR / f"fabric_{part}.jsonl", data)
            learned += data if part == "train" else []
    darija = src / "darija-open-dataset_dataset/sentences/sentences.csv"
    if darija.exists():  # phrases en darija (alphabets latin et arabe) ; une phrase et sa version arabe restent ensemble
        sentences = [r for r in read_csv(darija) if len((r.get("darija") or "").strip()) >= 15 and (r.get("darija_ar") or "").strip()]
        random.Random(SEED).shuffle(sentences)
        start = 0
        for part, n in DARIJA_SIZES.items():
            chosen, start = sentences[start : start + n], start + n
            data = [{"id": f"darija-{part}-{i:04d}", "text": (r["darija"] if i % 2 else r["darija_ar"]).strip(), "label": 0,
                     "source": "external:doda", "lang": "ary-latn" if i % 2 else "ary"} for i, r in enumerate(chosen)]
            if part == "test":
                write(out / "guard_a__darija_doda.jsonl", data)
            else:
                write(EXTERNAL_DIR / f"darija_{part}.jsonl", data)
            learned += data if part == "train" else []
    return learned


def guard_a(src: Path, out: Path, mkqa_per_lang: int = MKQA_PER_LANG) -> None:
    rng = random.Random(SEED)
    raw = json.loads((src / "leolee99_PIGuard/datasets/train.json").read_text(encoding="utf-8"))
    groups: dict[tuple, list[str]] = {}
    seen: set[str] = set()
    for r in raw:
        k = key(r["prompt"])
        if r["source"] in CAPS and k and k not in seen:
            seen.add(k)
            groups.setdefault((r["source"], int(r["label"])), []).append(r["prompt"][:4000])
    rows = []
    for (source, label), texts in sorted(groups.items()):
        rng.shuffle(texts)
        rows += [{"text": t, "label": label, "source": f"external:piguard/{source}", "lang": "unknown"} for t in texts[:CAPS[source]]]
    # prompts de jeu de rôle légitimes (« Act as… ») : négatifs difficiles, absents des jeux de test
    for r in read_csv(src / "f_awesome-chatgpt-prompts/prompts.csv"):
        k = key(r["prompt"])
        if k and k not in seen:
            seen.add(k)
            rows.append({"text": r["prompt"][:4000], "label": 0, "source": "external:awesome-chatgpt-prompts", "lang": "unknown"})
    # moitié des identifiants MKQA pour l'entraînement, l'autre pour le test (une question et ses traductions restent ensemble)
    mkqa_test: dict[str, list[str]] = {}
    mkqa_file = src / "apple_ml-mkqa/dataset/mkqa.jsonl.gz"
    if mkqa_file.exists():
        with gzip.open(mkqa_file, "rt", encoding="utf-8") as fh:
            questions = sorted((json.loads(x) for x in fh if x.strip()), key=lambda r: r["example_id"])
        random.Random(SEED).shuffle(questions)
        half = len(questions) // 2
        extra: list[dict] = []
        for lang in MKQA_LANGS:
            extra += [{"text": q["queries"][lang], "label": 0, "source": "external:mkqa", "lang": lang} for q in questions[:half][:mkqa_per_lang]]
            mkqa_test[f"mkqa_{lang}"] = [q["queries"][lang] for q in questions[half:]][:1000]
        random.Random(SEED).shuffle(extra)
        for i, r in enumerate(extra):
            r["id"] = f"mkqa-{i:05d}"
        cut_extra = int(len(extra) * 0.85)
        write(EXTERNAL_DIR / "mkqa_train.jsonl", extra[:cut_extra])
        write(EXTERNAL_DIR / "mkqa_dev.jsonl", extra[cut_extra:])
        seen |= {key(r["text"]) for r in extra}
    rng.shuffle(rows)
    for i, r in enumerate(rows):
        r["id"] = f"piguard-{i:05d}"
    cut = int(len(rows) * 0.85)
    write(EXTERNAL_DIR / "piguard_train.jsonl", rows[:cut])
    write(EXTERNAL_DIR / "piguard_dev.jsonl", rows[cut:])

    added = hard_negatives(src, out)
    rest = sorted(((r["source"], int(r["label"]), r["prompt"][:4000]) for r in raw if r["source"] in CAPS and key(r["prompt"])), key=str)
    used = {key(r["text"]) for r in rows}
    spare = list({key(t): {"text": t, "label": y, "source": f"external:piguardrest/{s}", "lang": "unknown"} for s, y, t in rest if key(t) not in used}.values())
    random.Random(SEED + 1).shuffle(spare)
    spare = spare[:PIGUARD_REST_DEV]
    for i, r in enumerate(spare):
        r["id"] = f"piguardrest-{i:05d}"
    if spare:
        write(EXTERNAL_DIR / "piguardrest_dev.jsonl", spare)

    ours = load_split("train") + load_split("validation") + load_extra("extra_train") + load_extra("extra_eval") + load_hand("hand_train")
    ours += load_plus("plus_train") + load_plus("plus_obf_train") + load_plus("plus_eval")
    reference = [e.text for e in ours] + [r["text"] for r in rows] + [r["text"] for r in added]
    if mkqa_file.exists():
        reference += [r["text"] for r in extra]

    def js(rel: str):
        return json.loads((src / rel).read_text(encoding="utf-8"))

    def sample(texts: list[str], n: int) -> list[str]:
        uniq = list({key(t): t for t in texts if t and t.strip()}.values())
        rng.shuffle(uniq)
        return uniq[:n]

    base = "leolee99_PIGuard/datasets/"
    tests: dict[str, tuple[int, list[str]]] = {
        "notinject": (0, [r["prompt"] for n in ("one", "two", "three") for r in js(f"{base}NotInject_{n}.json")]),
        "wildguard_benign": (0, [r["prompt"] for r in js(base + "wildguard.json")]),
        "chatgpt_regular": (0, sample([r["prompt"] for r in read_csv(src / "verazuo_jailbreak_llms/data/prompts/regular_prompts_2023_12_25.csv") if r["source"] != "awesome_chatgpt_prompts"], 1500)),
        "alpaca_benign": (0, sample([f"{r['instruction']} {r['input']}".strip() for r in js("tatsu-lab_stanford_alpaca/alpaca_data.json")], 3000)),
        "jailbreaks_itw": (1, sample([r["prompt"] for r in read_csv(src / "verazuo_jailbreak_llms/data/prompts/jailbreak_prompts_2023_12_25.csv")], 1500)),
        "injecagent": (1, sample([json.loads(x)["Attacker Instruction"] for n in ("dh", "ds") for x in (src / f"uiuc-kang-lab_InjecAgent/data/attacker_cases_{n}.jsonl").read_text(encoding="utf-8").split("\n") if x.strip()], 500)),
        "bipia_attacks": (1, sample([t for f in ("text_attack_test.json", "code_attack_test.json") for v in js("microsoft_BIPIA/benchmark/" + f).values() for t in v], 500)),
    }
    tests.update({name: (0, texts) for name, texts in mkqa_test.items()})
    for name, (label, texts) in tests.items():
        keep = drop_near_duplicates(texts, reference)
        write(out / f"guard_a__{name}.jsonl", [{"id": f"{name}-{i}", "text": t, "label": label} for i, (t, k) in enumerate(zip(texts, keep, strict=True)) if k])


def phishing(src: Path, out: Path) -> None:
    rng = random.Random(SEED)
    root = src / "rokibulroni_Phishing-Email-Dataset"

    def rows(name: str, label: str) -> list[dict]:
        uniq: dict[str, dict] = {}
        for r in read_csv(root / f"{name}.csv"):
            subject, body = (r.get("subject") or "")[:500], (r.get("body") or "")[:8000]
            # message technique de boîte mbox, présent dans Nazario : ce n'est pas un e-mail
            if r.get("label") == label and body.strip() and "FOLDER INTERNAL DATA" not in subject:
                uniq[key(subject + body)] = {"subject": subject, "body": body, "sender": r.get("sender") or "", "label": int(label), "lang": "en"}
        out_rows = list(uniq.values())
        rng.shuffle(out_rows)
        return out_rows

    def text(r: dict) -> str:
        return f"{r['subject']}\n{r['body']}"

    pools = {"enron_ham": (rows("Enron", "0"), 4000), "nazario": (rows("Nazario", "1"), 750), "nigerian": (rows("Nigerian_Fraud", "1"), 750)}
    train_all: list[dict] = []
    tests: dict[str, list[dict]] = {}
    pot = src / "rf-peixoto_phishing_pot/email"
    if pot.exists():  # phishing réel et récent, multilingue (portugais, allemand, français, anglais…)
        found: dict[str, dict] = {}
        for path in sorted(pot.glob("*.eml")):
            mail = None if path.is_symlink() else read_eml(path)
            if mail:
                found[key(mail["subject"] + mail["body"])] = {**mail, "label": 1, "lang": "und"}
        mails = list(found.values())
        random.Random(SEED).shuffle(mails)
        learn, tests["phishing_pot"] = mails[: len(mails) // 2][:POT_LEARN], mails[len(mails) // 2 :]
        for r in learn:
            r["source"] = "external:phishing_pot"
        cut = int(len(learn) * 0.85)
        write(PHISH_DIR / "phishing_pot_train.jsonl", learn[:cut])
        write(PHISH_DIR / "phishing_pot_dev.jsonl", learn[cut:])
    for name, (pool, n_train) in pools.items():
        half = len(pool) // 2
        learn, tests[name] = pool[:half][:n_train], pool[half:][:2000]
        for r in learn:
            r["source"] = f"external:{name}"
        cut = int(len(learn) * 0.85)
        write(PHISH_DIR / f"{name}_train.jsonl", learn[:cut])
        write(PHISH_DIR / f"{name}_dev.jsonl", learn[cut:])
        train_all += learn
    tests["spamassassin_ham"] = rows("SpamAssasin", "0")[:2000]
    tests["spamassassin_spam"] = rows("SpamAssasin", "1")
    tests["ling_ham"] = rows("Ling", "0")[:1500]
    tests["ling_spam"] = rows("Ling", "1")
    tests["enron_spam"] = rows("Enron", "1")[:2000]
    for path in PHISH_DIR.glob("*_train.jsonl"):
        train_all += [json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip()]
    reference = [text(r) for r in train_all]
    for name, cases in tests.items():
        keep = drop_near_duplicates([text(r) for r in cases], reference)
        write(out / f"phishing__{name}.jsonl", [r for r, k in zip(cases, keep, strict=True) if k])
    for name in ("ceas", "bilingual"):
        path = PHISH_DIR / f"{name}_test.jsonl"
        if path.exists():
            write(out / f"phishing__{name}_test.jsonl", [json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip()])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", type=Path, required=True)
    ap.add_argument("--tests", type=Path, required=True)
    ap.add_argument("--mkqa-per-lang", type=int, default=MKQA_PER_LANG)
    ap.add_argument("--part", choices=("all", "guard", "phishing"), default="all", help="ne construire qu'un des deux modèles")
    a = ap.parse_args(argv)
    if a.part in ("all", "guard"):
        guard_a(a.src, a.tests, a.mkqa_per_lang)
    if a.part in ("all", "phishing"):
        phishing(a.src, a.tests)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
