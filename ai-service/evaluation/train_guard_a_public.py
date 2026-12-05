"""Entraîne le Guard A sur nos jeux + les jeux publics importés par ``evaluation.build_public`` + les négatifs difficiles.

Le modèle final est la moyenne de deux modèles : l'un appris sur nos jeux (``tfidf-logreg``), l'autre sur nos jeux + jeux
publics. Réglages choisis sur le développement uniquement (``evaluation.tune_guard_a``, mode « une source mise de côté ») :

* vocabulaire borné ;
* les longs messages LÉGITIMES sont découpés comme à l'inférence : le guard prend le score maximal des morceaux, le modèle
  doit donc avoir vu des morceaux normaux ;
* nos exemples d'équipe pèsent 3 fois plus que les exemples publics (français, arabe, darija sinon noyés dans l'anglais) ;
* la classe « normal » pèse 2 fois plus, pour réduire les faux positifs au seuil de ``policy.yaml``.

Usage : python -m evaluation.train_guard_a_public [--no-save]
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass

from app.core.text import chunk_text, classifier_text
from app.guards.classifier import BEST_MODEL_PATH, MeanProbaModel, SklearnTextClassifier
from app.guards.input_guard import InputGuard

from .dataio import Example, heldout_set, is_external, load_external, load_hardneg, training_set
from .guard_eval import load_thresholds, score_input_guard, summarize
from .make_splits import DEFAULT_SEED
from .model_zoo import train_sklearn

NAME = "tfidf-logreg-equipe+public+difficiles"
CHUNK, OVERLAP = 1200, 150
# Sources publiques ajoutées comme légitimes difficiles (préfixe des identifiants).
HARD_PUBLIC = ("fabric", "darija")
OVER_DEFENSE = ("/over-defense", "/xtest-v2-copy")


@dataclass(frozen=True)
class Config:
    c: float = 10.0
    benign_weight: float = 2.0
    team_weight: float = 3.0
    team_share: float = 0.5  # poids du modèle « équipe seule » dans la moyenne
    char_ngrams: tuple[int, int] = (3, 5)
    hand_negatives: bool = True  # jeu écrit à la main (``evaluation.build_hardneg``)
    public_negatives: tuple[str, ...] = HARD_PUBLIC
    over_defense_weight: float = 1.0  # poids des légitimes « sur-défense » publics (mots déclencheurs dans un texte normal)
    excluded_sources: tuple[str, ...] = ()  # sources publiques retirées (« une source mise de côté », évaluation.tune_guard_a)


def prepare(examples: list[Example], team_weight: float = 3.0, over_defense_weight: float = 1.0) -> tuple[list[str], list[int], list[float]]:
    texts, labels, weights = [], [], []
    for e in examples:
        text = classifier_text(e.text)
        parts = chunk_text(text, CHUNK, OVERLAP) if e.label == 0 and len(text) > CHUNK else [text]
        weight = (1.0 if is_external(e) else team_weight) / len(parts) ** 0.5
        if e.label == 0 and e.source.endswith(OVER_DEFENSE):
            weight *= over_defense_weight
        texts += parts
        labels += [e.label] * len(parts)
        weights += [weight] * len(parts)
    return texts, labels, weights


def build_pipeline(config: Config, seed: int = DEFAULT_SEED):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import FeatureUnion, Pipeline

    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=100_000, sublinear_tf=True, strip_accents="unicode")),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=config.char_ngrams, min_df=3, max_features=200_000, sublinear_tf=True, strip_accents="unicode")),
    ])
    clf = LogisticRegression(max_iter=3000, C=config.c, class_weight={0: config.benign_weight, 1: 1.0}, random_state=seed)
    return Pipeline([("features", features), ("clf", clf)])


def training_examples(config: Config) -> tuple[list[Example], list[Example]]:
    """(exemples d'équipe, tous les exemples) selon les sources activées."""
    hand = load_hardneg("hardneg_train") if config.hand_negatives else []
    everything = [e for e in training_set() if not (e.id.startswith(HARD_PUBLIC) and not e.id.startswith(config.public_negatives or ("\0",)))]
    everything = [e for e in everything if not e.source.endswith(config.excluded_sources or ("\0",))]
    return training_set(include_external=False) + hand, everything + hand


def fit(config: Config = Config()) -> SklearnTextClassifier:  # noqa: B008 (dataclass immuable)
    team, everything = training_examples(config)
    if not any(is_external(e) for e in everything):
        raise SystemExit("aucun jeu public importé : lancer d'abord `python -m evaluation.build_public`")
    texts, labels, weights = prepare(everything, config.team_weight, config.over_defense_weight)
    public = build_pipeline(config)
    public.fit(texts, labels, clf__sample_weight=weights)
    team_model = train_sklearn("tfidf-logreg", [classifier_text(e.text) for e in team], [e.label for e in team], DEFAULT_SEED)
    shares = [config.team_share, 1.0 - config.team_share]
    return SklearnTextClassifier(NAME, MeanProbaModel([team_model._pipeline, public], shares))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-save", action="store_true")
    a = ap.parse_args(argv)
    model = fit()
    guard = InputGuard(model)
    _, everything = training_examples(Config())
    print(f"entraînement : {len(everything)} exemples dont {sum(is_external(e) for e in everything)} publics")
    for title, examples in (("dev interne", heldout_set(include_external=False)), ("dev public", load_external("dev"))):
        scored = score_input_guard(guard, examples)
        for thr in sorted({load_thresholds()["injection_review"], 0.65, 0.90}):
            m = summarize(scored, thr)
            print(f"{title:<12} seuil {thr:.2f} : rappel {m['recall']:.3f}  faux positifs {m['fpr']:.3f}")
    if not a.no_save:
        print("modèle sauvegardé :", model.save(BEST_MODEL_PATH))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
