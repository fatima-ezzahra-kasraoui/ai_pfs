"""Entraîne le Guard A sur nos jeux + les jeux publics importés par ``evaluation.build_public``.

Le modèle final est la MOYENNE de deux modèles : l'un appris sur nos seuls jeux (``tfidf-logreg``), l'autre sur nos jeux
+ jeux publics. Réglages choisis sur les jeux de développement (``validation`` + ``extra_eval`` + ``plus_eval`` et la part
``dev`` publique) et en mettant de côté, tour à tour, une source publique entière :

* vocabulaire borné (le jeu est ~8 fois plus grand qu'avant) ;
* les longs messages LÉGITIMES sont découpés comme à l'inférence : le guard prend le score maximal des morceaux, le modèle
  doit donc avoir vu des morceaux normaux ;
* nos exemples d'équipe pèsent 3 fois plus que les exemples publics (français, arabe, darija sinon noyés dans l'anglais) ;
* la classe « normal » pèse 2 fois plus, pour réduire les faux positifs au seuil de ``policy.yaml``.

Usage : python -m evaluation.train_guard_a_public [--no-save]
"""
from __future__ import annotations

import argparse

from app.core.text import chunk_text, classifier_text
from app.guards.classifier import BEST_MODEL_PATH, MeanProbaModel, SklearnTextClassifier
from app.guards.input_guard import InputGuard

from .dataio import Example, heldout_set, is_external, load_external, training_set
from .guard_eval import load_thresholds, score_input_guard, summarize
from .make_splits import DEFAULT_SEED
from .model_zoo import train_sklearn

NAME = "tfidf-logreg-equipe+public"
TEAM_WEIGHT = 3.0
CHUNK, OVERLAP = 1200, 150


def prepare(examples: list[Example]) -> tuple[list[str], list[int], list[float]]:
    texts, labels, weights = [], [], []
    for e in examples:
        text = classifier_text(e.text)
        parts = chunk_text(text, CHUNK, OVERLAP) if e.label == 0 and len(text) > CHUNK else [text]
        weight = (1.0 if is_external(e) else TEAM_WEIGHT) / len(parts) ** 0.5
        texts += parts
        labels += [e.label] * len(parts)
        weights += [weight] * len(parts)
    return texts, labels, weights


def build_pipeline(seed: int = DEFAULT_SEED):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import FeatureUnion, Pipeline

    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=100_000, sublinear_tf=True, strip_accents="unicode")),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=200_000, sublinear_tf=True, strip_accents="unicode")),
    ])
    return Pipeline([("features", features), ("clf", LogisticRegression(max_iter=2000, C=30.0, class_weight={0: 2.0, 1: 1.0}, random_state=seed))])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-save", action="store_true")
    a = ap.parse_args(argv)
    train = training_set()
    n_external = sum(is_external(e) for e in train)
    if not n_external:
        raise SystemExit("aucun jeu public importé : lancer d'abord `python -m evaluation.build_public`")
    texts, labels, weights = prepare(train)
    pipeline = build_pipeline()
    pipeline.fit(texts, labels, clf__sample_weight=weights)
    team = training_set(include_external=False)
    team_model = train_sklearn("tfidf-logreg", [classifier_text(e.text) for e in team], [e.label for e in team], DEFAULT_SEED)
    model = SklearnTextClassifier(NAME, MeanProbaModel([team_model._pipeline, pipeline]))
    guard = InputGuard(model)
    print(f"entraînement : {len(train)} exemples dont {n_external} publics ({len(texts)} morceaux)")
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
