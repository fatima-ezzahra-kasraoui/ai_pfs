"""Candidats du détecteur de phishing : mêmes caractéristiques TF-IDF (mots + caractères) pour tous, algorithmes différents."""
from __future__ import annotations

from collections.abc import Callable


def _features():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion

    return FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, strip_accents="unicode", max_features=60000)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=3, sublinear_tf=True, max_features=120000)),
    ])


def _pipe(clf):
    from sklearn.pipeline import Pipeline

    return Pipeline([("features", _features()), ("clf", clf)])


def _logreg(seed: int):
    from sklearn.linear_model import LogisticRegression

    return _pipe(LogisticRegression(max_iter=3000, C=4.0, class_weight="balanced", random_state=seed))


def _logreg_reg(seed: int):
    from sklearn.linear_model import LogisticRegression

    return _pipe(LogisticRegression(max_iter=3000, C=0.5, class_weight="balanced", random_state=seed))


def _svm(seed: int):
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.svm import LinearSVC

    return _pipe(CalibratedClassifierCV(LinearSVC(C=0.5, class_weight="balanced", random_state=seed), cv=3))


def _nb(seed: int):  # noqa: ARG001
    from sklearn.naive_bayes import ComplementNB

    return _pipe(ComplementNB(alpha=0.2))


def _sgd(seed: int):
    from sklearn.linear_model import SGDClassifier

    return _pipe(SGDClassifier(loss="modified_huber", alpha=2e-5, class_weight="balanced", max_iter=60, random_state=seed))


def _forest(seed: int):
    from sklearn.ensemble import RandomForestClassifier

    return _pipe(RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=seed, n_jobs=-1))


CANDIDATES: dict[str, Callable[[int], object]] = {
    "tfidf-logreg": _logreg,
    "tfidf-logreg-C0.5": _logreg_reg,
    "tfidf-linearsvm": _svm,
    "tfidf-complementnb": _nb,
    "tfidf-sgd-huber": _sgd,
    "tfidf-randomforest": _forest,
}


def train(name: str, texts, labels, seed: int = 42, weights=None):
    pipe = CANDIDATES[name](seed)
    pipe.fit(list(texts), list(labels), clf__sample_weight=weights)
    return pipe
