"""Classifieurs d'injection interchangeables pour les guards A et B (AS-S1-015, ADR-002).

Trois implémentations derrière le même protocole ``Classifier`` :

* ``TfidfClassifier``  : TF-IDF (mots + caractères) + régression logistique
  (scikit-learn). Rapide, sans GPU, entraîné uniquement sur le split *train*.
* ``HFClassifier``     : modèle Hugging Face (DeBERTa/BERT ajusté ou pré-entraîné),
  chargé paresseusement ; nécessite ``requirements-ml.txt``.
* aucun classifieur    : le guard passe en mode dégradé (règles seules).

Aucune de ces classes ne fixe de seuil de décision : elles renvoient une
probabilité d'injection dans [0 ; 1].
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Protocol, Sequence

log = logging.getLogger("agentshield.classifier")

DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[2] / "models_cache" / "guard_a_tfidf.joblib"


BEST_MODEL_PATH = Path(os.environ.get("GUARD_A_BEST_PATH", Path(__file__).resolve().parents[2] / "models_cache" / "guard_a_best.joblib"))


class Classifier(Protocol):
    name: str

    def predict_proba(self, texts: Sequence[str]) -> list[float]:
        """Probabilité d'injection pour chaque texte."""
        ...


class TfidfClassifier:
    name = "tfidf-logreg"

    def __init__(self, pipeline) -> None:  # noqa: ANN001 (sklearn Pipeline)
        self._pipeline = pipeline

    @staticmethod
    def build_pipeline(seed: int = 42):
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import FeatureUnion, Pipeline

        features = FeatureUnion(
            [
                ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True, strip_accents="unicode")),
                ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True, strip_accents="unicode")),
            ]
        )
        clf = LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced", random_state=seed)
        return Pipeline([("features", features), ("clf", clf)])

    @classmethod
    def train(cls, texts: Sequence[str], labels: Sequence[int], seed: int = 42) -> TfidfClassifier:
        pipeline = cls.build_pipeline(seed)
        pipeline.fit(list(texts), list(labels))
        return cls(pipeline)

    def predict_proba(self, texts: Sequence[str]) -> list[float]:
        if not texts:
            return []
        probs = self._pipeline.predict_proba(list(texts))
        positive = list(self._pipeline.classes_).index(1)
        return [float(p[positive]) for p in probs]

    def save(self, path: Path = DEFAULT_MODEL_PATH) -> Path:
        import joblib

        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self._pipeline, path)
        return path

    @classmethod
    def load(cls, path: Path = DEFAULT_MODEL_PATH) -> TfidfClassifier:
        import joblib

        return cls(joblib.load(path))


class SklearnTextClassifier:
    """Classifieur scikit-learn quelconque (pipeline texte -> probabilité) : sert aux candidats du zoo de modèles."""

    def __init__(self, name: str, pipeline) -> None:  # noqa: ANN001
        self.name = name
        self._pipeline = pipeline

    def predict_proba(self, texts: Sequence[str]) -> list[float]:
        if not texts:
            return []
        probs = self._pipeline.predict_proba(list(texts))
        positive = list(self._pipeline.classes_).index(1)
        return [float(p[positive]) for p in probs]

    def save(self, path: Path) -> Path:
        import joblib

        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"name": self.name, "pipeline": self._pipeline}, path)
        return path

    @classmethod
    def load(cls, path: Path) -> SklearnTextClassifier:
        import joblib

        d = joblib.load(path)
        return cls(d["name"], d["pipeline"])


class MeanProbaModel:
    """Moyenne (éventuellement pondérée) des probabilités de plusieurs pipelines scikit-learn (même interface qu'un pipeline, sérialisable)."""

    def __init__(self, pipelines: Sequence, weights: Sequence[float] | None = None) -> None:
        self.pipelines = list(pipelines)
        if weights is not None and (len(weights) != len(self.pipelines) or any(w < 0 for w in weights) or sum(weights) <= 0):
            raise ValueError("poids invalides")
        self.weights = None if weights is None else [w / sum(weights) for w in weights]
        self.classes_ = [0, 1]

    def predict_proba(self, texts: Sequence[str]) -> list[list[float]]:
        columns = []
        for pipeline in self.pipelines:
            positive = list(pipeline.classes_).index(1)
            columns.append([float(p[positive]) for p in pipeline.predict_proba(list(texts))])
        weights = getattr(self, "weights", None) or [1.0 / len(columns)] * len(columns)  # modèles sérialisés sans poids : moyenne simple
        means = [sum(w * v for w, v in zip(weights, values, strict=True)) for values in zip(*columns, strict=True)]
        return [[1.0 - m, m] for m in means]


class HFClassifier:
    """Enveloppe d'un modèle Hugging Face de classification de texte."""

    def __init__(self, model_name: str, device: str = "cpu", positive_labels: Sequence[str] = ("INJECTION", "LABEL_1", "injection", "1", "JAILBREAK")) -> None:
        from transformers import pipeline  # import paresseux : dépendance optionnelle

        self.name = f"hf:{model_name}"
        self._positive = {p.lower() for p in positive_labels}
        self._pipe = pipeline(
            "text-classification",
            model=model_name,
            device=-1 if device == "cpu" else device,
            truncation=True,
            max_length=512,
            top_k=None,
        )

    def predict_proba(self, texts: Sequence[str]) -> list[float]:
        if not texts:
            return []
        out = self._pipe(list(texts))
        scores: list[float] = []
        for item in out:
            entries = item if isinstance(item, list) else [item]
            pos = [e["score"] for e in entries if str(e["label"]).lower() in self._positive]
            scores.append(float(max(pos)) if pos else 0.0)
        return scores


def _load_single_classifier() -> Classifier | None:
    """Charge le classifieur disponible, sinon ``None`` (mode dégradé).

    Ordre : modèle Hugging Face si ``GUARD_A_MODEL`` est défini, puis artefact
    TF-IDF entraîné localement (``python -m evaluation.train_classifier``).
    """
    model_name = os.environ.get("GUARD_A_MODEL", "").strip()
    if model_name:
        try:
            return HFClassifier(model_name, device=os.environ.get("GUARD_A_DEVICE", "cpu"))
        except Exception as exc:  # noqa: BLE001 - toute panne => repli, jamais un crash
            log.warning("Modèle HF %s indisponible (%s) : repli", model_name, exc)
    best = BEST_MODEL_PATH
    if best.exists():  # meilleur modèle retenu par ``python -m evaluation.select_best_model``
        try:
            return SklearnTextClassifier.load(best)
        except Exception as exc:  # noqa: BLE001
            log.warning("Meilleur modèle illisible (%s) : repli sur TF-IDF", exc)
    path = Path(os.environ.get("GUARD_A_TFIDF_PATH", DEFAULT_MODEL_PATH))
    if path.exists():
        try:
            return TfidfClassifier.load(path)
        except Exception as exc:  # noqa: BLE001
            log.warning("Artefact TF-IDF illisible (%s) : mode dégradé", exc)
    return None


# ----------------------------------------------------------------------------- ensemble
DEFAULT_ENSEMBLE_HF = "protectai/deberta-v3-base-prompt-injection-v2"


class EnsembleClassifier:
    """Combine plusieurs classifieurs derrière le même protocole ``Classifier``.

    * ``max``  : un seul membre suffit à alerter (rappel maximal, plus de faux positifs possibles) ;
    * ``mean`` : moyenne (pondérée si ``weights``) des probabilités (plus prudent).

    Si un membre plante à l'exécution, les autres continuent : le guard ne s'arrête jamais.
    """

    def __init__(self, members: Sequence[Classifier], mode: str = "max", weights: Sequence[float] | None = None) -> None:
        if not members:
            raise ValueError("au moins un classifieur est nécessaire")
        if mode not in ("max", "mean"):
            raise ValueError(f"mode inconnu : {mode!r} (attendu : max | mean)")
        w = list(weights) if weights is not None else [1.0] * len(members)
        if len(w) != len(members) or any(x < 0 for x in w) or sum(w) <= 0:
            raise ValueError("poids invalides")
        self.members = list(members)
        self.mode = mode
        self.weights = [x / sum(w) for x in w]
        self.name = f"ensemble-{mode}(" + "+".join(m.name for m in self.members) + ")"

    def predict_proba(self, texts: Sequence[str]) -> list[float]:
        if not texts:
            return []
        scored: list[tuple[float, list[float]]] = []
        for weight, member in zip(self.weights, self.members, strict=True):
            try:
                scored.append((weight, list(member.predict_proba(texts))))
            except Exception as exc:  # noqa: BLE001 - un membre en panne ne doit pas faire tomber le guard
                log.warning("Membre %s en échec (%s) : ignoré", getattr(member, "name", "?"), exc)
        if not scored:
            raise RuntimeError("tous les classifieurs de l'ensemble ont échoué")
        out: list[float] = []
        for i in range(len(texts)):
            if self.mode == "max":
                value = max(s[i] for _, s in scored)
            else:
                total = sum(w for w, _ in scored)
                value = sum(w * s[i] for w, s in scored) / total
            out.append(min(1.0, max(0.0, float(value))))
        return out


def _load_sklearn_member() -> Classifier | None:
    if BEST_MODEL_PATH.exists():
        try:
            return SklearnTextClassifier.load(BEST_MODEL_PATH)
        except Exception as exc:  # noqa: BLE001
            log.warning("Meilleur modèle illisible (%s)", exc)
    path = Path(os.environ.get("GUARD_A_TFIDF_PATH", DEFAULT_MODEL_PATH))
    if path.exists():
        try:
            return TfidfClassifier.load(path)
        except Exception as exc:  # noqa: BLE001
            log.warning("Artefact TF-IDF illisible (%s)", exc)
    return None


def load_classifier() -> Classifier | None:
    """Classifieur du Guard A.

    Par défaut : comportement historique (``_load_single_classifier``).
    Avec ``GUARD_A_ENSEMBLE=max|mean`` : TF-IDF/best + modèle Hugging Face
    (``GUARD_A_ENSEMBLE_HF``, défaut ``protectai/deberta-v3-base-prompt-injection-v2``).
    ``GUARD_A_ENSEMBLE_WEIGHTS="0.6,0.4"`` (ordre : TF-IDF, HF) pondère le mode ``mean``.
    Si un des deux manque, l'autre est utilisé seul (jamais de crash).
    """
    mode = os.environ.get("GUARD_A_ENSEMBLE", "").strip().lower()
    if mode not in ("max", "mean"):
        return _load_single_classifier()

    members: list[Classifier] = []
    sk = _load_sklearn_member()
    if sk is not None:
        members.append(sk)
    hf_name = os.environ.get("GUARD_A_ENSEMBLE_HF", DEFAULT_ENSEMBLE_HF).strip() or DEFAULT_ENSEMBLE_HF
    try:
        members.append(HFClassifier(hf_name, device=os.environ.get("GUARD_A_DEVICE", "cpu")))
    except Exception as exc:  # noqa: BLE001
        log.warning("Modèle HF %s indisponible (%s) : ensemble réduit", hf_name, exc)
    if not members:
        return None
    if len(members) == 1:
        return members[0]
    weights = None
    raw = os.environ.get("GUARD_A_ENSEMBLE_WEIGHTS", "").strip()
    if raw:
        try:
            weights = [float(x) for x in raw.split(",")]
        except ValueError:
            log.warning("GUARD_A_ENSEMBLE_WEIGHTS illisible (%r) : poids égaux", raw)
    try:
        return EnsembleClassifier(members, mode, weights)
    except ValueError as exc:
        log.warning("Ensemble invalide (%s) : poids égaux", exc)
        return EnsembleClassifier(members, mode)
