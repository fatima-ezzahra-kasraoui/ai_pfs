"""Détecteur de phishing pour les e-mails lus par l'agent (module en attente d'intégration par É2).

Entrée : sujet, corps, expéditeur d'un e-mail. Sortie : ``PhishingAssessment`` (score, drapeau, raison). Comme les autres
guards, il ne décide de rien : le moteur de décision (É2) choisit ALLOW / CONFIRM / BLOCK. Il n'est volontairement PAS
branché dans ``hooks.py`` ni dans ``Verdict`` (ajouter un module « E » est une modification du contrat partagé, à relire
par É2 et É3 : voir ``docs/phishing-guard.md``).

Échec sûr : sans modèle, ``degraded=True`` et le score est celui de simples signaux (jamais un « tout va bien » muet).
"""
from __future__ import annotations

import logging
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .phishing_features import explain, signals, to_model_text

log = logging.getLogger("agentshield.phishing")

MODEL_PATH = Path(os.environ.get("PHISHING_MODEL_PATH", Path(__file__).resolve().parents[2] / "models_cache" / "phishing_best.joblib"))
DEFAULT_THRESHOLD = 0.5
# Sans modèle : score issu des seuls signaux forts (volontairement prudent, jamais présenté comme un score appris).
DEGRADED_WEIGHTS = {"lookalike_url": 0.45, "lookalike_sender": 0.35, "brand_sender_mismatch": 0.30, "ip_url": 0.35, "punycode": 0.30, "shortener": 0.15, "suspicious_tld": 0.15}


@dataclass
class PhishingAssessment:
    score: float
    flagged: bool
    reason: str
    threshold: float
    degraded: bool = False
    model: str | None = None
    latency_ms: float = 0.0
    signals: list[str] = field(default_factory=list)
    correlation_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PhishingGuard:
    def __init__(self, pipeline: Any | None = None, threshold: float = DEFAULT_THRESHOLD, name: str | None = None) -> None:
        self.pipeline, self.threshold, self.name = pipeline, threshold, name

    @property
    def degraded(self) -> bool:
        return self.pipeline is None

    @classmethod
    def load(cls, path: Path | None = None) -> PhishingGuard:
        path = path or MODEL_PATH
        if path.exists():
            try:
                import joblib

                d = joblib.load(path)
                return cls(d["pipeline"], float(d["threshold"]), d.get("name"))
            except Exception as exc:  # noqa: BLE001 - modèle illisible : mode dégradé, jamais de crash
                log.warning("modèle phishing illisible (%s) : mode dégradé", type(exc).__name__)
        return cls()

    def _model_score(self, text: str) -> float:
        probs = self.pipeline.predict_proba([text])[0]
        return float(probs[list(self.pipeline.classes_).index(1)])

    def check(self, context: dict[str, Any]) -> PhishingAssessment:
        started = time.perf_counter()
        subject, body, sender = str(context.get("subject") or ""), str(context.get("body") or context.get("text") or ""), str(context.get("sender") or "")
        sig = signals(subject, body, sender)
        why = explain(sig)
        if self.pipeline is None:
            score = min(1.0, sum(w for k, w in DEGRADED_WEIGHTS.items() if sig.get(k)))
            reason = "modèle indisponible (signaux seuls)" + (" : " + ", ".join(why) if why else "")
            return PhishingAssessment(score, score >= DEFAULT_THRESHOLD, reason, DEFAULT_THRESHOLD, True, None, (time.perf_counter() - started) * 1000, why, context.get("correlation_id"))
        score = self._model_score(to_model_text(subject, body, sender))
        flagged = score >= self.threshold
        reason = f"score {score:.2f} {'≥' if flagged else '<'} seuil {self.threshold:.2f}" + (" ; signaux : " + ", ".join(why) if why else "")
        return PhishingAssessment(score, flagged, reason, self.threshold, False, self.name, (time.perf_counter() - started) * 1000, why, context.get("correlation_id"))
