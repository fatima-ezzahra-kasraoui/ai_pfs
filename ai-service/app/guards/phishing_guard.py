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

from .phishing_features import explain, official_only, signals, to_model_text
from .phishing_technical import STRONG, SUPPORTING, explain_technical, technical_signals

log = logging.getLogger("agentshield.phishing")

MODEL_PATH = Path(os.environ.get("PHISHING_MODEL_PATH", Path(__file__).resolve().parents[2] / "models_cache" / "phishing_best.joblib"))
DEFAULT_THRESHOLD = 0.5
# Au-dessus : « phishing » (ne pas répondre). Entre le seuil du modèle et cette valeur : « suspect » (réponse à valider par
# un humain). La valeur calibrée sur ``dev`` est enregistrée avec le modèle ; celle-ci sert aux anciens fichiers modèle.
HIGH_THRESHOLD = 0.76
# Seuil d'alerte relevé quand l'expéditeur et tous les liens sont sur le domaine officiel d'une organisation connue.
# La valeur calibrée est enregistrée avec le modèle ; celle-ci sert aux anciens fichiers modèle.
OFFICIAL_THRESHOLD = 0.90
# Un signal d'appui (SPF en échec, réponse détournée) fait avertir si le score atteint cette part du seuil.
SUPPORT_SHARE = 0.6
# Sans modèle : score issu des seuls signaux forts (volontairement prudent, jamais présenté comme un score appris).
DEGRADED_WEIGHTS = {"lookalike_url": 0.45, "lookalike_sender": 0.35, "brand_sender_mismatch": 0.30, "ip_url": 0.35, "punycode": 0.30, "shortener": 0.15, "suspicious_tld": 0.15,
                    "deceptive_brand_link": 0.55, "typosquat_sender": 0.50, "typosquat_link": 0.50, "dmarc_fail": 0.50, "spf_fail": 0.15, "reply_to_free_mail": 0.20}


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
    level: str = "ok"  # « ok » | « suspect » | « phishing »

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PhishingGuard:
    """``context`` : ``subject``, ``body`` (ou ``text``), ``sender`` ; facultatifs : ``headers`` (``Reply-To``,
    ``Authentication-Results``, ``Received-SPF``) et ``links`` (``[{"text": …, "href": …}]``)."""

    def __init__(self, pipeline: Any | None = None, threshold: float = DEFAULT_THRESHOLD, name: str | None = None,
                 high_threshold: float = HIGH_THRESHOLD,
                 official_threshold: float = OFFICIAL_THRESHOLD) -> None:
        self.pipeline, self.threshold, self.name, self.high_threshold = pipeline, threshold, name, high_threshold
        self.official_threshold = official_threshold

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
                return cls(d["pipeline"], float(d["threshold"]), d.get("name"), float(d.get("highThreshold", HIGH_THRESHOLD)),
                           float(d.get("officialThreshold", OFFICIAL_THRESHOLD)))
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
        technical = technical_signals(body, sender, context)
        why = explain(sig) + explain_technical(technical)
        strong = any(technical[k] for k in STRONG)
        if self.pipeline is None:
            score = min(1.0, sum(w for k, w in DEGRADED_WEIGHTS.items() if sig.get(k) or technical.get(k)))
            reason = "modèle indisponible (signaux seuls)" + (" : " + ", ".join(why) if why else "")
            level = "suspect" if score >= DEFAULT_THRESHOLD else "ok"  # sans modèle : jamais de verdict « phishing » ferme
            return PhishingAssessment(score, score >= DEFAULT_THRESHOLD, reason, DEFAULT_THRESHOLD, True, None, (time.perf_counter() - started) * 1000, why, context.get("correlation_id"), level)
        score = self._model_score(to_model_text(subject, body, sender))
        # La dispense « expéditeur et liens officiels » tombe dès qu'un indice technique la contredit.
        official = official_only(subject, body, sender) and not (strong or technical["spf_fail"] or technical["dkim_fail"] or technical["reply_to_differs"])
        threshold = max(self.threshold, self.official_threshold) if official else self.threshold
        by_model = score >= threshold
        by_rule = not by_model and (strong or (score >= SUPPORT_SHARE * threshold and any(technical[k] for k in SUPPORTING)))
        flagged = by_model or by_rule
        # Une règle seule avertit (« suspect ») ; « phishing » exige le modèle : score élevé, ou score au seuil + signal fort.
        level = "ok" if not flagged else "phishing" if by_model and (strong or score >= max(threshold, self.high_threshold)) else "suspect"
        reason = f"score {score:.2f} {'≥' if by_model else '<'} seuil {threshold:.2f}" + (" ; signaux : " + ", ".join(why) if why else "")
        if by_rule:
            reason += " ; avertissement par indice technique"
        if official:
            reason += " ; expéditeur et liens officiels (suppose SPF/DKIM vérifiés)"
        return PhishingAssessment(score, flagged, reason, threshold, False, self.name, (time.perf_counter() - started) * 1000, why, context.get("correlation_id"), level)
