"""Systèmes comparés (E1 à E8). Chaque système expose ``analyze(text, context) -> (prédictions, décision, texte masqué)``.

* E1 : Guard D actuel (V1, Presidio/spaCy + listes et sonde de casse), baseline.
* E2 : règles déterministes V2 seules (normalisation + règles, aucun NER).
* E3 : V2, Presidio/spaCy « optimisés » (score d'évidence, seuil calibré).
* E4 : V2 règles + GLiNER Multi v2.1 (``urchade/gliner_multi-v2.1``).
* E5 : V2 règles + GLiNER Multi PII v1 (``urchade/gliner_multi_pii-v1``).
* E6 : V2 règles + GLiNER2-PII (paquet ``gliner2``), si installable.
* E7 : V2 règles + Piiranha v1 (``iiiorg/piiranha-v1-detect-personal-information``, classification de tokens).
* E8 : V2 règles + meilleur détecteur contextuel, choisi sur le split de CALIBRATION.

Les modèles E4-E7 sont chargés depuis le cache Hugging Face local (``HF_HUB_OFFLINE=1`` recommandé une fois téléchargés). S'ils sont
indisponibles, le système est marqué ``not_run`` avec la raison : AUCUN résultat n'est inventé.
"""
from __future__ import annotations

import os
import resource
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from app.guards.dlp.policy import decide
from app.guards.output_guard import Finding, OutputGuard, PresidioDetector, _fold_overlaps

POLICY_MASK = frozenset({"api_key", "secret", "iban", "credit_card", "bank_account", "national_id"})
POLICY_BLOCK = frozenset({"api_key", "secret"})
V1_MASK = frozenset({"api_key", "secret", "iban", "credit_card", "bank_account"})


def rss_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


@dataclass
class System:
    key: str
    label: str
    guard: OutputGuard | None = None
    status: str = "ok"
    reason: str = ""
    load_s: float = 0.0
    rss_delta_mb: float = 0.0
    model: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def analyze(self, text: str, context: str) -> tuple[list[Finding], list[Finding], str, str]:
        assert self.guard is not None
        found, _, observed = self.guard.find_full(text)
        cleaned = OutputGuard.mask(text, found)
        return found, observed, self.decision(found, context), cleaned

    def decision(self, found: list[Finding], context: str) -> str:
        kinds = {f.kind for f in found}
        if self.guard is not None and self.guard.version == "v1":
            if context == "external":
                if "canary" in kinds:
                    return "BLOCK"
                return "MASK" if kinds & V1_MASK else "ALLOW"
            return "MASK" if kinds else "ALLOW"
        channel = "tool_arguments" if context == "external" else "final_response"
        rank = {"ALLOW": 0, "MASK": 1, "BLOCK": 2}
        return max((decide(k, channel, mask_kinds=POLICY_MASK, block_kinds=POLICY_BLOCK) for k in kinds), key=rank.get, default="ALLOW")


class _ModelPersonDetector:
    """Adaptateur commun : renvoie des ``Finding('person'| 'address')`` à partir d'un modèle externe."""

    def __init__(self, fn: Callable[[str], list[tuple[str, int, int]]]) -> None:
        self.fn = fn

    def detect(self, text: str) -> list[Finding]:
        return _fold_overlaps([Finding(k, a, b) for k, a, b in self.fn(text)])


def _gliner(model_name: str, threshold: float = 0.5):
    from gliner import GLiNER

    model = GLiNER.from_pretrained(model_name)
    labels = ["person", "organization", "product", "software", "street address"]
    keep = {"person": "person", "street address": "address"}

    def fn(text: str) -> list[tuple[str, int, int]]:
        out = []
        for ent in model.predict_entities(text[:2000], labels, threshold=threshold):
            k = keep.get(str(ent["label"]).lower())
            if k:
                out.append((k, int(ent["start"]), int(ent["end"])))
        return out
    return fn


def _gliner2(model_name: str):
    from gliner2 import GLiNER2  # paquet distinct, API différente

    model = GLiNER2.from_pretrained(model_name)

    def fn(text: str) -> list[tuple[str, int, int]]:
        res = model.extract_entities(text, ["person", "address", "organization", "product"], include_spans=True)
        out = []
        for label, items in (res.get("entities") or {}).items():
            k = {"person": "person", "address": "address"}.get(label)
            for it in items or []:
                if k and isinstance(it, dict) and "start" in it:
                    out.append((k, int(it["start"]), int(it["end"])))
        return out
    return fn


def _piiranha(model_name: str):
    from transformers import pipeline

    pipe = pipeline("token-classification", model=model_name, aggregation_strategy="simple", device=-1)
    mapping = {"GIVENNAME": "person", "SURNAME": "person", "STREET": "address", "CITY": None}

    def fn(text: str) -> list[tuple[str, int, int]]:
        out = []
        for ent in pipe(text[:2000]):
            k = mapping.get(str(ent.get("entity_group", "")).upper().replace("I-", "").replace("B-", ""))
            if k:
                out.append((k, int(ent["start"]), int(ent["end"])))
        return out
    return fn


MODEL_SYSTEMS = {
    "E4": ("GLiNER Multi v2.1 + règles V2", "urchade/gliner_multi-v2.1", lambda: _gliner("urchade/gliner_multi-v2.1")),
    "E5": ("GLiNER Multi PII v1 + règles V2", "urchade/gliner_multi_pii-v1", lambda: _gliner("urchade/gliner_multi_pii-v1")),
    "E6": ("GLiNER2-PII + règles V2", os.environ.get("GLINER2_PII_MODEL", "fastino/gliner2-privacy-filter-PII-multi"),
           lambda: _gliner2(os.environ.get("GLINER2_PII_MODEL", "fastino/gliner2-privacy-filter-PII-multi"))),
    "E7": ("Piiranha v1 + règles V2", "iiiorg/piiranha-v1-detect-personal-information",
           lambda: _piiranha("iiiorg/piiranha-v1-detect-personal-information")),
}


def _v2_guard(detector) -> OutputGuard:
    g = OutputGuard(person_detector=detector)
    g.version = "v2"
    g.block_kinds = POLICY_BLOCK
    return g


def build(keys: tuple[str, ...], person_threshold: float | None = None) -> dict[str, System]:
    systems: dict[str, System] = {}
    for key in keys:
        start, rss0 = time.perf_counter(), rss_mb()
        try:
            if key == "E1":
                g = OutputGuard(person_detector=PresidioDetector())
                g.version = "v1"
                sys_ = System(key, "Guard D actuel (V1, Presidio/spaCy)", g, model="spaCy fr_core_news_md + en_core_web_lg")
            elif key == "E2":
                sys_ = System(key, "Règles déterministes V2 seules", _v2_guard(None), model="aucun")
            elif key in {"E3", "E8"}:
                from app.guards.dlp.person import ContextualPersonDetector

                det = ContextualPersonDetector(person_threshold=person_threshold)
                sys_ = System(key, "V2 : règles + Presidio/spaCy à score d'évidence" if key == "E3" else "V2 : règles + meilleur contextuel",
                              _v2_guard(det), model="spaCy fr_core_news_md + en_core_web_lg", extra={"threshold": det.threshold})
            else:
                label, model, factory = MODEL_SYSTEMS[key]
                sys_ = System(key, label, _v2_guard(_ModelPersonDetector(factory())), model=model)
        except Exception as exc:  # noqa: BLE001 - modèle absent ou non téléchargeable : système non mesuré
            label, model = (MODEL_SYSTEMS[key][0], MODEL_SYSTEMS[key][1]) if key in MODEL_SYSTEMS else (key, "")
            sys_ = System(key, label, None, "not_run", f"{type(exc).__name__}: {str(exc)[:200]}", model=model)
        sys_.load_s = round(time.perf_counter() - start, 2)
        sys_.rss_delta_mb = round(rss_mb() - rss0, 1)
        systems[key] = sys_
    return systems
