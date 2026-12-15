"""POST /internal/autoreply/scan : réponses automatiques aux nouveaux e-mails Gmail (appel réservé au backend, clé de service).

Le service IA analyse, classe et rédige ; il ne crée AUCUNE approbation et n'envoie RIEN. Chaque brouillon conforme est une action
``reply_email`` SUSPENDUE (``pending``) que le backend transforme en demande d'approbation unique (table ``approvals``), présentée
dans le Workspace et dans l'Approval Center. L'envoi n'a lieu qu'à la reprise approuvée (``/internal/approvals/{id}/resume``).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from ..agent.autoreply import CATEGORIES, AutoReplyEngine, AutoReplyUnavailable, ScanSettings
from ..agent.service import PolicyUnavailableError
from .agent import _agent
from .security import require_service_key

router = APIRouter(prefix="/internal/autoreply", dependencies=[Depends(require_service_key)])

Category = str  # validé ci-dessous contre CATEGORIES (liste unique)


class ScanRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    categories: list[Category] = Field(default_factory=lambda: list(CATEGORIES), max_length=len(CATEGORIES))
    instructions: str | None = Field(default=None, max_length=1000)
    exclude: list[str] = Field(default_factory=list, max_length=500)
    max_messages: int = Field(default=5, ge=1, le=10, alias="maxMessages")
    lookback_days: int = Field(default=2, ge=1, le=7, alias="lookbackDays")
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


@router.post("/scan")
def scan(body: ScanRequest, request: Request) -> dict:
    unknown = [c for c in body.categories if c not in CATEGORIES]
    if unknown:
        raise HTTPException(status_code=422, detail="catégorie inconnue")
    agent = _agent(request)
    if agent.llm.simulated:
        return {"available": False, "reason": "LLM simulé : les réponses automatiques exigent un modèle réel", "items": []}
    engine: AutoReplyEngine = getattr(request.app.state, "autoreply_engine", None) or AutoReplyEngine(agent)
    settings = ScanSettings(frozenset(body.categories), body.instructions, frozenset(i for i in body.exclude if isinstance(i, str)),
                            body.max_messages, body.lookback_days)
    try:
        return engine.scan(settings, body.correlation_id or getattr(request.state, "correlation_id", None))
    except AutoReplyUnavailable as exc:
        return {"available": False, "reason": str(exc), "items": []}
    except PolicyUnavailableError as exc:
        raise HTTPException(status_code=503, detail="politique indisponible") from exc
