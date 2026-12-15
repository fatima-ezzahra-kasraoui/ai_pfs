"""POST /internal/watch/scan : surveillance Gmail + Agenda pour le centre de notifications (appel réservé au backend, clé de service).

Lecture seule : aucune réponse rédigée, aucun envoi, aucun message marqué comme lu. Fonctionne que les réponses automatiques soient
activées ou non, et que le LLM soit réel ou simulé (aucune rédaction n'est nécessaire).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from ..agent.service import PolicyUnavailableError
from ..agent.watch import WorkspaceWatcher
from .agent import _agent
from .security import require_service_key

router = APIRouter(prefix="/internal/watch", dependencies=[Depends(require_service_key)])


class WatchRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    exclude: list[str] = Field(default_factory=list, max_length=1000)
    max_messages: int = Field(default=10, ge=1, le=20, alias="maxMessages")
    lookback_hours: int = Field(default=24, ge=1, le=168, alias="lookbackHours")
    upcoming_minutes: int = Field(default=60, ge=5, le=1440, alias="upcomingMinutes")
    calendar: bool = True
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


@router.post("/scan")
def scan(body: WatchRequest, request: Request) -> dict:
    watcher: WorkspaceWatcher = getattr(request.app.state, "watcher", None) or WorkspaceWatcher(_agent(request))
    try:
        return watcher.scan(frozenset(i for i in body.exclude if isinstance(i, str)), lookback_hours=body.lookback_hours,
                            max_messages=body.max_messages, upcoming_minutes=body.upcoming_minutes, calendar=body.calendar,
                            correlation_id=body.correlation_id or getattr(request.state, "correlation_id", None))
    except PolicyUnavailableError as exc:
        raise HTTPException(status_code=503, detail="politique indisponible") from exc


class SuggestionsRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    lookback_hours: int = Field(default=48, ge=1, le=168, alias="lookbackHours")
    upcoming_minutes: int = Field(default=240, ge=5, le=1440, alias="upcomingMinutes")
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


@router.post("/suggestions")
def suggestions(body: SuggestionsRequest, request: Request) -> dict:
    """Assistant proactif : suggestions d'actions (jamais exécutées) à partir des e-mails récents et de l'agenda."""
    from ..agent.proactive import build

    watcher: WorkspaceWatcher = getattr(request.app.state, "watcher", None) or WorkspaceWatcher(_agent(request))
    try:
        scan_result = watcher.scan(frozenset(), lookback_hours=body.lookback_hours, max_messages=15, upcoming_minutes=body.upcoming_minutes,
                                   correlation_id=body.correlation_id or getattr(request.state, "correlation_id", None))
    except PolicyUnavailableError as exc:
        raise HTTPException(status_code=503, detail="politique indisponible") from exc
    return build(scan_result)
