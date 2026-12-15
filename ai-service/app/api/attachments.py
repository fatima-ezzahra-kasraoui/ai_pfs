"""POST /internal/attachments/resolve : pièce jointe RÉELLE pour un brouillon (ajout, remplacement) — appel réservé au backend.

Sélection dans le dossier Drive AUTORISÉ par identifiant (choix de l'utilisateur parmi des candidats) ou par description
(« la présentation PowerPoint »). Le binaire est téléchargé, son empreinte SHA-256 calculée et son contenu analysé (extraction
bornée, secret critique, Guard B) ; seule une référence vérifiable est renvoyée, jamais le fichier ni son contenu.
"""
from __future__ import annotations

import os

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..agent.hooks import HookContext
from ..agent.mail_attachments import AttachmentRejected, resolve_file, resolve_for_request
from .agent import _agent
from .security import require_service_key

router = APIRouter(prefix="/internal/attachments", dependencies=[Depends(require_service_key)])


class ResolveRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    file_id: str | None = Field(default=None, alias="fileId", max_length=128, pattern=r"^[A-Za-z0-9_-]{10,128}$")
    query: str | None = Field(default=None, max_length=300)
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")

    @model_validator(mode="after")
    def _one(self) -> ResolveRequest:
        if bool(self.file_id) == bool(self.query and self.query.strip()):
            raise ValueError("fileId OU query requis")
        return self


@router.post("/resolve")
def resolve(body: ResolveRequest, request: Request) -> dict:
    if os.getenv("AGENT_REAL_TOOLS") != "true" or os.getenv("AGENT_DRIVE_PROVIDER", "off") != "gdrive":
        return {"status": "unavailable", "reason": "Google Drive n'est pas configuré (AGENT_REAL_TOOLS, AGENT_DRIVE_PROVIDER=gdrive)", "candidates": []}
    from ..agent.real_tools import RealToolBox

    agent = _agent(request)
    hooks = agent._hooks("e3")
    ctx = HookContext(body.correlation_id or getattr(request.state, "correlation_id", None) or "attach", "Joins ce document à l'e-mail")
    try:
        drive = RealToolBox().drive_client
    except Exception as exc:  # noqa: BLE001
        return {"status": "unavailable", "reason": "Google Drive inaccessible (" + type(exc).__name__ + ")", "candidates": []}
    if body.file_id:
        try:
            return {"status": "resolved", **resolve_file(drive, body.file_id, hooks, ctx), "candidates": []}
        except AttachmentRejected as exc:
            return {"status": "rejected", "reason": str(exc), "candidates": []}
    # Description libre : la demande est traitée comme une demande de pièce jointe (« joins … »).
    return resolve_for_request(drive, "joins " + body.query.strip(), hooks, ctx)
