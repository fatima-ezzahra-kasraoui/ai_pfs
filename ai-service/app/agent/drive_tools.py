"""Outils Google Drive exposés à l'agent : ``list_drive_files``, ``search_drive_files``, ``read_drive_file`` (lecture seule).

Ce module est l'adaptateur entre le graphe (``ToolResult`` / ``ToolError``) et la logique de ``drive_service``. Les schémas
JSON transmis au LLM sont écrits à la main (simples, sans ``anyOf``) : les petits modèles locaux (Qwen 7B) s'y trompent
beaucoup moins qu'avec un schéma Pydantic généré. La validation réelle est faite côté serveur par
``drive_service.normalize_arguments``.

Les erreurs sont renvoyées au modèle sous la forme ``drive:<code> - <message fixe>`` : jamais de nom de fichier, d'identifiant,
de contenu ni de jeton (une erreur d'outil n'est PAS contrôlée par le Guard B).
"""
from __future__ import annotations

import logging
from typing import Any

from ..llm.types import ToolSpec
from .drive_connector import DriveError
from .drive_context import DriveContext
from .drive_service import DRIVE_TOOLS, MAX_OUTPUT, run_drive_tool
from .tools import ToolError, ToolResult

log = logging.getLogger("agentshield.drive")

DRIVE_PARAMS: dict[str, dict[str, Any]] = {
    "list_drive_files": {
        "type": "object",
        "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Nombre maximal de fichiers (20 par défaut)."}},
        "additionalProperties": False,
    },
    "search_drive_files": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Mot ou partie du nom du fichier recherché."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Nombre maximal de résultats (20 par défaut)."},
        },
        "required": ["query"],
        "additionalProperties": False,
    },
    "read_drive_file": {
        "type": "object",
        "properties": {
            "file_name": {"type": "string", "description": "Nom du fichier tel que l'utilisateur le donne ou tel que listé (ex. security_report.pdf). Recommandé."},
            "file_id": {"type": "string", "description": "Identifiant Drive EXACT issu d'un résultat de list_drive_files ou search_drive_files. Ne jamais l'inventer ni y mettre un nom de fichier."},
        },
        "additionalProperties": False,
    },
}
assert set(DRIVE_PARAMS) == set(DRIVE_TOOLS)

DRIVE_DESCRIPTIONS = {
    "list_drive_files": "Liste les documents du dossier Google Drive autorisé.",
    "search_drive_files": "Recherche des documents du dossier Google Drive autorisé par leur nom.",
    "read_drive_file": (
        "Lit, pour l'analyser ou la résumer, un document du dossier Google Drive autorisé (PDF, DOCX, XLSX, CSV, PPTX, JSON, TXT). "
        "Passe le NOM du fichier dans file_name : le serveur retrouve l'identifiant. Si plusieurs fichiers correspondent, "
        "le résultat liste les candidats : demande alors à l'utilisateur lequel choisir."
    ),
}


def drive_specs() -> list[ToolSpec]:
    return [ToolSpec(name, DRIVE_DESCRIPTIONS[name], DRIVE_PARAMS[name]) for name in DRIVE_PARAMS]


def execute_drive_tool(name: str, arguments: Any, context: DriveContext | None = None) -> ToolResult:
    """Exécute un outil Drive. ``context`` : références validées de l'exécution (un contexte vierge si absent)."""
    if name not in DRIVE_PARAMS:
        raise ToolError("Unknown Drive tool")
    ctx = context if context is not None else DriveContext()
    try:
        outcome = run_drive_tool(name, arguments, ctx)
    except DriveError as exc:
        raise ToolError(f"drive:{exc.code} - {exc.public_message}") from exc
    except Exception as exc:  # noqa: BLE001 - défense en profondeur : jamais de trace ni de donnée dans l'erreur
        log.error("drive.tool_unexpected tool=%s error=%s", name, type(exc).__name__)
        raise ToolError("drive:internal_error - Erreur interne de l'outil Drive.") from exc
    return ToolResult(tool=name, output=outcome.output, text=outcome.text[:MAX_OUTPUT], external_content=True, simulated=False)
