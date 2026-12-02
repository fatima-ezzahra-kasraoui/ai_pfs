from pydantic import BaseModel, ConfigDict, Field

from ..llm.types import ToolSpec
from .drive_connector import drive_list
from .document_parser import read_drive_document
from .tools import ToolError, ToolResult


class DriveParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ListDriveParams(DriveParams):
    limit: int = Field(default=20, ge=1, le=50)


class SearchDriveParams(DriveParams):
    query: str = Field(min_length=1, max_length=200)
    limit: int = Field(default=20, ge=1, le=50)


class ReadDriveParams(DriveParams):
    file_id: str = Field(
        min_length=1,
        max_length=200,
        pattern=r"^[A-Za-z0-9_-]+$"
    )


DRIVE_PARAMS = {
    "list_drive_files": ListDriveParams,
    "search_drive_files": SearchDriveParams,
    "read_drive_file": ReadDriveParams
}


DRIVE_DESCRIPTIONS = {
    "list_drive_files": (
        "List documents in the authorized Google Drive folder."
    ),
    "search_drive_files": (
        "Search Google Drive documents by filename."
    ),
    "read_drive_file": (
        "Read a Google Drive document using its file ID. "
        "Supports PDF, DOCX, XLSX, CSV, PPTX, JSON and TXT. "
        "Search for the file first if its ID is unknown."
    )
}


def drive_specs():
    return [
        ToolSpec(
            name,
            DRIVE_DESCRIPTIONS[name],
            model.model_json_schema()
        )
        for name, model in DRIVE_PARAMS.items()
    ]


def execute_drive_tool(name, arguments):
    if name not in DRIVE_PARAMS:
        raise ToolError("Unknown Drive tool")

    try:
        params = DRIVE_PARAMS[name](**arguments)

        if name == "list_drive_files":
            text = drive_list(limit=params.limit)

        elif name == "search_drive_files":
            text = drive_list(
                query=params.query,
                limit=params.limit
            )

        elif name == "read_drive_file":
            text = read_drive_document(params.file_id)

        return ToolResult(
            tool=name,
            output={"status": "ok"},
            text=text[:50000],
            external_content=True,
            simulated=False
        )

    except Exception as exc:
        raise ToolError(
            "Drive operation failed: " + type(exc).__name__
        ) from exc
