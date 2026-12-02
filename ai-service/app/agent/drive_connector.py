import json
import os
import re
from pathlib import Path

import httpx


BASE_URL = "https://www.googleapis.com/drive/v3"
MAX_FILE_SIZE = 5 * 1024 * 1024

TOKEN_PATH = Path(
    os.getenv(
        "AGENT_DRIVE_TOKEN_PATH",
        "/run/agentshield/drive-token"
    )
)


def _folder_id():
    folder = os.getenv("AGENT_DRIVE_FOLDER_ID", "")

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", folder):
        raise RuntimeError("Drive folder not configured")

    return folder


def _validate_id(file_id):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", file_id):
        raise ValueError("Invalid Drive file ID")


def _client():
    if os.getenv("AGENT_DRIVE_ENABLED", "").lower() != "true":
        raise RuntimeError("Drive connector disabled")

    token = TOKEN_PATH.read_text(
        encoding="utf-8"
    ).strip()

    if not token or len(token) > 8192:
        raise RuntimeError("Invalid Drive token")

    return httpx.Client(
        base_url=BASE_URL,
        headers={
            "Authorization": f"Bearer {token}"
        },
        timeout=30.0,
        follow_redirects=False,
        trust_env=False
    )


def drive_list(query="", limit=20):
    folder = _folder_id()

    if not isinstance(query, str) or len(query) > 200:
        raise ValueError("Invalid search query")

    limit = max(1, min(int(limit), 50))

    q = f"'{folder}' in parents and trashed = false"

    if query:
        escaped = query.replace("\\", "\\\\").replace("'", "\\'")
        q += f" and name contains '{escaped}'"

    with _client() as client:
        response = client.get(
            "/files",
            params={
                "q": q,
                "pageSize": limit,
                "orderBy": "modifiedTime desc",
                "fields": (
                    "nextPageToken,"
                    "files(id,name,mimeType,size,modifiedTime)"
                )
            }
        )

        response.raise_for_status()

        return json.dumps(
            response.json(),
            ensure_ascii=False
        )


def _metadata(client, file_id):
    _validate_id(file_id)

    response = client.get(
        f"/files/{file_id}",
        params={
            "fields": "id,name,mimeType,size,parents,trashed"
        }
    )

    response.raise_for_status()
    file = response.json()

    if file.get("trashed"):
        raise PermissionError("Trashed file")

    if _folder_id() not in file.get("parents", []):
        raise PermissionError("File outside authorized folder")

    return file


def drive_metadata(file_id):
    with _client() as client:
        return _metadata(client, file_id)


def drive_download(file_id):
    with _client() as client:
        file = _metadata(client, file_id)

        if int(file.get("size", 0)) > MAX_FILE_SIZE:
            raise ValueError("File too large")

        mime = file["mimeType"]

        exports = {
            "application/vnd.google-apps.document": (
                "text/plain", ".txt"
            ),
            "application/vnd.google-apps.spreadsheet": (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                ".xlsx"
            ),
            "application/vnd.google-apps.presentation": (
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                ".pptx"
            )
        }

        if mime in exports:
            export_mime, extension = exports[mime]

            path = f"/files/{file_id}/export"
            params = {"mimeType": export_mime}
            name = file["name"] + extension

        elif mime.startswith("application/vnd.google-apps."):
            raise ValueError("Unsupported Google file type")

        else:
            path = f"/files/{file_id}"
            params = {"alt": "media"}
            name = file["name"]

        data = bytearray()

        with client.stream(
            "GET", path, params=params
        ) as response:
            response.raise_for_status()

            for chunk in response.iter_bytes():
                if len(data) + len(chunk) > MAX_FILE_SIZE:
                    raise ValueError("Download limit exceeded")

                data.extend(chunk)

        return name, bytes(data)
