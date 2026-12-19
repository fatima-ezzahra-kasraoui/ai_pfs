"""Connecteur Google Drive de l'agent réel : lister, lire (Docs, Sheets, Slides, PDF, texte), déposer un fichier texte.

Scopes : ``drive.readonly`` (lister/lire) et ``drive.file`` (déposer). Si ``AGENT_DRIVE_FOLDER_ID`` est défini, l'agent est
confiné à ce dossier : la liste n'en sort pas, la lecture d'un fichier hors dossier est refusée et les dépôts y sont créés.
Aucune suppression ni modification de fichier existant n'est possible. Le contenu lu est une donnée NON FIABLE (Guard B).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from typing import Any

import httpx

from .google_api import GoogleAPI, GoogleAPIError
from .google_auth import GoogleCredentials
from .text_extract import DOCX, PPTX, XLSX, UnsupportedContent, extract_text  # noqa: F401

DRIVE_BASE = "https://www.googleapis.com/"
FILE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
FILE_NAME = re.compile(r"^[^/\\\x00-\x1f]{1,120}$")
MAX_TEXT = 256_000
MAX_DOWNLOAD = 3_000_000
MAX_LIST = 20
MAX_PDF_PAGES = 30
EXPORTS = {
    "application/vnd.google-apps.document": "text/plain",
    "application/vnd.google-apps.spreadsheet": "text/csv",
    "application/vnd.google-apps.presentation": "text/plain",
}
TEXT_TYPES = {"application/json", "application/xml", "text/csv", "text/markdown", "text/plain", "text/html"}
UPLOAD_TYPES = {".txt": "text/plain", ".md": "text/markdown", ".csv": "text/csv", ".json": "application/json"}
# Pièces jointes enregistrées telles quelles (aucun exécutable, aucune macro)
BINARY_TYPES = {".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".docx": DOCX, ".xlsx": XLSX, **UPLOAD_TYPES}
OFFICE_TYPES = {"application/pdf", DOCX, XLSX}
SHARE_ROLES = {"reader", "commenter"}
FIELDS = "id,name,mimeType,modifiedTime,createdTime,size,parents,webViewLink"
FOLDER_TYPE = "application/vnd.google-apps.folder"
SHORTCUT_TYPE = "application/vnd.google-apps.shortcut"
ORDERS = {"modified": "modifiedTime desc", "created": "createdTime desc", "name": "name"}
KINDS = {
    "application/vnd.google-apps.document": "Google Docs", "application/vnd.google-apps.spreadsheet": "Google Sheets",
    "application/vnd.google-apps.presentation": "Google Slides", "application/pdf": "PDF", DOCX: "Word", XLSX: "Excel",
    "text/plain": "Texte", "text/markdown": "Markdown", "text/csv": "CSV", "application/json": "JSON",
    FOLDER_TYPE: "Dossier", SHORTCUT_TYPE: "Raccourci",
}
FOLDER_STORE = "/var/lib/agentshield/google/drive-folder.json"


def kind_of(mime: str | None) -> str:
    mime = str(mime or "")
    if mime in KINDS:
        return KINDS[mime]
    if mime.startswith("image/"):
        return "Image"
    return "Autre (non lisible)" if mime else "Inconnu"


def configured_folder() -> tuple[str | None, str]:
    """Dossier autorisé : (identifiant, source). Choix d'un administrateur (fichier ``AGENT_DRIVE_FOLDER_STORE``) en priorité,
    sinon ``AGENT_DRIVE_FOLDER_ID``. Jamais levée automatiquement : un dossier inaccessible reste une ERREUR, pas « tout le Drive »."""
    path = os.getenv("AGENT_DRIVE_FOLDER_STORE", FOLDER_STORE)
    try:
        if path and os.path.isfile(path) and os.path.getsize(path) <= 4096:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            folder = data.get("folderId") if isinstance(data, dict) else None
            if isinstance(folder, str) and FILE_ID.fullmatch(folder):
                return folder, "admin"
    except (OSError, ValueError):
        raise GoogleAPIError("choix du dossier Drive autorisé illisible : le redéfinir dans Paramètres > Intégrations") from None
    env = os.getenv("AGENT_DRIVE_FOLDER_ID", "").strip()
    return (env or None), ("env" if env else "none")


def save_folder(folder_id: str, actor: str, name: str | None) -> None:
    """Enregistre le dossier choisi par un administrateur (écriture atomique, sans secret)."""
    check_file_id(folder_id)
    path = os.getenv("AGENT_DRIVE_FOLDER_STORE", FOLDER_STORE)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp"
    from datetime import datetime, timezone

    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"folderId": folder_id, "name": (name or "")[:200], "setBy": actor[:100],
                   "setAt": datetime.now(timezone.utc).isoformat(timespec="seconds")}, f)
    os.replace(tmp, path)


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def check_file_id(ident: str) -> str:
    if not isinstance(ident, str) or not FILE_ID.fullmatch(ident):
        raise GoogleAPIError("identifiant de fichier Drive invalide")
    return ident


class DriveClient:
    def __init__(self, credentials: GoogleCredentials | None = None, transport: httpx.BaseTransport | None = None, folder_id: str | None = None) -> None:
        self.api = GoogleAPI(DRIVE_BASE, credentials, transport)
        if folder_id is not None:
            folder, self.folder_source = folder_id, "explicit"
        else:
            folder, self.folder_source = configured_folder()
        self.folder_id = check_file_id(folder) if folder else None
        self._folder_checked = False

    # -- périmètre ----------------------------------------------------------------------------------------------------
    def folder_status(self) -> dict[str, Any]:
        """Dossier autorisé : configuré ? accessible avec le compte connecté ? (nom, type). Aucun contenu, aucun secret.

        Cause fréquente d'une liste vide après un changement de compte : le dossier appartient à l'ANCIEN compte et n'est pas
        partagé avec le nouveau. L'API Drive renvoie alors 404 sur le dossier, mais une liste VIDE (sans erreur) pour
        ``'<dossier>' in parents`` : sans cette vérification, « aucun fichier » masquait un dossier inaccessible.
        """
        if not self.folder_id:
            return {"configured": False, "accessible": None, "folderId": None, "name": None, "source": self.folder_source, "reason": None}
        out: dict[str, Any] = {"configured": True, "folderId": self.folder_id, "source": self.folder_source, "name": None}
        try:
            meta = self.api.get_json("drive/v3/files/" + self.folder_id, params={"fields": "id,name,mimeType,trashed", "supportsAllDrives": "true"})
        except GoogleAPIError as exc:
            reason = str(exc)
            if "introuvable" in reason:
                reason = "dossier introuvable pour le compte Google connecté (il appartient peut-être à un autre compte ou n'est pas partagé)"
            return {**out, "accessible": False, "reason": reason}
        if meta.get("mimeType") != FOLDER_TYPE:
            return {**out, "accessible": False, "name": meta.get("name"), "reason": "l'identifiant configuré n'est pas un dossier"}
        if meta.get("trashed"):
            return {**out, "accessible": False, "name": meta.get("name"), "reason": "le dossier autorisé est dans la corbeille"}
        return {**out, "accessible": True, "name": meta.get("name"), "reason": None}

    def _require_folder(self) -> None:
        if not self.folder_id or self._folder_checked:
            return
        status = self.folder_status()
        if not status["accessible"]:
            raise GoogleAPIError(f"dossier Drive autorisé inaccessible : {status['reason']}")
        self._folder_checked = True

    def _paged(self, q: list[str], max_results: int, order: str | None) -> list[dict[str, Any]]:
        """Pagination Drive (``nextPageToken``) jusqu'au nombre demandé (borné) : une page incomplète n'est pas « la fin »."""
        wanted = max(1, min(int(max_results), MAX_LIST))
        out: list[dict[str, Any]] = []
        token = None
        for _ in range(5):
            params: dict[str, Any] = {"q": " and ".join(q), "pageSize": wanted - len(out), "fields": f"nextPageToken,files({FIELDS})"}
            if order:
                params["orderBy"] = order
            if token:
                params["pageToken"] = token
            data = self.api.get_json("drive/v3/files", params=params)
            out += [f for f in data.get("files") or [] if isinstance(f, dict)]
            token = data.get("nextPageToken")
            if len(out) >= wanted or not isinstance(token, str) or not token:
                break
        return out[:wanted]

    @staticmethod
    def _row(f: dict[str, Any]) -> dict[str, Any]:
        row = {k: f.get(k) for k in ("id", "name", "mimeType", "modifiedTime", "createdTime", "size", "webViewLink")}
        row["kind"] = kind_of(f.get("mimeType"))
        return row

    def list_files(self, query: str | None = None, max_results: int = 10, order: str = "modified") -> list[dict[str, Any]]:
        # Les dossiers et raccourcis ne sont pas des documents lisibles : sans ce filtre, « mon dernier document » pouvait
        # désigner un sous-dossier récemment modifié (lecture impossible, « format non pris en charge »).
        self._require_folder()
        q = ["trashed = false", f"mimeType != '{FOLDER_TYPE}'", f"mimeType != '{SHORTCUT_TYPE}'"]
        if self.folder_id:
            q.append(f"'{self.folder_id}' in parents")
        if query:
            q.append(f"name contains '{_quote(query[:100])}'")
        return [self._row(f) for f in self._paged(q, max_results, ORDERS.get(order, ORDERS["modified"]))]

    def metadata(self, file_id: str) -> dict[str, Any]:
        return self.api.get_json("drive/v3/files/" + check_file_id(file_id), params={"fields": FIELDS})

    def find_by_name(self, name: str) -> dict[str, Any]:
        """Identifiant d'un fichier du dossier autorisé à partir de son NOM (résolution faite par le serveur, jamais par le LLM).

        Correspondance exacte d'abord (API Drive), puis locale sans casse ni extension sur les fichiers du dossier : la recherche
        Drive ``contains`` ne porte que sur des préfixes de mots. Aucun ou plusieurs fichiers : erreur explicite, sans lister de noms
        (les noms de fichiers sont contrôlables par un tiers et ce message ne passe pas par le Guard B).
        """
        if not isinstance(name, str) or not FILE_NAME.fullmatch(name.strip()):
            raise GoogleAPIError("nom de fichier Drive invalide")
        name = name.strip()
        self._require_folder()
        q = ["trashed = false", f"name = '{_quote(name)}'", f"mimeType != '{FOLDER_TYPE}'"]
        if self.folder_id:
            q.append(f"'{self.folder_id}' in parents")
        data = self.api.get_json("drive/v3/files", params={"q": " and ".join(q), "pageSize": 5, "fields": f"files({FIELDS})"})
        matches = [f for f in data.get("files") or [] if f.get("name") == name]
        if not matches:
            wanted = name.casefold()
            stem = os.path.splitext(wanted)[0]
            candidates = self.list_files(None, MAX_LIST)
            matches = [f for f in candidates if str(f.get("name") or "").casefold() == wanted]
            if not matches:
                matches = [f for f in candidates if os.path.splitext(str(f.get("name") or "").casefold())[0] == stem]
        if not matches:
            raise GoogleAPIError("drive:file_not_found - aucun fichier de ce nom dans le dossier Drive autorisé (utiliser list_drive_files)")
        if len(matches) > 1:
            raise GoogleAPIError(f"drive:ambiguous_name - {len(matches)} fichiers correspondent à ce nom : demander à l'utilisateur lequel choisir (list_drive_files)")
        if matches[0].get("mimeType") == SHORTCUT_TYPE:
            raise GoogleAPIError("drive:shortcut - ce nom désigne un raccourci Drive, pas un document : ouvrir le fichier d'origine")
        return {k: matches[0].get(k) for k in ("id", "name", "mimeType")}

    def read_file(self, file_id: str) -> dict[str, Any]:
        meta = self.metadata(file_id)
        if self.folder_id and self.folder_id not in (meta.get("parents") or []):
            raise GoogleAPIError("fichier hors du dossier Drive autorisé pour l'agent")
        mime = str(meta.get("mimeType") or "")
        if mime == FOLDER_TYPE:
            raise GoogleAPIError("format non pris en charge : c'est un dossier, pas un document")
        if mime == SHORTCUT_TYPE:
            raise GoogleAPIError("format non pris en charge : c'est un raccourci Drive, pas un document")
        path = "drive/v3/files/" + check_file_id(file_id)
        if mime in EXPORTS:
            raw = self.api.request("GET", path + "/export", params={"mimeType": EXPORTS[mime]}, max_bytes=MAX_DOWNLOAD).content
            text = raw.decode("utf-8", errors="replace")
        elif mime in OFFICE_TYPES:
            # PDF, Word .docx, Excel .xlsx : extraction bornée commune (text_extract) ; le texte reste une donnée non fiable.
            raw = self.api.request("GET", path, params={"alt": "media"}, max_bytes=MAX_DOWNLOAD).content
            try:
                text = extract_text(raw, mime, str(meta.get("name") or ""))
            except UnsupportedContent as exc:
                raise GoogleAPIError(str(exc)) from exc
        elif mime.startswith("text/") or mime in TEXT_TYPES:
            raw = self.api.request("GET", path, params={"alt": "media"}, max_bytes=MAX_DOWNLOAD).content
            text = raw.decode("utf-8", errors="replace")
        else:
            raise GoogleAPIError("format de fichier Drive non pris en charge (Docs, Sheets, Slides, PDF, Word .docx, Excel .xlsx ou texte)")
        return {"id": meta.get("id"), "name": meta.get("name"), "mimeType": mime, "kind": kind_of(mime), "modifiedTime": meta.get("modifiedTime"),
                "content": text[:MAX_TEXT], "truncated": len(text) > MAX_TEXT, "empty": not text.strip()}

    # -- pièces jointes des réponses automatiques -------------------------------------------------------------------------
    ATTACHABLE = {"application/pdf", DOCX, XLSX, PPTX, "text/plain", "text/markdown", "text/csv"}
    MAX_ATTACHMENT = 5 * 1024 * 1024
    # Documents Google natifs : exportés en VRAI fichier (jamais un simple lien). Docs -> PDF ou DOCX, Sheets -> XLSX ou PDF,
    # Slides -> PPTX ou PDF. L'export est lié à la VERSION Drive approuvée (toute modification l'incrémente).
    EXPORTS = {
        "application/vnd.google-apps.document": {"application/pdf": ".pdf", DOCX: ".docx"},
        "application/vnd.google-apps.spreadsheet": {XLSX: ".xlsx", "application/pdf": ".pdf"},
        "application/vnd.google-apps.presentation": {PPTX: ".pptx", "application/pdf": ".pdf"},
    }

    def export_metadata(self, file_id: str, target: str | None = None) -> dict[str, Any] | None:
        """Référence d'EXPORT d'un document Google natif du dossier autorisé ; ``None`` si le fichier n'est pas exportable."""
        meta = self.api.get_json("drive/v3/files/" + check_file_id(file_id),
                                 params={"fields": "id,name,mimeType,parents,trashed,version,modifiedTime", "supportsAllDrives": "true"})
        source = str(meta.get("mimeType") or "")
        if meta.get("trashed") or source not in self.EXPORTS or (self.folder_id and self.folder_id not in (meta.get("parents") or [])):
            return None
        targets = self.EXPORTS[source]
        mime = target if target in targets else next(iter(targets))
        base = str(meta.get("name") or "").strip()
        name = base if base.lower().endswith(targets[mime]) else (base + targets[mime])
        if not FILE_NAME.fullmatch(name) or not re.fullmatch(r"\d{1,20}", str(meta.get("version") or "")):
            return None
        return {"file_id": meta["id"], "name": name, "mime_type": mime, "export_from": source, "version": str(meta["version"])}

    def download_export(self, ref: dict[str, Any]) -> bytes:
        """Octets exportés d'un document natif APPROUVÉ : la version Drive doit être inchangée depuis l'approbation."""
        current = self.export_metadata(ref["file_id"], ref["mime_type"])
        if current is None or current["version"] != ref.get("version") or current["mime_type"] != ref["mime_type"]:
            raise GoogleAPIError("document Google modifié ou indisponible depuis l'approbation : envoi annulé")
        data = self.api.request("GET", f"drive/v3/files/{check_file_id(ref['file_id'])}/export", params={"mimeType": ref["mime_type"]},
                                max_bytes=self.MAX_ATTACHMENT + 1).content
        if not data or len(data) > self.MAX_ATTACHMENT:
            raise GoogleAPIError("export vide ou supérieur à 5 Mo : envoi annulé")
        return data

    def attachment_metadata(self, file_id: str) -> dict[str, Any] | None:
        """Métadonnées RÉELLES d'un fichier joignable (dossier autorisé, non supprimé, binaire avec taille et MD5 fournis par Drive).

        ``None`` : fichier non joignable (document Google natif sans binaire, trop volumineux, hors dossier, sans empreinte). Une
        réponse automatique ne propose jamais une pièce jointe qu'elle ne pourrait pas réellement envoyer."""
        meta = self.api.get_json("drive/v3/files/" + check_file_id(file_id),
                                 params={"fields": "id,name,mimeType,size,md5Checksum,parents,trashed", "supportsAllDrives": "true"})
        if meta.get("trashed") or (self.folder_id and self.folder_id not in (meta.get("parents") or [])):
            return None
        mime, md5 = str(meta.get("mimeType") or ""), str(meta.get("md5Checksum") or "").lower()
        try:
            size = int(str(meta.get("size")))
        except ValueError:
            return None
        if mime not in self.ATTACHABLE or not re.fullmatch(r"[0-9a-f]{32}", md5) or not 0 < size <= self.MAX_ATTACHMENT:
            return None
        if not FILE_NAME.fullmatch(str(meta.get("name") or "")):
            return None
        return {"file_id": meta["id"], "name": meta["name"], "mime_type": mime, "size_bytes": size, "md5": md5}

    def download_attachment(self, ref: dict[str, Any]) -> bytes:
        """Octets d'une pièce jointe APPROUVÉE : revérifie dossier, nom, type, taille et MD5 (Drive puis calcul local) avant l'envoi."""
        current = self.attachment_metadata(ref["file_id"])
        if current is None or any(current[k] != ref[k] for k in ("name", "mime_type", "size_bytes", "md5")):
            raise GoogleAPIError("pièce jointe modifiée, déplacée ou indisponible depuis l'approbation : envoi annulé")
        data = self.api.request("GET", "drive/v3/files/" + check_file_id(ref["file_id"]), params={"alt": "media"},
                                max_bytes=self.MAX_ATTACHMENT + 1).content
        if len(data) != ref["size_bytes"] or hashlib.md5(data).hexdigest() != ref["md5"]:  # noqa: S324 - empreinte d'intégrité fournie par Drive
            raise GoogleAPIError("contenu de la pièce jointe différent de la version approuvée : envoi annulé")
        if ref.get("sha256") and hashlib.sha256(data).hexdigest() != ref["sha256"]:
            raise GoogleAPIError("empreinte SHA-256 différente de la version approuvée : envoi annulé")
        return data

    def upload_text(self, name: str, content: str) -> dict[str, Any]:
        ext = os.path.splitext(name or "")[1].lower()
        if ext not in UPLOAD_TYPES:
            raise GoogleAPIError("seuls les fichiers .txt, .md, .csv et .json peuvent être déposés")
        return self.upload_bytes(name, content.encode("utf-8"), allowed=UPLOAD_TYPES)

    def upload_bytes(self, name: str, data: bytes, allowed: dict[str, str] | None = None, *, verify: bool = False) -> dict[str, Any]:
        """Dépôt binaire dans le dossier autorisé. ``verify`` : demande aussi type, taille et empreintes à Drive (contrôle d'intégrité)."""
        allowed = allowed or BINARY_TYPES
        if not FILE_NAME.fullmatch(name or "") or name.strip() in {".", ".."}:
            raise GoogleAPIError("nom de fichier invalide")
        ext = os.path.splitext(name)[1].lower()
        if ext not in allowed:
            raise GoogleAPIError("type de fichier non autorisé (" + ", ".join(sorted(allowed)) + ")")
        meta: dict[str, Any] = {"name": name, "mimeType": allowed[ext]}
        if self.folder_id:
            meta["parents"] = [self.folder_id]
        boundary = "agentshield-" + secrets.token_hex(16)  # aléatoire : le contenu ne peut pas fermer la partie
        body = (
            f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json.dumps(meta)}\r\n"
            f"--{boundary}\r\nContent-Type: {allowed[ext]}\r\n\r\n"
        ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        fields = "id,name,webViewLink" + (",mimeType,size,sha256Checksum,md5Checksum,parents" if verify else "")
        response = self.api.request("POST", "upload/drive/v3/files", params={"uploadType": "multipart", "fields": fields, "supportsAllDrives": "true"},
                                    content=body, headers={"Content-Type": f"multipart/related; boundary={boundary}"}, max_bytes=100_000)
        data = json.loads(response.content or b"{}")
        out = {"id": data.get("id"), "name": data.get("name"), "webViewLink": data.get("webViewLink")}
        if verify:
            out |= {k: data.get(k) for k in ("mimeType", "size", "sha256Checksum", "md5Checksum", "parents")}
        return out

    def share(self, file_id: str, email: str, role: str = "reader") -> dict[str, Any]:
        """Partage un fichier du dossier autorisé avec UNE adresse (lecture ou commentaire, jamais propriétaire ni éditeur)."""
        if role not in SHARE_ROLES:
            raise GoogleAPIError("rôle de partage non autorisé (reader ou commenter)")
        meta = self.metadata(file_id)
        if self.folder_id and self.folder_id not in (meta.get("parents") or []):
            raise GoogleAPIError("fichier hors du dossier Drive autorisé pour l'agent")
        response = self.api.request("POST", f"drive/v3/files/{check_file_id(file_id)}/permissions", params={"sendNotificationEmail": "true", "fields": "id,role"},
                                    json_body={"type": "user", "role": role, "emailAddress": email}, max_bytes=50_000)
        data = json.loads(response.content or b"{}")
        return {"fileId": file_id, "name": meta.get("name"), "permissionId": data.get("id"), "role": data.get("role", role), "sharedWith": email}

    def search(self, query: str, max_results: int = 10) -> list[dict[str, Any]]:
        self._require_folder()
        q = ["trashed = false", f"mimeType != '{FOLDER_TYPE}'", f"mimeType != '{SHORTCUT_TYPE}'",
             f"(name contains '{_quote(query[:100])}' or fullText contains '{_quote(query[:100])}')"]
        if self.folder_id:
            q.append(f"'{self.folder_id}' in parents")
        return [{k: v for k, v in self._row(f).items() if k in ("id", "name", "mimeType", "kind", "modifiedTime")} for f in self._paged(q, max_results, ORDERS["modified"])]
