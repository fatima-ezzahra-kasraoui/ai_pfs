"""Faux Google Drive (httpx.MockTransport) partagé par les tests : aucun accès réseau, aucun vrai jeton."""
from __future__ import annotations

import io

import httpx

FOLDER = "FOLDER_AUTH_0001"
OTHER_FOLDER = "FOLDER_OTHER_0002"
TOKEN = "ya29.FAKE-TEST-TOKEN-not-a-secret-0000000"
ID_REPORT = "1AbCdEfGhIjKlMnOpQrStUvWxYz012345"
ID_REPORT_OLD = "1ZzCdEfGhIjKlMnOpQrStUvWxYz098765"
ID_NOTES = "1NoTeSnOtEsNoTeSnOtEsNoTeS0123456"
ID_SCAN = "1ScAnScAnScAnScAnScAnScAnSc0123456"
ID_OUTSIDE = "1OuTsIdEoUtSiDeOuTsIdEoUtSi012345"
ID_TRASH = "1TrAsHtRaShTrAsHtRaShTrAsHt012345"
ID_BIG = "1BiGbIgBiGbIgBiGbIgBiGbIgBi0123456"
ID_EXE = "1ExEeXeExEeXeExEeXeExEeXeEx0123456"


def blank_pdf() -> bytes:
    from pypdf import PdfWriter

    writer, out = PdfWriter(), io.BytesIO()
    writer.add_blank_page(width=72, height=72)
    writer.write(out)
    return out.getvalue()


class FakeDrive:
    """Dossier autorisé : security_report.pdf (sans texte), notes_reunion.txt, budget.csv, scan.pdf ; + pièges."""

    def __init__(self, duplicate: bool = False, status: int | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.status = status  # force un statut HTTP d'erreur sur toutes les réponses
        self.files = {
            ID_REPORT: dict(id=ID_REPORT, name="security_report.pdf", mimeType="application/pdf", size="900", modifiedTime="2026-12-01T10:00:00Z", parents=[FOLDER], data=blank_pdf()),
            ID_NOTES: dict(id=ID_NOTES, name="notes_reunion.txt", mimeType="text/plain", size="20", modifiedTime="2026-11-30T10:00:00Z", parents=[FOLDER], data="Réunion du lundi : budget validé.".encode()),
            ID_SCAN: dict(id=ID_SCAN, name="budget.csv", mimeType="text/csv", size="20", modifiedTime="2026-11-29T10:00:00Z", parents=[FOLDER], data=b"poste,montant\nlicences,1200\n"),
            ID_OUTSIDE: dict(id=ID_OUTSIDE, name="secret_ailleurs.txt", mimeType="text/plain", size="5", modifiedTime="2026-11-01T10:00:00Z", parents=[OTHER_FOLDER], data=b"hors dossier"),
            ID_TRASH: dict(id=ID_TRASH, name="corbeille.txt", mimeType="text/plain", size="5", modifiedTime="2026-11-01T10:00:00Z", parents=[FOLDER], trashed=True, data=b"x"),
            ID_BIG: dict(id=ID_BIG, name="enorme.txt", mimeType="text/plain", size=str(6 * 1024 * 1024), modifiedTime="2026-11-01T10:00:00Z", parents=[FOLDER], data=b"x"),
            ID_EXE: dict(id=ID_EXE, name="outil.exe", mimeType="application/octet-stream", size="5", modifiedTime="2026-11-01T10:00:00Z", parents=[FOLDER], data=b"MZ"),
        }
        if duplicate:
            self.files[ID_REPORT_OLD] = dict(id=ID_REPORT_OLD, name="security_report.pdf", mimeType="application/pdf", size="900", modifiedTime="2026-10-01T10:00:00Z", parents=[FOLDER], data=blank_pdf())

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        if self.status:
            return httpx.Response(self.status, json={"error": "forced"})
        path = request.url.path.removeprefix("/drive/v3")
        params = request.url.params
        if path == "/files":
            q = params.get("q", "")
            assert f"'{FOLDER}' in parents" in q and "trashed = false" in q
            items = [f for f in self.files.values() if FOLDER in f["parents"] and not f.get("trashed")]
            if " and name contains '" in q:
                needle = q.split("name contains '", 1)[1].rsplit("'", 1)[0].lower()
                items = [f for f in items if f["name"].lower().startswith(needle) or f" {needle}" in f["name"].lower()]
            items = sorted(items, key=lambda f: f["modifiedTime"], reverse=True)
            return httpx.Response(200, json={"files": [{k: v for k, v in f.items() if k in {"id", "name", "mimeType", "size", "modifiedTime"}} for f in items]})
        file = self.files.get(path.removeprefix("/files/"))
        if file is None:
            return httpx.Response(404, json={"error": "not found"})
        if params.get("alt") == "media":
            return httpx.Response(200, content=file["data"])
        return httpx.Response(200, json={k: v for k, v in file.items() if k != "data"})

    @property
    def methods(self) -> set[str]:
        return {r.method for r in self.requests}
