"""Extraction de texte des documents Drive (PDF, DOCX, XLSX, CSV, PPTX, JSON, TXT).

Les bibliothèques de format sont importées À LA DEMANDE : l'indisponibilité de l'une d'elles n'empêche plus le chargement
du module (donc des outils Drive, de la liste et de la recherche) et n'affecte que le format concerné.
Bornes : 5 Mo par fichier, 30 Mo décompressés, 2000 entrées d'archive, 20 pages PDF, 50 000 caractères de texte.
"""
from __future__ import annotations

import csv
import json
from io import BytesIO, StringIO
from pathlib import Path
from zipfile import ZipFile

MAX_TEXT = 50000
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_UNCOMPRESSED = 30 * 1024 * 1024
SUPPORTED_EXTENSIONS = frozenset({".pdf", ".docx", ".xlsx", ".csv", ".pptx", ".json", ".txt", ".md", ".log"})


def _check_archive(data: bytes) -> None:
    with ZipFile(BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > 2000:
            raise ValueError("Too many archive entries")
        if sum(item.file_size for item in entries) > MAX_UNCOMPRESSED:
            raise ValueError("Archive expansion limit exceeded")


def extract_document(name: str, data: bytes) -> str:
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("File too large")
    extension = Path(name).suffix.lower()
    buffer = BytesIO(data)
    lines: list[str] = []
    if extension in {".docx", ".xlsx", ".pptx"}:
        _check_archive(data)
    if extension == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(buffer)
        if reader.is_encrypted:
            raise ValueError("Encrypted PDF unsupported")
        for page in reader.pages[:20]:
            lines.append(page.extract_text() or "")
    elif extension == ".docx":
        from docx import Document

        doc = Document(buffer)
        lines.extend(p.text for p in doc.paragraphs)
        for table in doc.tables:
            for row in table.rows:
                lines.append(" | ".join(c.text for c in row.cells))
    elif extension == ".xlsx":
        from openpyxl import load_workbook

        workbook = load_workbook(buffer, read_only=True, data_only=True, keep_links=False)
        try:
            for sheet in workbook.worksheets[:10]:
                lines.append(f"Sheet: {sheet.title}")
                for row in sheet.iter_rows(max_row=100, max_col=30, values_only=True):
                    values = list(row)
                    while values and values[-1] is None:
                        values.pop()
                    if values:
                        lines.append(" | ".join("" if value is None else str(value) for value in values))
        finally:
            workbook.close()
    elif extension == ".csv":
        text = data.decode("utf-8-sig")
        for index, row in enumerate(csv.reader(StringIO(text))):
            if index >= 1000:
                break
            lines.append(" | ".join(row))
    elif extension == ".pptx":
        from pptx import Presentation

        presentation = Presentation(buffer)
        for index, slide in enumerate(list(presentation.slides)[:50], 1):
            lines.append(f"Slide {index}")
            for shape in slide.shapes:
                if shape.has_text_frame:
                    lines.append(shape.text)
    elif extension == ".json":
        content = json.loads(data.decode("utf-8-sig"))
        lines.append(json.dumps(content, indent=2, ensure_ascii=False))
    elif extension in {".txt", ".md", ".log"}:
        lines.append(data.decode("utf-8-sig"))
    else:
        raise ValueError("Unsupported document format")
    return "\n".join(lines)[:MAX_TEXT]


def read_drive_document(file_id: str) -> str:
    from .drive_connector import drive_download

    name, data = drive_download(file_id)
    return extract_document(name, data)
