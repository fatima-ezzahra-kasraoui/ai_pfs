import csv
import json
from io import BytesIO, StringIO
from pathlib import Path
from zipfile import ZipFile

from docx import Document
from openpyxl import load_workbook
from pptx import Presentation
from pypdf import PdfReader


MAX_TEXT = 50000
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_UNCOMPRESSED = 30 * 1024 * 1024


def _check_archive(data):
    with ZipFile(BytesIO(data)) as archive:
        entries = archive.infolist()

        if len(entries) > 2000:
            raise ValueError("Too many archive entries")

        total = sum(item.file_size for item in entries)

        if total > MAX_UNCOMPRESSED:
            raise ValueError("Archive expansion limit exceeded")


def extract_document(name, data):
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("File too large")

    extension = Path(name).suffix.lower()
    buffer = BytesIO(data)
    lines = []

    if extension in {".docx", ".xlsx", ".pptx"}:
        _check_archive(data)

    if extension == ".pdf":
        reader = PdfReader(buffer)

        if reader.is_encrypted:
            raise ValueError("Encrypted PDF unsupported")

        for page in reader.pages[:20]:
            lines.append(page.extract_text() or "")

    elif extension == ".docx":
        doc = Document(buffer)

        lines.extend(p.text for p in doc.paragraphs)

        for table in doc.tables:
            for row in table.rows:
                lines.append(
                    " | ".join(c.text for c in row.cells)
                )

    elif extension == ".xlsx":
        workbook = load_workbook(
            buffer,
            read_only=True,
            data_only=True,
            keep_links=False
        )

        try:
            for sheet in workbook.worksheets[:10]:
                lines.append(f"Sheet: {sheet.title}")

                for row in sheet.iter_rows(
                    max_row=100,
                    max_col=30,
                    values_only=True
                ):
                    values = list(row)

                    while values and values[-1] is None:
                        values.pop()

                    if values:
                        lines.append(
                            " | ".join(
                                "" if value is None else str(value)
                                for value in values
                            )
                        )
        finally:
            workbook.close()

    elif extension == ".csv":
        text = data.decode("utf-8-sig")

        for index, row in enumerate(csv.reader(StringIO(text))):
            if index >= 1000:
                break

            lines.append(" | ".join(row))

    elif extension == ".pptx":
        presentation = Presentation(buffer)

        for index, slide in enumerate(
            list(presentation.slides)[:50], 1
        ):
            lines.append(f"Slide {index}")

            for shape in slide.shapes:
                if shape.has_text_frame:
                    lines.append(shape.text)

    elif extension == ".json":
        content = json.loads(data.decode("utf-8-sig"))

        lines.append(
            json.dumps(
                content,
                indent=2,
                ensure_ascii=False
            )
        )

    elif extension in {".txt", ".md", ".log"}:
        lines.append(data.decode("utf-8-sig"))

    else:
        raise ValueError("Unsupported document format")

    text = "\n".join(lines)

    return text[:MAX_TEXT]


def read_drive_document(file_id):
    from app.agent.drive_connector import drive_download

    name, data = drive_download(file_id)

    return extract_document(name, data)
