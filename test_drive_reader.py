from pathlib import Path
from io import BytesIO
import csv
import json

from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

from pypdf import PdfReader
from docx import Document
from openpyxl import load_workbook
from pptx import Presentation

SCOPES = ["https://www.googleapis.com/auth/drive"]

FOLDER_ID = "1TA6lnZkUPvF2lAiGagsqwvuL4Dl7nkPg"

MAX_SIZE = 5 * 1024 * 1024
MAX_TEXT = 50000

folder = Path("local-credentials")

creds = Credentials.from_authorized_user_file(
    str(folder / "drive-token.json"), SCOPES
)

if not creds.valid:
    creds.refresh(Request())

(folder / "drive-token.json").write_text(
    creds.to_json(), encoding="utf-8"
)

(folder / "drive-token").write_text(
    creds.token, encoding="utf-8"
)

drive = build("drive", "v3", credentials=creds)


def extract_text(name, data):

    extension = Path(name).suffix.lower()
    buffer = BytesIO(data)

    if extension == ".pdf":
        reader = PdfReader(buffer)
        return "\n".join(
            page.extract_text() or ""
            for page in reader.pages[:20]
        )

    elif extension == ".docx":
        doc = Document(buffer)

        lines = [p.text for p in doc.paragraphs]

        for table in doc.tables:
            for row in table.rows:
                lines.append(
                    " | ".join(
                        cell.text for cell in row.cells
                    )
                )

        return "\n".join(lines)

    elif extension == ".xlsx":
        wb = load_workbook(
            buffer,
            read_only=True,
            data_only=True
        )

        lines = []

        try:
            for sheet in wb.worksheets[:10]:
                lines.append(f"Sheet: {sheet.title}")

                for row in sheet.iter_rows(
                    max_row=100,
                    max_col=30,
                    values_only=True
                ):
                    lines.append(
                        " | ".join(
                            str(value) if value is not None else ""
                            for value in row
                        )
                    )
        finally:
            wb.close()

        return "\n".join(lines)

    elif extension == ".csv":
        text = data.decode("utf-8-sig")
        rows = csv.reader(text.splitlines())

        return "\n".join(
            " | ".join(row) for row in rows
        )

    elif extension == ".pptx":
        presentation = Presentation(buffer)
        lines = []

        for index, slide in enumerate(
            presentation.slides, 1
        ):
            lines.append(f"Slide {index}")

            for shape in slide.shapes:
                if shape.has_text_frame:
                    lines.append(shape.text)

        return "\n".join(lines)

    elif extension == ".json":
        content = json.loads(
            data.decode("utf-8-sig")
        )

        return json.dumps(
            content,
            indent=2,
            ensure_ascii=False
        )

    elif extension in [".txt", ".md", ".log"]:
        return data.decode("utf-8-sig")

    else:
        raise ValueError("Unsupported file format")


def read_drive_file(file):

    name = file["name"]
    file_id = file["id"]
    mime = file["mimeType"]

    if mime == "application/vnd.google-apps.document":

        data = drive.files().export(
            fileId=file_id,
            mimeType="text/plain"
        ).execute()

        return data.decode("utf-8")[:MAX_TEXT]

    elif mime == "application/vnd.google-apps.spreadsheet":

        data = drive.files().export(
            fileId=file_id,
            mimeType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        ).execute()

        return extract_text(
            name + ".xlsx", data
        )[:MAX_TEXT]

    elif mime == "application/vnd.google-apps.presentation":

        data = drive.files().export(
            fileId=file_id,
            mimeType="application/vnd.openxmlformats-officedocument.presentationml.presentation"
        ).execute()

        return extract_text(
            name + ".pptx", data
        )[:MAX_TEXT]

    if int(file.get("size", 0)) > MAX_SIZE:
        raise ValueError("File too large")

    data = drive.files().get_media(
        fileId=file_id
    ).execute()

    if len(data) > MAX_SIZE:
        raise ValueError("File too large")

    return extract_text(name, data)[:MAX_TEXT]


print("\n===== AGENTSHIELD UNIVERSAL READER =====")

results = drive.files().list(
    q=f"'{FOLDER_ID}' in parents and trashed = false",
    pageSize=100,
    fields="nextPageToken,files(id,name,mimeType,size)"
).execute()

files = results.get("files", [])

success = 0
failed = 0

for file in files:

    print("\n" + "=" * 55)
    print("FILE:", file["name"])
    print("TYPE:", file["mimeType"])

    try:
        content = read_drive_file(file)

        print("STATUS: SUCCESS")
        print("CONTENT:")
        print(content[:2000])

        success += 1

    except Exception as error:
        print("STATUS: FAILED")
        print("ERROR:", type(error).__name__)
        failed += 1

print("\n===== TEST SUMMARY =====")
print("Total files:", len(files))
print("Successful:", success)
print("Failed:", failed)
