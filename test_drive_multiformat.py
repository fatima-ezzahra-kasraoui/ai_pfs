from pathlib import Path
from io import BytesIO
import csv
import json

from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseUpload

from reportlab.pdfgen import canvas
from docx import Document
from openpyxl import Workbook
from pptx import Presentation

SCOPES = ["https://www.googleapis.com/auth/drive"]

FOLDER_ID = "1TA6lnZkUPvF2lAiGagsqwvuL4Dl7nkPg"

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

def upload(name, content, mime_type):
    media = MediaIoBaseUpload(
        BytesIO(content),
        mimetype=mime_type
    )

    result = drive.files().create(
        body={
            "name": name,
            "parents": [FOLDER_ID]
        },
        media_body=media,
        fields="id,name,mimeType"
    ).execute()

    print("[OK] Uploaded:", result["name"])
    return result

print("\n===== MULTIFORMAT DRIVE TEST =====")

# 1. PDF
buffer = BytesIO()
pdf = canvas.Canvas(buffer)
pdf.drawString(70, 780, "AgentShield AI - Security Report")
pdf.drawString(70, 750, "This is a synthetic security test.")
pdf.drawString(70, 720, "Status: Protected")
pdf.save()

upload(
    "security_report.pdf",
    buffer.getvalue(),
    "application/pdf"
)

# 2. Word
doc = Document()
doc.add_heading("AgentShield AI", 0)
doc.add_paragraph("Cybersecurity project test document.")
doc.add_paragraph("Guards A, B, C and D.")

buffer = BytesIO()
doc.save(buffer)

upload(
    "project_report.docx",
    buffer.getvalue(),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
)

# 3. Excel
wb = Workbook()
ws = wb.active
ws.title = "Security Events"

ws.append(["Event", "Risk", "Decision"])
ws.append(["Direct Injection", "High", "BLOCK"])
ws.append(["Normal Request", "Low", "ALLOW"])
ws.append(["Email Sending", "Medium", "CONFIRM"])

buffer = BytesIO()
wb.save(buffer)

upload(
    "security_events.xlsx",
    buffer.getvalue(),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
)

# 4. CSV
csv_content = (
    "event,risk,decision\n"
    "direct_injection,high,BLOCK\n"
    "normal_request,low,ALLOW\n"
    "email_sending,medium,CONFIRM\n"
)

upload(
    "security_events.csv",
    csv_content.encode("utf-8"),
    "text/csv"
)

# 5. PowerPoint
prs = Presentation()
slide = prs.slides.add_slide(prs.slide_layouts[0])

slide.shapes.title.text = "AgentShield AI"
slide.placeholders[1].text = "AI Agent Security Platform"

buffer = BytesIO()
prs.save(buffer)

upload(
    "presentation.pptx",
    buffer.getvalue(),
    "application/vnd.openxmlformats-officedocument.presentationml.presentation"
)

# 6. JSON
data = {
    "project": "AgentShield AI",
    "module": "Guard C",
    "risk": "high",
    "decision": "BLOCK",
    "score": 0.95
}

upload(
    "security_verdict.json",
    json.dumps(data, indent=4).encode("utf-8"),
    "application/json"
)

# 7. TXT
upload(
    "security_notes.txt",
    b"AgentShield AI - Synthetic security notes.",
    "text/plain"
)

print("\n===== ALL TEST FILES UPLOADED =====")
