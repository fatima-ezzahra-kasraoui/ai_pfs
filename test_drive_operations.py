from pathlib import Path
from io import BytesIO
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseUpload

SCOPES = ["https://www.googleapis.com/auth/drive"]

folder = Path("local-credentials")
token_file = folder / "drive-token.json"

creds = Credentials.from_authorized_user_file(
    str(token_file), SCOPES
)

if not creds.valid:
    creds.refresh(Request())

token_file.write_text(creds.to_json(), encoding="utf-8")
(folder / "drive-token").write_text(
    creds.token, encoding="utf-8"
)

drive = build("drive", "v3", credentials=creds)

print("\n===== AGENTSHIELD DRIVE TEST =====")

# 1. Create test folder
lab = drive.files().create(
    body={
        "name": "AgentShield-Lab",
        "mimeType": "application/vnd.google-apps.folder"
    },
    fields="id,name"
).execute()

folder_id = lab["id"]
print("[OK] Folder created:", lab["name"])

# 2. Upload test document
content = b"AgentShield AI - Cybersecurity test document."

media = MediaIoBaseUpload(
    BytesIO(content),
    mimetype="text/plain"
)

document = drive.files().create(
    body={
        "name": "security_test.txt",
        "parents": [folder_id]
    },
    media_body=media,
    fields="id,name"
).execute()

file_id = document["id"]
print("[OK] File uploaded:", document["name"])

# 3. Read document
data = drive.files().get_media(
    fileId=file_id
).execute()

print("[OK] File content:", data.decode("utf-8"))

# 4. Search documents in test folder
results = drive.files().list(
    q=f"'{folder_id}' in parents and trashed = false",
    fields="files(id,name,mimeType)"
).execute()

for file in results.get("files", []):
    print("[OK] File found:", file["name"])

# 5. Update document content
new_content = b"AgentShield AI - Updated security document."

media = MediaIoBaseUpload(
    BytesIO(new_content),
    mimetype="text/plain"
)

drive.files().update(
    fileId=file_id,
    media_body=media
).execute()

print("[OK] File content updated")

# 6. Rename document
updated = drive.files().update(
    fileId=file_id,
    body={"name": "security_test_updated.txt"},
    fields="id,name"
).execute()

print("[OK] File renamed:", updated["name"])

# 7. Verify updated content
data = drive.files().get_media(
    fileId=file_id
).execute()

print("[OK] Updated content:", data.decode("utf-8"))

print("\nLab folder ID:", folder_id)
print("Test file ID:", file_id)
print("\nAll Drive operations completed successfully.")
