from pathlib import Path
from google_auth_oauthlib.flow import InstalledAppFlow
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

SCOPES = ["https://www.googleapis.com/auth/drive"]

folder = Path("local-credentials")
credentials_file = folder / "drive-credentials.json"
token_file = folder / "drive-token.json"

creds = None

if token_file.exists():
    creds = Credentials.from_authorized_user_file(
        str(token_file), SCOPES
    )

if not creds or not creds.valid:
    if creds and creds.expired and creds.refresh_token:
        creds.refresh(Request())
    else:
        flow = InstalledAppFlow.from_client_secrets_file(
            str(credentials_file), SCOPES
        )
        creds = flow.run_local_server(port=0)

token_file.write_text(creds.to_json(), encoding="utf-8")

(folder / "drive-token").write_text(
    creds.token, encoding="utf-8"
)

service = build("drive", "v3", credentials=creds)

profile = service.about().get(
    fields="user(displayName,emailAddress)"
).execute()

print("\nGoogle Drive connected successfully!")
print("Account:", profile["user"]["emailAddress"])

results = service.files().list(
    pageSize=10,
    q="trashed = false",
    orderBy="modifiedTime desc",
    fields="nextPageToken,files(id,name,mimeType)"
).execute()

files = results.get("files", [])

print("\n========== GOOGLE DRIVE ==========")

if not files:
    print("No files found.")

for index, file in enumerate(files, 1):
    print(f"{index}. {file['name']}")
    print(f"   ID: {file['id']}")
    print(f"   Type: {file['mimeType']}")

print("\nGoogle Drive test completed.")
