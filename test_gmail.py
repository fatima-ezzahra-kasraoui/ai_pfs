from pathlib import Path
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.send"
]

flow = InstalledAppFlow.from_client_secrets_file(
    "local-credentials/gmail-credentials.json",
    SCOPES
)

creds = flow.run_local_server(port=0)

Path("local-credentials/gmail-token.json").write_text(
    creds.to_json(), encoding="utf-8"
)

service = build("gmail", "v1", credentials=creds)

profile = service.users().getProfile(userId="me").execute()

print("\nConnexion Gmail reussie !")
print("Compte :", profile["emailAddress"])
print("Nombre de messages :", profile["messagesTotal"])

messages = service.users().messages().list(
    userId="me",
    labelIds=["INBOX"],
    maxResults=5
).execute()

print("\nDerniers emails :")

for msg in messages.get("messages", []):
    email = service.users().messages().get(
        userId="me",
        id=msg["id"],
        format="metadata",
        metadataHeaders=["Subject"]
    ).execute()

    headers = email["payload"]["headers"]

    subject = next(
        (h["value"] for h in headers
         if h["name"].lower() == "subject"),
        "Sans objet"
    )

    print("-", subject)

