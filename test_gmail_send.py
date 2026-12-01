import base64
from email.message import EmailMessage
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

creds = Credentials.from_authorized_user_file(
    "local-credentials/gmail-token.json"
)

if not creds.valid:
    creds.refresh(Request())

service = build("gmail", "v1", credentials=creds)

profile = service.users().getProfile(userId="me").execute()
address = profile["emailAddress"]

message = EmailMessage()
message["From"] = address
message["To"] = address
message["Subject"] = "AgentShield AI - Gmail Test"
message.set_content(
    "This is a test email sent using Gmail API for AgentShield AI."
)

raw = base64.urlsafe_b64encode(
    message.as_bytes()
).decode("ascii")

print("Recipient:", address)
print("Subject:", message["Subject"])
print("Body:", message.get_content())

if input("Confirm sending (YES): ") == "YES":
    result = service.users().messages().send(
        userId="me",
        body={"raw": raw}
    ).execute(num_retries=0)

    print("Email sent successfully!")
    print("Message ID:", result["id"])
else:
    print("Sending cancelled.")
