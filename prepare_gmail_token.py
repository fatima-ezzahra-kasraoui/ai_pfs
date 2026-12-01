from pathlib import Path
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request

folder = Path("local-credentials")

creds = Credentials.from_authorized_user_file(
    str(folder / "gmail-token.json")
)

if not creds.valid:
    if not creds.refresh_token:
        raise RuntimeError("OAuth authentication required")
    creds.refresh(Request())

(folder / "gmail-token.json").write_text(
    creds.to_json(), encoding="utf-8"
)

(folder / "gmail-token").write_text(
    creds.token, encoding="utf-8"
)

print("Gmail access token prepared successfully")
print("Expiration:", creds.expiry)
