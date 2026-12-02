from pathlib import Path
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request

folder = Path("local-credentials")

creds = Credentials.from_authorized_user_file(
    str(folder / "drive-token.json")
)

if not creds.valid:
    if not creds.refresh_token:
        raise RuntimeError("Drive authentication required")

    creds.refresh(Request())

(folder / "drive-token.json").write_text(
    creds.to_json(), encoding="utf-8"
)

(folder / "drive-token").write_text(
    creds.token, encoding="utf-8"
)

print("Drive access token prepared successfully")
print("Expiration:", creds.expiry)
