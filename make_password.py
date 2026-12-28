import getpass, secrets
from werkzeug.security import generate_password_hash

p = getpass.getpass("Choose a password (12+ characters, hidden as you type): ")
if len(p) < 12 or p != getpass.getpass("Type it again: "):
    raise SystemExit("Too short or didn't match. Run me again.")
print("\nADMIN_PASSWORD_HASH=" + generate_password_hash(p))
print("SECRET_KEY=" + secrets.token_hex(32))
