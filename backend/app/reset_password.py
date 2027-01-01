"""For a locked-out admin: python -m app.reset_password you@example.com"""
import secrets
import sys

from .auth import set_password
from .db import DB

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    db, email = DB(), sys.argv[1].strip().lower()
    if not db.users.find_one({"_id": email}):
        raise SystemExit("There is no account with that email.")
    temporary = secrets.token_urlsafe(12)
    set_password(db, email, temporary, must_change=True)
    db.log(email, "Password reset from the command line")
    print(f"Temporary password: {temporary}\nYou will be asked to choose a new one when you sign in.")
