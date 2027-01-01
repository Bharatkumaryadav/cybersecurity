"""Accounts: sign up, sign in, sessions, roles. Passwords are stored as salted scrypt hashes."""
import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pymongo.errors import DuplicateKeyError

from . import mail
from .db import utcnow

SESSION, CODE_LIFE, CODE_TRIES = timedelta(hours=8), timedelta(minutes=15), 5
EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s.]+(\.[^@\s.]+)+")
_bearer = HTTPBearer(auto_error=False)


class MemoryTries:
    def __init__(self):
        self.t: dict[str, list[float]] = defaultdict(list)

    def count(self, key, seconds):
        if len(self.t) > 5000:
            self.t.clear()
        now = time.time()
        self.t[key] = [t for t in self.t[key] if now - t < seconds]
        return len(self.t[key])

    def add(self, key):
        self.t[key].append(time.time())

    def clear(self, key):
        self.t.pop(key, None)


tries = MemoryTries()  # cloud mode puts a shared one here


def throttle(key: str, limit: int, seconds: int):
    """Raises once `key` has been counted `limit` times in the window."""
    if tries.count(key, seconds) >= limit:
        raise HTTPException(429, "Too many attempts. Please wait a few minutes and try again.")


def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(pw.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex()


def check_pw(pw: str, stored: str) -> bool:
    salt, digest = stored.split(":")
    got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1, maxmem=2**26).hex()
    return hmac.compare_digest(got, digest)


_DUMMY = hash_pw(secrets.token_hex(8))  # keeps timing equal when the account does not exist


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def clean_email(email: str) -> str:
    email = email.strip().lower()
    if not EMAIL.fullmatch(email):
        raise HTTPException(422, "Please enter a valid email address.")
    return email


def public(u) -> dict:
    return {"email": u["_id"], "name": u["name"], "role": u["role"], "must_change": u.get("must_change", False)}


def start_session(db, user) -> dict:
    token = secrets.token_urlsafe(32)
    db.sessions.insert_one({"_id": hash_token(token), "email": user["_id"], "expires": utcnow() + SESSION})
    return {"token": token, "user": public(user)}


def signup(db, name: str, email: str, password: str, ip: str = "", remote: bool = False) -> dict:
    """From another computer, an account only works once an admin has approved it."""
    key = "signup:" + ip
    throttle(key, 20, 600)
    tries.add(key)
    email = clean_email(email)
    if remote and not db.counters.find_one({"_id": "first_admin"}):
        raise HTTPException(403, "The first account must be created on the computer that runs CyberSentinel.")
    user = {"_id": email, "name": name.strip(), "role": "analyst", "pw": hash_pw(password),
            "active": not remote, "waiting": remote, "created": time.time()}
    try:
        db.users.insert_one(user)
    except DuplicateKeyError:
        raise HTTPException(409, "An account with this email already exists. Sign in instead.")
    if remote:
        db.log(email, "Asked for an account from another computer")
        return {"waiting": True}
    try:  # only one insert of this record can ever succeed, so there is exactly one first admin
        db.counters.insert_one({"_id": "first_admin", "email": email})
        db.users.update_one({"_id": email}, {"$set": {"role": "admin"}})
        user["role"] = "admin"
    except DuplicateKeyError:
        pass
    db.log(email, f"Signed up as {user['role']}")
    return start_session(db, user)


def login(db, email: str, password: str, ip: str = "") -> dict:
    email = email.strip().lower()
    # Counted per computer, so a stranger's wrong guesses cannot lock the real owner out.
    key, everyone = f"login:{email}:{ip}", "login:" + ip
    throttle(key, 5, 300)
    throttle(everyone, 30, 300)
    user = db.users.find_one({"_id": email})
    ok = check_pw(password, user["pw"] if user else _DUMMY)
    if not (user and ok):
        tries.add(key)
        tries.add(everyone)
        raise HTTPException(401, "Wrong email or password.")
    if not user["active"]:
        raise HTTPException(403, "An admin still has to approve your account." if user.get("waiting") else "Your access has been turned off. Ask your admin.")
    tries.clear(key)
    db.log(email, "Signed in")
    return start_session(db, user)


def set_password(db, email: str, password: str, must_change=False):
    """Changing a password signs the account out everywhere."""
    db.users.update_one({"_id": email}, {"$set": {"pw": hash_pw(password), "must_change": must_change, "asked_reset": False}})
    db.resets.delete_one({"_id": email})
    db.sessions.delete_many({"email": email})


def allow_forgot(email: str, ip: str):
    for key, limit in ((f"forgot:{email}:{ip}", 3), ("forgot:" + ip, 10)):
        throttle(key, limit, 900)
        tries.add(key)


def forgot(db, email: str) -> dict | None:
    """Runs after the reply is sent, so neither the words nor the timing tell whether an account exists."""
    user = db.users.find_one({"_id": email, "active": True})
    if not user:
        return None
    if not mail.READY:
        db.users.update_one({"_id": email}, {"$set": {"asked_reset": True}})
        db.log(email, "Asked an admin for a new password")
        return user
    code = f"{secrets.randbelow(10**8):08}"
    db.resets.replace_one({"_id": email}, {"code": hash_pw(code), "tries": 0, "expires": utcnow() + CODE_LIFE}, upsert=True)
    try:
        mail.send(email, "Your CyberSentinel code", f"Hello {user['name']},\n\nYour code to choose a new password is: {code}\n\n"
                  "It works once, for 15 minutes. Never share it with anyone.\nIf you did not ask for this, ignore this email. Your password stays the same.\n")
        db.log(email, "Was emailed a password reset code")
    except Exception as e:  # the reason may contain account details, so only its kind is kept
        db.resets.delete_one({"_id": email})
        db.log(email, f"Password reset email could not be sent ({type(e).__name__})")
        print(f"Password reset email could not be sent: {type(e).__name__}. Check the SMTP settings in .env.")
    return None


def reset_with_code(db, email: str, code: str, new: str, ip: str) -> dict:
    key = "reset:" + ip
    throttle(key, 20, 900)
    tries.add(key)
    # Each try is counted before the code is compared, so many at once cannot get extra guesses.
    row = db.resets.find_one_and_update({"_id": email, "tries": {"$lt": CODE_TRIES}, "expires": {"$gt": utcnow()}}, {"$inc": {"tries": 1}})
    ok = check_pw(re.sub(r"\D", "", code), row["code"] if row else _DUMMY)
    user = db.users.find_one({"_id": email, "active": True})
    if not (row and ok and user and db.resets.delete_one({"_id": email, "code": row["code"]}).deleted_count):
        raise HTTPException(400, "That code is wrong or too old. Check it, or ask for a new one.")
    set_password(db, email, new)
    db.log(email, "Chose a new password with an emailed code")
    return start_session(db, db.users.find_one({"_id": email}))


def change_password(db, email: str, current: str, new: str) -> dict:
    key = "change:" + email
    throttle(key, 5, 300)
    if not check_pw(current, db.users.find_one({"_id": email})["pw"]):
        tries.add(key)
        raise HTTPException(400, "Your current password is not right.")
    if current == new:
        raise HTTPException(400, "Choose a password you have not just used.")
    set_password(db, email, new)
    db.log(email, "Changed their password")
    return start_session(db, db.users.find_one({"_id": email}))


def user_for(db, token: str | None) -> dict | None:
    session = token and db.sessions.find_one({"_id": hash_token(token), "expires": {"$gt": utcnow()}})
    user = session and db.users.find_one({"_id": session["email"], "active": True})
    return public(user) if user else None


def signed_in(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    user = user_for(request.app.state.db, cred and cred.credentials)
    if not user:
        raise HTTPException(401, "Please sign in.")
    return user


def current_user(user: dict = Depends(signed_in)) -> dict:
    if user["must_change"]:
        raise HTTPException(403, "Choose a new password first.")
    return user


def admin_only(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Only admins can do this.")
    return user
