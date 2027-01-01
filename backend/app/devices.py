"""Computers that report here: this one, plus any running the agent."""
import hashlib
import platform
import secrets
import socket
import ssl
import subprocess
import sys
import time

from fastapi import HTTPException
from pymongo.errors import DuplicateKeyError

from .auth import hash_token
from .config import AGENT_FILE, CLOUD, DATA_DIR, LAN, LAN_PORT, SHARE, SHARE_PORT

sys.path.insert(0, str(AGENT_FILE.parent))
import cybersentinel_agent as agent  # noqa: E402

ONLINE_SECONDS = 150
COMPUTER = "Computer"


def this_computer(db) -> dict:
    """The server's own computer is always watched, no key needed. Its real name is never stored,
    because that often contains the owner's name."""
    name = COMPUTER if not db.devices.find_one({"name": COMPUTER, "kind": "agent"}) else "Main computer"
    for old in list(db.devices.find({"kind": "local", "name": {"$ne": name}})):
        rename(db, old["name"], name)
        db.devices.delete_one({"_id": old["_id"]})
    d = db.devices.find_one({"kind": "local", "name": name})
    if not d:
        d = {"_id": db.next_id("devices"), "name": name, "kind": "local", "platform": platform.system(),
             "created": time.time(), "last_seen": 0, "key": None}
        db.devices.insert_one(d)
    return d


def rename(db, old: str, new: str):
    """Replaces a computer's name in everything already saved."""
    def clean(v):
        if isinstance(v, str):
            return v.replace(old, new)
        if isinstance(v, list):
            return [clean(x) for x in v]
        return {k: clean(x) for k, x in v.items()} if isinstance(v, dict) else v

    db.alerts.update_many({"asset": old}, {"$set": {"asset": new}})
    for store in (db.alerts, db.reports, db.audit):
        for doc in store.find():
            changed = {k: n for k, v in doc.items() if k != "_id" and (n := clean(v)) != v}
            if changed:
                store.update_one({"_id": doc["_id"]}, {"$set": changed})


def add(db, name: str) -> dict:
    key = "csd_" + secrets.token_urlsafe(32)
    try:
        db.devices.insert_one({"_id": db.next_id("devices"), "name": name.strip(), "kind": "agent", "platform": "",
                               "created": time.time(), "last_seen": 0, "key": hash_token(key)})
    except DuplicateKeyError:
        raise HTTPException(409, "A computer with that name already exists.")
    return {"name": name.strip(), "key": key}


def by_key(db, key: str | None) -> dict | None:
    return key and db.devices.find_one({"key": hash_token(key), "kind": "agent"})


def listing(db) -> list[dict]:
    now = time.time()
    return [{"id": d["_id"], "name": d["name"], "kind": d["kind"], "platform": d["platform"], "last_seen": d["last_seen"], "ip": d.get("ip", ""),
             "online": now - d["last_seen"] < ONLINE_SECONDS} for d in db.devices.find().sort("_id", 1)]


def seen(db, device, system=None, ip=None):
    known = {k: v for k, v in (("platform", system), ("ip", ip)) if v}
    db.devices.update_one({"_id": device["_id"]}, {"$set": {"last_seen": time.time(), **known}})


# ---------- the separate, encrypted port other computers use ----------
def certificate() -> tuple[str, str]:
    cert, key = DATA_DIR / "device-cert.pem", DATA_DIR / "device-key.pem"
    if not (cert.exists() and key.exists()):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825", "-subj", "/CN=cybersentinel",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        key.chmod(0o600)
    return str(cert), str(key)


def lan_address() -> str:
    """This computer's address on the local network. Nothing is sent: UDP connect only picks a route."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def connection_info(host: str = "") -> dict:
    if CLOUD:
        return {"enabled": True, "cloud": True, "share": f"https://{host}", "url": f"https://{host}", "fingerprint": None}
    share = f"https://{lan_address()}:{SHARE_PORT}" if SHARE else None
    if not LAN:
        return {"enabled": False, "share": share}
    der = ssl.PEM_cert_to_DER_cert(open(certificate()[0]).read())
    return {"enabled": True, "share": share, "url": f"https://{lan_address()}:{LAN_PORT}", "fingerprint": hashlib.sha256(der).hexdigest()}
