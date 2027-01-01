"""MongoDB storage. The address comes from MONGODB_URI in .env."""
import os
import re
import ssl
import time
from datetime import datetime, timedelta, timezone

import certifi
from pymongo import ASCENDING, DESCENDING, MongoClient, ReturnDocument
from pymongo.errors import ConfigurationError, InvalidURI, OperationFailure, PyMongoError

from .config import CLOUD, DEFAULT_THRESHOLD, MONGODB_DB, MONGODB_URI

DEFAULTS = {"threshold": DEFAULT_THRESHOLD, "simulate": False, "auto_report": True}


def utcnow():
    return datetime.now(timezone.utc)


PLACE = "in Vercel under Settings > Environment Variables, then redeploy" if CLOUD else "in the .env file in the project folder"


def advice(e: Exception) -> str:
    """What to do about a failed connection, without repeating the address."""
    if isinstance(e, (InvalidURI, ConfigurationError)):
        return f"The address is not written correctly, or its cluster does not exist. Copy it again {PLACE}."
    if isinstance(e, OperationFailure):
        return f"The database refused the username or password. Check MONGODB_URI {PLACE}."
    return ("The database did not answer. In Atlas, open Network Access and allow " + ("0.0.0.0/0." if CLOUD else "your IP address.")
            + " Also check that the cluster is not paused.")


def connect():
    if not MONGODB_URI:
        raise SystemExit(f"\nNo database yet: set MONGODB_URI {PLACE}.\n")
    if re.search(r"://[^@]*[<>]", MONGODB_URI):
        raise SystemExit("\nMONGODB_URI still has <db_password> in it. Replace it, including the < and >, "
                         "with the password of your Atlas database user.\n")
    if not ssl.create_default_context().cert_store_stats()["x509_ca"]:
        # Python from python.org starts without any trusted certificates, so Atlas could not be verified.
        os.environ.setdefault("SSL_CERT_FILE", certifi.where())
    try:
        client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=10000, appname="CyberSentinel", tz_aware=True)
        client.admin.command("ping")
        return client[MONGODB_DB]
    except PyMongoError as e:
        # The error text can repeat the address, so name the kind of problem and not the details.
        raise SystemExit(f"\nCould not connect to MongoDB ({type(e).__name__}). {advice(e)}\n") from None


class DB:
    def __init__(self, database=None):
        self.m = database if database is not None else connect()
        for name in ("users", "sessions", "alerts", "blocklist", "reports", "audit", "devices",
                     "peers", "flows", "counters", "scans", "resets"):
            setattr(self, name, self.m[name])
        self.sessions.create_index("expires", expireAfterSeconds=0)
        self.resets.create_index("expires", expireAfterSeconds=0)
        self.flows.create_index("at", expireAfterSeconds=int(timedelta(days=7).total_seconds()))
        self.alerts.create_index([("last_seen", DESCENDING)])
        self.alerts.create_index([("remote_ip", ASCENDING), ("threat", ASCENDING), ("last_seen", DESCENDING)])
        self.reports.create_index("alert_id")
        self.devices.create_index("name", unique=True)
        self.reload_settings()

    def settings_rows(self):
        return [d for d in self.m["settings"].find() if d["_id"] in DEFAULTS]

    def reload_settings(self):
        self._settings = DEFAULTS | {d["_id"]: d["value"] for d in self.settings_rows()}

    def settings(self) -> dict:
        return dict(self._settings)

    def set_setting(self, key, value):
        self.m["settings"].replace_one({"_id": key}, {"value": value}, upsert=True)
        self._settings[key] = value

    def next_id(self, name) -> int:
        return self.counters.find_one_and_update({"_id": name}, {"$inc": {"n": 1}}, upsert=True,
                                                 return_document=ReturnDocument.AFTER)["n"]

    def log(self, who, action):
        self.audit.insert_one({"at": time.time(), "who": who, "action": action})

    def visible(self, **query) -> dict:
        """Demo records only show while demo attacks are switched on."""
        return query if self._settings["simulate"] else {**query, "simulated": False}

    def alert(self, alert_id) -> dict | None:
        return out(self.alerts.find_one(self.visible(_id=alert_id)))


def out(doc):
    """Mongo's _id becomes a plain id for the browser."""
    if doc:
        doc["id"] = doc.pop("_id")
    return doc
