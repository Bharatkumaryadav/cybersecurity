"""Cloud mode (Vercel). Several short-lived copies of the app run at once, so what one computer
keeps in memory is shared through the database instead: live messages, who is online, login
limits and the learned model."""
import asyncio
import hashlib
import hmac
import io
import json
import threading
import time
import uuid
from datetime import timedelta

import joblib
import sklearn
from pymongo import ASCENDING
from pymongo.errors import DuplicateKeyError, PyMongoError

from .config import CRON_SECRET
from .db import utcnow
from .ml.features import FEATURES
from .simulator import Simulator

LOOK = 2           # seconds between checks for messages from other copies
OVERLAP = 10       # look back a little further, in case a message was saved late
HISTORY = 300      # a fresh copy starts with the last five minutes
ONLINE = 30        # someone counts as connected this long after their last sign of life
MAX_MODEL = 15_000_000  # MongoDB stores at most 16 MB in one record


class SharedTries:
    """Login limits that hold across every copy."""
    def __init__(self, db):
        self.t = db.m["tries"]
        self.t.create_index("at", expireAfterSeconds=3600)
        self.t.create_index([("key", ASCENDING), ("at", ASCENDING)])

    def count(self, key, seconds):
        return self.t.count_documents({"key": key, "at": {"$gt": utcnow() - timedelta(seconds=seconds)}})

    def add(self, key):
        self.t.insert_one({"key": key, "at": utcnow()})

    def clear(self, key):
        self.t.delete_many({"key": key})


class Cloud:
    def __init__(self, db, pipe, sockets):
        self.db, self.pipe, self.sockets = db, pipe, sockets
        self.events, self.presence, self.models = db.m["events"], db.m["presence"], db.m["models"]
        self.events.create_index("at", expireAfterSeconds=600)
        self.presence.create_index("at", expireAfterSeconds=120)
        self.me, self.lock = uuid.uuid4().hex, threading.Lock()
        self.done, self.outbox = {}, []
        self.looked, self.counted, self.beat = 0.0, 0.0, 0.0
        self.since = utcnow() - timedelta(seconds=HISTORY)
        self.sim = Simulator()
        self.load_model()
        pipe.on_learned = self.save_model
        self.pull()

    # ---------- messages between copies ----------
    def publish(self, msg):
        self.events.insert_one({"_id": uuid.uuid4().hex, "at": utcnow(), "by": self.me, "msg": json.dumps(msg)})

    def pull(self, force=False):
        """Catch up with what the other copies did. Cheap enough to run before every request."""
        with self.lock:
            now = time.monotonic()
            if not force and self.looked and now - self.looked < LOOK:
                return
            started = utcnow()
            for e in self.events.find({"at": {"$gt": self.since}}).sort("at", 1):
                if e["_id"] in self.done:
                    continue
                self.done[e["_id"]] = time.monotonic()
                msg = json.loads(e["msg"])
                if msg["type"] == "flows" and e["by"] != self.me and msg["flows"]:
                    self.pipe.flows.extend(msg["flows"])
                    self.pipe.ticks.append(msg["tick"])
                if self.sockets:
                    self.outbox.append(msg)
            self.since = started - timedelta(seconds=OVERLAP)
            self.done = {k: t for k, t in self.done.items() if now - t < HISTORY + 60}
            self.db.reload_settings()
            self.pipe.blocked = {d["_id"] for d in self.db.blocklist.find({}, {"_id": 1})}
            if not self.counted or now - self.counted > 30:
                self.pipe.real_rows = self.db.flows.count_documents({})
                self.load_model()
                self.counted = now
            self.looked = now

    async def run(self, deliver, close):
        """Passes messages on to the browsers connected to this copy."""
        while True:
            await asyncio.sleep(LOOK)
            if not self.sockets:
                continue
            try:
                await asyncio.to_thread(self.work)
                todo, self.outbox = self.outbox, []
                for msg in todo:
                    await (close(msg["email"]) if msg["type"] == "close" else deliver(msg))
            except Exception as e:
                print(f"Live updates paused: {type(e).__name__}")

    def work(self):
        if time.monotonic() - self.beat > ONLINE / 3:
            for who in list(self.sockets.values()):
                self.here(who)
            self.beat = time.monotonic()
        if self.db.settings()["simulate"] and self.my_turn("demo", LOOK * 0.9):
            self.publish(self.pipe.process(self.sim.tick()))
        self.pull(force=True)

    def my_turn(self, name, seconds) -> bool:
        """Only one copy at a time makes demo traffic."""
        try:
            return bool(self.db.m["turns"].find_one_and_update(
                {"_id": name, "at": {"$lt": time.time() - seconds}}, {"$set": {"at": time.time()}}, upsert=True) or True)
        except DuplicateKeyError:  # someone else took this turn
            return False

    # ---------- who is online ----------
    def here(self, who) -> bool:
        """Marks someone as connected. True if they were not already."""
        key = f"{who['email']}|{who['ip']}|{who['system']}"
        old = self.presence.find_one({"_id": key})
        since = old["since"] if old and old["at"] > utcnow() - timedelta(seconds=ONLINE) else None
        self.presence.replace_one({"_id": key}, {**who, "since": since or who["since"], "at": utcnow()}, upsert=True)
        return since is None

    def visitors(self) -> list[dict]:
        return list(self.presence.find({"at": {"$gt": utcnow() - timedelta(seconds=ONLINE)}}))

    # ---------- the learned model ----------
    def _sign(self, data: bytes) -> str:
        return hmac.new(CRON_SECRET.encode(), data, hashlib.sha256).hexdigest()

    def save_model(self, bundle):
        """Loading a model can run code, so it is signed with a secret the database never sees."""
        if not CRON_SECRET:
            return
        f = io.BytesIO()
        joblib.dump(bundle, f, compress=3)
        if len(f.getvalue()) > MAX_MODEL:
            return print("The learned model is too big to store.")
        self.models.replace_one({"_id": "detector"}, {"data": f.getvalue(), "sign": self._sign(f.getvalue()), "sklearn": sklearn.__version__,
                                                      "trained_at": bundle["metrics"]["trained_at"]}, upsert=True)

    def load_model(self):
        have = self.pipe.detector.metrics["trained_at"] if self.pipe.detector.learned else 0
        if not CRON_SECRET or not self.models.find_one({"_id": "detector", "sklearn": sklearn.__version__, "trained_at": {"$gt": have}}, {"_id": 1}):
            return
        m = self.models.find_one({"_id": "detector"})
        if not hmac.compare_digest(self._sign(m["data"]), m["sign"]):
            return print("The stored model was ignored: its signature is wrong.")
        bundle = joblib.load(io.BytesIO(m["data"]))
        if bundle.get("features") == FEATURES:
            self.pipe.detector.use(bundle)


def catch_up(cloud):
    """Before a request. If the database is away, the request itself will say so."""
    try:
        cloud.pull()
    except PyMongoError:
        pass
