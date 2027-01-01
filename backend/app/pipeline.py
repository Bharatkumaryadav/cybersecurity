"""Flow in -> classify -> group into an alert -> score severity -> auto report."""
import threading
import time
from collections import deque

import numpy as np
from pymongo.errors import BulkWriteError

from . import reports
from .config import CLOUD, LEARN_ROWS, LOGIN_PORTS, severity
from .db import out, utcnow
from .ml.features import FEATURES
from .ml.train import train
from .simulator import LOCATION

GROUP_SECONDS = 600   # repeats within 10 minutes join the same alert
KEEP_DEMO_ALERTS = 2000
RELEARN_SECONDS = 72000 if CLOUD else 86400  # the cloud's daily job can run up to an hour early
BLOCKLISTED = "Blocklisted"


class Pipeline:
    def __init__(self, db, detector):
        self.db, self.detector = db, detector
        self.lock, self.learning = threading.Lock(), threading.Lock()
        self.flows, self.ticks = deque(maxlen=1500), deque(maxlen=300)
        self.blocked = {d["_id"] for d in db.blocklist.find({}, {"_id": 1})}
        self.first_seen = {d["_id"]: d["at"] for d in db.peers.find()}
        self.real_rows = db.flows.count_documents({})
        self.on_learned = None  # cloud mode stores the model so other copies can use it

    def process(self, flows: list[dict]) -> dict:
        """Classify a batch and return what happened, ready to be sent to browsers."""
        with self.lock:
            started, now = time.perf_counter(), time.time()
            settings, results, alerts, keep = self.db.settings(), [], {}, []
            self._complete([f for f in flows if not f.get("simulated")], now)
            for simulated in (False, True):
                batch = [f for f in flows if bool(f.get("simulated")) == simulated]
                if not batch:
                    continue
                X = np.array([[f[c] for c in FEATURES] for f in batch], dtype=float)
                for f, x, (label, conf) in zip(batch, X, self.detector.classify(X, settings["threshold"], simulated)):
                    alert = None
                    if f["remote_ip"] in self.blocked:
                        label, conf = BLOCKLISTED, 1.0
                    elif label != "Benign":
                        alert = self._raise(f, x, label, conf, now, settings)
                        alerts[alert["id"]] = alert
                    if not simulated:
                        keep.append({"at": utcnow(), "x": x.tolist(), "label": label, "alert": alert and alert["id"]})
                    results.append({
                        "ts": now, "asset": f["asset"], "remote_ip": f["remote_ip"], "port": f["port"],
                        "inbound": f["inbound"], "process": f["process"], "verdict": label, "confidence": round(conf, 3),
                        "bytes": None if f.get("unmeasured") else int(f["bytes_out"] + f["bytes_in"]), "simulated": simulated})
            if keep:
                self.db.flows.insert_many(keep)
                self.real_rows += len(keep)
            tick = {"ts": now, "flows": len(flows), "threats": sum(r["verdict"] not in ("Benign", BLOCKLISTED) for r in results),
                    "blocked": sum(r["verdict"] == BLOCKLISTED for r in results),
                    "ms": round((time.perf_counter() - started) * 1000, 1)}
            if flows:
                self.flows.extend(results)
                self.ticks.append(tick)
            return {"type": "flows", "tick": tick, "flows": results, "alerts": list(alerts.values())}

    def _complete(self, flows, now):
        """Real flows: add what only the server knows, and fill in what could not be measured."""
        new = {f["remote_ip"] for f in flows} - self.first_seen.keys()
        if new and CLOUD:  # another copy may have met them already
            self.first_seen |= {d["_id"]: d["at"] for d in self.db.peers.find({"_id": {"$in": list(new)}})}
            new -= self.first_seen.keys()
        if new:
            try:
                self.db.peers.insert_many([{"_id": ip, "at": now} for ip in new], ordered=False)
            except BulkWriteError:  # met by another copy a moment ago
                pass
            self.first_seen |= dict.fromkeys(new, now)
        for f in flows:
            f["peer_age"] = (now - self.first_seen[f["remote_ip"]]) / 86400
            f["login_port"] = float(f["port"] in LOGIN_PORTS)
            f["unmeasured"] = f["bytes_in"] is None or f["bytes_out"] is None
            for name in ("bytes_in", "bytes_out"):
                if f[name] is None:
                    f[name] = float(self.detector.baseline[FEATURES.index(name)])

    def _raise(self, f, x, label, conf, now, settings) -> dict:
        alerts, simulated = self.db.alerts, bool(f.get("simulated"))
        old = alerts.find_one({"remote_ip": f["remote_ip"], "threat": label, "asset": f["asset"], "simulated": simulated,
                               "last_seen": {"$gt": now - GROUP_SECONDS}, "status": {"$in": ["Open", "Investigating"]}},
                              sort=[("_id", -1)])
        count = old["count"] + 1 if old else 1
        conf = max(conf, old["confidence"]) if old else conf
        score, sev = severity(label, conf, f["criticality"], count)
        update = {"last_seen": now, "count": count, "confidence": conf, "score": score, "severity": sev}
        if old:
            alerts.update_one({"_id": old["_id"]}, {"$set": update})
            alert = out(old | update)
        else:
            city, lat, lon = LOCATION[f["remote_ip"]] if simulated else (None, None, None)
            alert = {"_id": self.db.next_id("alerts"), "created": now, **update, "remote_ip": f["remote_ip"],
                     "port": f["port"], "inbound": f["inbound"], "process": f["process"], "asset": f["asset"],
                     "threat": label, "status": "Open", "assignee": None, "note": "", "city": city, "lat": lat, "lon": lon,
                     "reasons": self.detector.explain(x, label, simulated), "simulated": simulated}
            alerts.insert_one(alert)
            alert = out(alert)
            if simulated and alert["id"] % 200 == 0:
                alerts.delete_many({"simulated": True, "_id": {"$lte": alert["id"] - KEEP_DEMO_ALERTS}})
        if sev == "Critical" and settings["auto_report"] and not self.db.reports.find_one({"alert_id": alert["id"]}, {"_id": 1}):
            reports.incident(self.db, alert, "Auto-generated")
        return alert

    # ---------- learning what is normal here ----------
    def learn_due(self) -> bool:
        m = self.detector.metrics
        return self.real_rows >= LEARN_ROWS and (not self.detector.learned or time.time() - m["trained_at"] > RELEARN_SECONDS)

    def learn(self) -> bool:
        """Retrain with recent real traffic as examples of normal. Flows behind an alert are left
        out unless an analyst marked that alert as a false positive."""
        if not self.learning.acquire(blocking=False):
            return False
        try:
            rows = list(self.db.flows.find({"label": {"$ne": BLOCKLISTED}}, {"x": 1, "alert": 1}, sort=[("at", -1)], limit=10000))
            ids = list({r["alert"] for r in rows if r["alert"]})
            cleared = {a["_id"] for a in self.db.alerts.find({"_id": {"$in": ids}, "status": "False Positive"}, {"_id": 1})}
            X = np.array([r["x"] for r in reversed(rows) if (not r["alert"] or r["alert"] in cleared) and len(r["x"]) == len(FEATURES)])
            if len(X) < 200:
                return False
            bundle = train(real=X)
            self.detector.use(bundle)
            if self.on_learned:
                self.on_learned(bundle)
            return True
        finally:
            self.learning.release()

    def block(self, ip, who):
        self.db.blocklist.replace_one({"_id": ip}, {"by": who, "at": time.time()}, upsert=True)
        self.blocked.add(ip)

    def unblock(self, ip):
        self.db.blocklist.delete_one({"_id": ip})
        self.blocked.discard(ip)
