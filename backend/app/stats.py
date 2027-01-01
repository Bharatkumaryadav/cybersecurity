"""Numbers behind the dashboard."""
import time
from collections import Counter, defaultdict

from .config import LEARN_ROWS, SEVERITIES, THREATS

DAY = 86400
ACTIVE = ["Open", "Investigating"]
LIST_FIELDS = {"reasons": 0, "note": 0}


def today(db) -> list[dict]:
    return list(db.alerts.find(db.visible(created={"$gt": time.time() - DAY}), LIST_FIELDS))


def hourly(alerts) -> list[int]:
    now, hours = time.time(), [0] * 24
    for a in alerts:
        hours[23 - min(23, max(0, int((now - a["created"]) / 3600)))] += 1
    return hours


def suspicious_ips(db, pipeline, limit=100) -> list[dict]:
    """Reputation 0-100: worst alert, plus extra for repeat activity and varied techniques."""
    groups = defaultdict(list)
    for a in db.alerts.find(db.visible(remote_ip={"$ne": ""}, status={"$ne": "False Positive"}), LIST_FIELDS,
                            sort=[("last_seen", -1)], limit=5000):
        groups[a["remote_ip"]].append(a)
    rows = []
    for ip, al in groups.items():
        kinds = sorted({a["threat"] for a in al})
        rows.append({"ip": ip, "alerts": len(al), "events": sum(a["count"] for a in al), "threats": kinds,
                     "risk": min(100, round(max(a["score"] for a in al) * 0.8 + 4 * (len(kinds) - 1) + min(12, 2 * len(al)))),
                     "last_seen": al[0]["last_seen"], "city": al[0]["city"], "process": al[0].get("process", ""),
                     "assets": sorted({a["asset"] for a in al}), "blocked": ip in pipeline.blocked})
    return sorted(rows, key=lambda r: (-r["risk"], -r["last_seen"]))[:limit]


def learning(pipeline) -> dict:
    return {"learned": pipeline.detector.learned, "rows": pipeline.real_rows, "needed": LEARN_ROWS}


def overview(db, pipeline) -> dict:
    alerts = today(db)
    active = [a for a in alerts if a["status"] in ACTIVE]
    severe = Counter(a["severity"] for a in active)
    risky = [i for i in suspicious_ips(db, pipeline) if not i["blocked"] and i["risk"] >= 85]
    penalty = {"critical": min(350, 25 * severe["Critical"]), "high": min(200, 8 * severe["High"]),
               "ips": min(150, 8 * len(risky))}
    actions = []
    for level in ("Critical", "High"):
        if severe[level]:
            actions.append({"text": f"Handle active {level.lower()} alerts: {severe[level]}", "gain": penalty[level.lower()],
                            "to": f"/alerts?severity={level}&status=Active"})
    if risky:
        actions.append({"text": f"Review high-risk addresses: {len(risky)}", "gain": penalty["ips"], "to": "/ips"})
    score = 1000 - sum(penalty.values())
    counts = Counter(a["severity"] for a in alerts)
    places = defaultdict(list)
    for a in alerts:
        if a["lat"] is not None:
            places[a["city"]].append(a)
    return {
        "counts": {s: counts[s] for s in SEVERITIES}, "total": len(alerts), "active": len(active), "hourly": hourly(alerts),
        "events": sum(a["count"] for a in alerts), "blocked_ips": len(pipeline.blocked),
        "score": {"value": score, "label": "Strong" if score >= 800 else "Fair" if score >= 600 else "At risk"},
        "actions": actions, "ticks": list(pipeline.ticks), "simulate": db.settings()["simulate"], "learning": learning(pipeline),
        "origins": sorted(({"city": c, "lat": al[0]["lat"], "lon": al[0]["lon"], "n": len(al), "score": max(a["score"] for a in al)}
                           for c, al in places.items()), key=lambda o: -o["n"]),
        "recent": [{"id": a.pop("_id"), **a} for a in db.alerts.find(db.visible(), LIST_FIELDS, sort=[("last_seen", -1)], limit=8)],
    }


def patterns(db) -> dict:
    alerts = today(db)
    kinds = []
    for t, info in THREATS.items():
        mine = [a for a in alerts if a["threat"] == t]
        kinds.append({"threat": t, "mitre": info["mitre"], "tactic": info["tactic"], "what": info["what"],
                      "alerts": len(mine), "events": sum(a["count"] for a in mine), "hourly": hourly(mine)})
    cells = Counter((a["threat"], a["asset"]) for a in alerts)
    paths = Counter((a["city"] or a["remote_ip"] or "Email", a["threat"], a["asset"]) for a in alerts)
    return {
        "kinds": sorted(kinds, key=lambda k: -k["alerts"]), "assets": sorted({a["asset"] for a in alerts})[:12],
        "matrix": [{"threat": t, "asset": a, "n": n} for (t, a), n in cells.items()],
        "paths": [{"source": s, "threat": t, "asset": a, "n": n} for (s, t, a), n in paths.most_common(10)],
    }
