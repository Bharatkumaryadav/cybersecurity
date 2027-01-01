"""Incident and summary reports, stored as structured sections."""
import time

from .config import THREATS
from .db import out


def stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def num(v):
    return f"{v:,.0f}" if abs(v) >= 100 else f"{v:,.2f}".rstrip("0").rstrip(".")


def _save(db, title, kind, author, severity, alert_id, simulated, body) -> dict:
    doc = {"_id": db.next_id("reports"), "created": time.time(), "title": title, "kind": kind, "author": author,
           "severity": severity, "alert_id": alert_id, "simulated": simulated, "body": body}
    db.reports.insert_one(doc)
    return out(doc)


def get(db, rid) -> dict | None:
    return out(db.reports.find_one(db.visible(_id=rid)))


def summary_line(a) -> str:
    where = f" ({a['city']}, simulated)" if a["city"] else ""
    return (f"{a['threat']} involving {a['asset']} and {a['remote_ip'] or 'an email message'}{where}. "
            f"{a['count']} matching event(s), {a['confidence']:.0%} confidence, "
            f"rated {a['severity']} with a risk score of {a['score']}/100.")


def direction(a) -> str:
    return "-" if not a["remote_ip"] else f"{'Incoming' if a['inbound'] else 'Outgoing'}, port {a['port']}"


def incident(db, a, author) -> dict:
    t = THREATS[a["threat"]]
    body = [
        {"heading": "Summary", "text": summary_line(a) + " " + t["what"]},
        {"heading": "Details", "rows": [
            ["Alert", f"#{a['id']}"], ["Remote address", a["remote_ip"] or "-"],
            ["Direction", direction(a)], ["App", a["process"] or "-"], ["Computer", a["asset"]],
            ["MITRE ATT&CK", f"{t['mitre']} ({t['tactic']})"],
            ["First seen", stamp(a["created"])], ["Last seen", stamp(a["last_seen"])], ["Status", a["status"]],
            ["Assigned to", a["assignee"] or "Nobody yet"], ["Data source", "Demo" if a["simulated"] else "Real"]]},
        {"heading": "Evidence", "items": [
            f"{r['label']}: {num(r['value'])} (normal is about {num(r['normal'])})" if r.get("value") is not None
            else r["label"] for r in a["reasons"]] or ["No single measurement stood out."]},
        {"heading": "Recommended response", "items": t["steps"]},
    ]
    if a["note"]:
        body.append({"heading": "Analyst notes", "text": a["note"]})
    return _save(db, f"{a['threat']} on {a['asset']}", "Incident", author, a["severity"], a["id"], a["simulated"], body)


def daily(db, pipeline, author) -> dict:
    from .stats import overview, patterns, suspicious_ips
    o, p = overview(db, pipeline), patterns(db)
    body = [
        {"heading": "Summary", "text": f"{o['total']} alerts in the last 24 hours, {o['active']} still active. "
                                       f"Security score {o['score']['value']}/1000 ({o['score']['label']})."},
        {"heading": "Alerts by severity", "rows": [[k, str(v)] for k, v in o["counts"].items()]},
        {"heading": "Attack types", "rows": [[k["threat"], f"{k['alerts']} alerts, {k['events']} events"]
                                             for k in p["kinds"] if k["alerts"]]},
        {"heading": "Highest-risk addresses", "items": [
            f"{i['ip']}: risk {i['risk']}, {', '.join(i['threats'])}{' (blocked)' if i['blocked'] else ''}"
            for i in suspicious_ips(db, pipeline, 5)] or ["None."]},
        {"heading": "Next actions", "items": [a["text"] for a in o["actions"]] or ["Nothing outstanding."]},
    ]
    return _save(db, "24-hour security summary", "Summary", author, None, None, o["simulate"], body)


def markdown(r) -> str:
    lines = [f"# {r['title']}", "", f"{r['kind']} report #{r['id']} | {stamp(r['created'])} | {r['author']}", ""]
    for s in r["body"]:
        lines += [f"## {s['heading']}", ""]
        if "text" in s:
            lines.append(s["text"])
        if "rows" in s:
            lines += ["| Field | Value |", "| --- | --- |"] + [f"| {a} | {b} |" for a, b in s["rows"]]
        if "items" in s:
            lines += [f"- {i}" for i in s["items"]]
        lines.append("")
    return "\n".join(lines)
