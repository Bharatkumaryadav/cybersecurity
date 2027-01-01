"""Explains alerts from the app's own data. No outside AI service is used."""
from .config import THREATS
from .reports import num, summary_line
from .stats import overview, suspicious_ips


def _explain(a) -> str:
    t = THREATS[a["threat"]]
    lines = [summary_line(a), "", t["what"], "", "Why it was flagged:"]
    for r in a["reasons"]:
        lines.append(f"- {r['label']}: {num(r['value'])}, normally about {num(r['normal'])}"
                     if r.get("value") is not None else f"- {r['label']}")
    return "\n".join(lines + ["", "What to do:"] + [f"- {s}" for s in t["steps"]])


def local_answer(db, pipeline, question: str, alert: dict | None) -> str:
    q = question.lower()
    for name, t in THREATS.items():
        if name.lower() in q and not alert:
            return "\n".join([f"{name} ({t['mitre']}): {t['what']}", "", "Typical response:"] + [f"- {s}" for s in t["steps"]])
    if alert:
        if any(w in q for w in ("should i do", "next", "respond", "fix", "stop", "block")):
            return "\n".join([f"For this {alert['threat']} alert on {alert['asset']}:"]
                             + [f"- {s}" for s in THREATS[alert["threat"]]["steps"]])
        if any(w in q for w in ("false positive", "real", "sure", "confiden")):
            return (f"The detector is {alert['confidence']:.0%} confident, based on {alert['count']} event(s). "
                    "Check whether the activity matches planned work such as a backup or an approved scan. "
                    "If it does, set the status to False Positive.")
        return _explain(alert)
    if any(w in q for w in (" ip", "address", "attacker", "source")):
        top = suspicious_ips(db, pipeline, 5)
        return "\n".join(["Highest-risk addresses right now:" if top else "No suspicious addresses so far."] + [
            f"- {i['ip']}: risk {i['risk']}/100, {', '.join(i['threats'])}{' (blocked)' if i['blocked'] else ''}" for i in top])
    o = overview(db, pipeline)
    if any(w in q for w in ("summar", "status", "today", "happening", "score", "improve", "priorit", "first", "urgent")):
        return "\n".join([f"{o['total']} alerts in the last 24 hours, {o['active']} still active "
                          f"({o['counts']['Critical']} were critical). Security score: {o['score']['value']}/1000.", "",
                          "Best next steps:"] + ([f"- {a['text']}" for a in o["actions"]] or ["- Nothing outstanding."]))
    return ("I can explain an alert, summarise the last 24 hours, list risky addresses, or describe an attack type "
            "such as \"What is a C2 Beacon?\". Open an alert and choose Explain for a detailed answer.")


def ask(db, pipeline, question: str, alert: dict | None) -> dict:
    return {"answer": local_answer(db, pipeline, question, alert)}
