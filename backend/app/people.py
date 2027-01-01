"""Who has the dashboard open right now, and on which computer."""
import re
import time
from ipaddress import ip_address

from . import devices
from .config import CLOUD

SYSTEMS = [("iPhone", r"iPhone"), ("iPad", r"iPad"), ("Android phone", r"Android.*Mobile"), ("Android tablet", r"Android"),
           ("Windows", r"Windows"), ("macOS", r"Macintosh|Mac OS"), ("ChromeOS", r"CrOS"), ("Linux", r"Linux|X11")]
HANDHELD = {"iPhone", "iPad", "Android phone", "Android tablet"}


def system_of(agent: str) -> str:
    """The browser only says what kind of system it is on, never the computer's own name."""
    return next((name for name, p in SYSTEMS if re.search(p, agent)), "")


def where(conn) -> str:
    """The other computer's address, or "" for the one CyberSentinel runs on."""
    if CLOUD:  # everyone is somewhere else. Vercel sets this header itself, so it cannot be faked
        return conn.headers.get("x-real-ip") or conn.headers.get("x-forwarded-for", "").split(",")[0].strip() or "unknown"
    client = conn.client
    try:
        ip = ip_address(client.host)
    except (AttributeError, ValueError):
        return ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return "" if ip.is_loopback or str(ip) == devices.lan_address() else str(ip)


def visitor(user, ws) -> dict:
    return {"email": user["email"], "name": user["name"], "ip": where(ws), "system": system_of(ws.headers.get("user-agent", "")), "since": time.time()}


def computers(known: list[dict], visitors: list[dict], me: tuple[str, str]) -> list[dict]:
    """Watched computers plus the ones that only have the dashboard open, with who is using each."""
    rows = [{**d, "people": []} for d in known]
    # In the cloud a whole household shares one address, so it cannot tell computers apart.
    spot = (lambda v: (v["email"], v["ip"], v["system"])) if CLOUD else (lambda v: v["ip"])
    spots = {} if CLOUD else {d["ip"]: d for d in rows if d["kind"] == "agent" and d["ip"]} | {"": d for d in rows if d["kind"] == "local" and d["online"]}
    names = {d["name"] for d in rows}
    for v in sorted(visitors, key=lambda v: v["since"]):
        row = spots.get(spot(v))
        if not row:
            title = base = f"{v['name']}'s {v['system'] if v['system'] in HANDHELD else 'computer'}"
            n = 1
            while title in names:
                title = f"{base} {(n := n + 1)}"
            names.add(title)
            row = spots[spot(v)] = {"id": f"visitor:{title}", "name": title, "kind": "visitor", "platform": v["system"], "last_seen": time.time(),
                                    "online": True, "ip": v["ip"], "people": []}
            rows.append(row)
        if all(p["email"] != v["email"] for p in row["people"]):
            row["people"].append({"email": v["email"], "name": v["name"], "you": (v["email"], v["ip"]) == me})
    for row in rows:
        if CLOUD:  # home internet addresses are nobody else's business
            row["ip"] = ""
        row["people"] = [{"name": p["name"], "you": p["you"]} for p in row["people"]]
    return rows
