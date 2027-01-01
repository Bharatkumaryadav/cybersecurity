"""HTTP + WebSocket API. Also serves the built frontend."""
import asyncio
import contextlib
import hmac
import json
import os
import re
import time
from contextlib import asynccontextmanager
from ipaddress import ip_address
from typing import Literal
from urllib.parse import urlparse

import psutil
import uvicorn
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from pymongo.errors import PyMongoError

from . import assistant, auth, devices, mail, people, reports, stats, thiscomputer
from .auth import admin_only, current_user, signed_in
from .config import AGENT_FILE, ASSETS, CLOUD, CRON_SECRET, DIST_DIR, LAN, LAN_PORT, PHISHING, SEVERITIES, SHARE, SHARE_PORT, STATUSES, THREATS, severity
from .cloud import Cloud, SharedTries, catch_up
from .code import LANGUAGES
from .code import check as check_code
from .db import DB, out
from .detector import Detector
from .phishing import PhishingDetector
from .pipeline import Pipeline
from .simulator import Simulator


async def every(seconds, job):
    """Run job forever; one failure (say, the database is briefly away) must not stop it."""
    while True:
        started = time.monotonic()
        try:
            await job()
        except Exception as e:
            print(f"{job.__name__} failed: {type(e).__name__}")
        await asyncio.sleep(max(0.1, seconds - (time.monotonic() - started)))


def background_jobs(app):
    db, pipe = app.state.db, app.state.pipeline
    watcher, me, sim = devices.agent.Aggregator(), devices.this_computer(db), Simulator()
    last = {"io": psutil.net_io_counters()}

    def look():
        conns, listening = devices.agent.snapshot()
        flows = watcher.update(conns, listening, time.time())
        devices.seen(db, me)
        return pipe.process([{**f, "asset": me["name"], "criticality": 0.6} for f in flows])

    async def watch_this_computer():
        await broadcast(app, await asyncio.to_thread(look))

    async def demo_traffic():
        if db.settings()["simulate"]:
            await broadcast(app, await asyncio.to_thread(pipe.process, sim.tick()))

    async def network_speed():
        io, was = psutil.net_io_counters(), last["io"]
        last["io"] = io
        speed = {"up": max(0, io.bytes_sent - was.bytes_sent), "down": max(0, io.bytes_recv - was.bytes_recv)}
        await broadcast(app, {"type": "speed", "host": speed})

    async def learn_normal_traffic():
        if pipe.learn_due():
            await asyncio.to_thread(pipe.learn)

    return [every(devices.agent.INTERVAL, watch_this_computer), every(1, demo_traffic), every(1, network_speed),
            every(60, learn_normal_traffic)]


async def broadcast(app, msg):
    """To every open dashboard. In the cloud that goes through the database, to reach the other copies too."""
    if app.state.cloud:
        await asyncio.to_thread(app.state.cloud.publish, msg)
    else:
        await deliver(app, msg)


async def deliver(app, msg):
    text = json.dumps(msg)
    for ws in list(app.state.sockets):
        try:
            await asyncio.wait_for(ws.send_text(text), 2)
        except Exception:
            app.state.sockets.pop(ws, None)


def tell(msg=None, close=None):
    """From a normal request: send a message to open dashboards, or close the ones of one person."""
    if app.state.cloud:
        if close:
            app.state.cloud.publish({"type": "close", "email": close})
        if msg:
            app.state.cloud.publish(msg)
        return

    async def work():
        if close:
            await disconnect(app, close)
        if msg:
            await broadcast(app, msg)
    asyncio.run_coroutine_threadsafe(work(), app.state.loop)


async def disconnect(app, email):
    for ws, who in list(app.state.sockets.items()):
        if who["email"] == email:
            with contextlib.suppress(Exception):
                await ws.close(4401)


class SideServer(uvicorn.Server):
    """A second port in the same process; the main server keeps handling Ctrl+C."""
    @contextlib.contextmanager
    def capture_signals(self):
        yield


def set_up(app):
    app.state.db = getattr(app.state, "db", None) or DB()
    app.state.pipeline = Pipeline(app.state.db, Detector())
    app.state.phishing = PhishingDetector()
    app.state.sockets, app.state.cloud = {}, None
    if CLOUD:  # nothing here to watch: computers report in with the agent
        auth.tries = SharedTries(app.state.db)
        app.state.cloud = Cloud(app.state.db, app.state.pipeline, app.state.sockets)


async def start_in_cloud(app):
    """A crash would only show Vercel's own error page, so the app starts anyway, says what is
    wrong, and tries again by itself once the problem may be solved."""
    async with app.state.starting:
        if app.state.problem is None or time.monotonic() - app.state.tried < 10:
            return
        try:
            await asyncio.to_thread(set_up, app)
            app.state.problem = None
            app.state.updates = asyncio.create_task(app.state.cloud.run(lambda m: deliver(app, m), lambda email: disconnect(app, email)))
        except (SystemExit, Exception) as e:  # only our own messages are safe to show in full
            app.state.problem = str(e).strip() if isinstance(e, SystemExit) else f"Starting failed ({type(e).__name__}). Look at the Logs page in Vercel."
            print(f"Could not start: {app.state.problem}")
        app.state.tried = time.monotonic()


@asynccontextmanager
async def lifespan(app):
    app.state.loop = asyncio.get_running_loop()
    if CLOUD:
        app.state.starting, app.state.problem, app.state.tried, app.state.updates = asyncio.Lock(), "Starting", -60, None
        await start_in_cloud(app)
        yield
        if app.state.updates:
            app.state.updates.cancel()
        return
    set_up(app)
    jobs = [asyncio.create_task(j) for j in (background_jobs(app) if getattr(app.state, "watch", True) else [])]
    side = []
    if LAN:
        cert, key = devices.certificate()
        side.append(SideServer(uvicorn.Config(device_app, host="0.0.0.0", port=LAN_PORT, ssl_certfile=cert, ssl_keyfile=key,
                                              lifespan="off", log_level="warning", proxy_headers=False)))
    if SHARE:
        cert, key = devices.certificate()
        side.append(SideServer(uvicorn.Config(app, host="0.0.0.0", port=SHARE_PORT, ssl_certfile=cert, ssl_keyfile=key,
                                              lifespan="off", log_level="warning", proxy_headers=False)))
        print(f"Other computers on your network: https://{devices.lan_address()}:{SHARE_PORT}")
    jobs += [asyncio.create_task(s.serve()) for s in side]
    yield
    for s in side:
        s.should_exit = True
    if side:
        await asyncio.sleep(0.2)
    for j in jobs:
        j.cancel()


app = FastAPI(title="CyberSentinel", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# For agents only. The dashboard itself is not on this port.
device_app = FastAPI(title="CyberSentinel devices", docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(PyMongoError)
@device_app.exception_handler(PyMongoError)
async def database_down(request, exc):
    print(f"Database problem: {type(exc).__name__}")
    return JSONResponse({"detail": "The database cannot be reached right now. Please try again in a moment."}, 503)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    called = request.url.path.startswith(("/api/", "/agent/"))
    if CLOUD and app.state.problem:
        await start_in_cloud(app)
    if CLOUD and app.state.problem:
        r = (JSONResponse({"detail": app.state.problem}, 503) if called else
             PlainTextResponse(f"CyberSentinel is not ready yet.\n\n{app.state.problem}", 503))
        r.headers["Cache-Control"] = "no-store"
        return r
    if CLOUD and called:
        await asyncio.to_thread(catch_up, app.state.cloud)
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                            "img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'")
    return r


def get_db(request: Request) -> DB:
    return request.app.state.db


def get_pipe(request: Request) -> Pipeline:
    return request.app.state.pipeline


def find_alert(db, alert_id):
    a = db.alert(alert_id)
    if not a:
        raise HTTPException(404, "Alert not found.")
    return a


def valid_ip(ip: str) -> str:
    try:
        return str(ip_address(ip))
    except ValueError:
        raise HTTPException(422, "That is not a valid IP address.")


# ---------- accounts ----------
Password = Field(min_length=10, max_length=200)


class SignUp(BaseModel):
    name: str = Field(min_length=1, max_length=60, pattern=r"\S")
    email: str = Field(max_length=254)
    password: str = Password


class SignIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)


class ChangePassword(BaseModel):
    current: str = Field(max_length=200)
    new: str = Password


@app.get("/api/auth/state")
def account_state(request: Request, db=Depends(get_db)):
    return {"first": db.counters.find_one({"_id": "first_admin"}) is None, "remote": bool(people.where(request)), "mail": mail.READY}


@app.post("/api/auth/signup")
def signup(body: SignUp, request: Request, db=Depends(get_db)):
    ip = people.where(request)
    r = auth.signup(db, body.name, body.email, body.password, ip, remote=bool(ip))
    if ip:
        tell({"type": "waiting", "name": body.name.strip()})
    return r


@app.post("/api/auth/login")
def login(body: SignIn, request: Request, db=Depends(get_db)):
    return auth.login(db, body.email, body.password, people.where(request))


class Forgot(BaseModel):
    email: str = Field(max_length=254)


class ResetByCode(BaseModel):
    email: str = Field(max_length=254)
    code: str = Field(min_length=8, max_length=20)
    new: str = Password


@app.post("/api/auth/forgot")
def forgot(body: Forgot, request: Request, later: BackgroundTasks, db=Depends(get_db)):
    email = auth.clean_email(body.email)
    auth.allow_forgot(email, people.where(request))

    def work():
        if user := auth.forgot(db, email):
            tell({"type": "asked", "name": user["name"]})
    if CLOUD:  # work left for after the reply may never run there, so every reply takes equally long instead
        started = time.monotonic()
        work()
        time.sleep(max(0, 4 - (time.monotonic() - started)))
    else:
        later.add_task(work)
    return {"mail": mail.READY}


@app.post("/api/auth/reset")
def reset_by_code(body: ResetByCode, request: Request, db=Depends(get_db)):
    email = auth.clean_email(body.email)
    r = auth.reset_with_code(db, email, body.code, body.new, people.where(request))
    tell(close=email)
    return r


@app.post("/api/auth/logout")
def logout(request: Request, user=Depends(signed_in), db=Depends(get_db)):
    db.sessions.delete_one({"_id": auth.hash_token(request.headers["authorization"].split(" ", 1)[1])})
    return {"ok": True}


@app.get("/api/auth/me")
def me(user=Depends(signed_in)):
    return user


@app.post("/api/auth/password")
def change_password(body: ChangePassword, user=Depends(signed_in), db=Depends(get_db)):
    return auth.change_password(db, user["email"], body.current, body.new)


# ---------- monitoring ----------
@app.get("/api/overview")
def get_overview(user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    return stats.overview(db, pipe)


@app.get("/api/network")
def network(request: Request, user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    demo, critical = db.settings()["simulate"], {}
    for a in db.alerts.find(db.visible(severity="Critical", status={"$in": stats.ACTIVE}, created={"$gt": time.time() - 86400}), {"asset": 1}):
        critical[a["asset"]] = critical.get(a["asset"], 0) + 1
    flows, talking = [f for f in list(pipe.flows) if demo or not f["simulated"]], {}
    for f in flows:  # who each real computer talked to in the last 5 minutes
        if not f["simulated"] and f["ts"] > time.time() - 300:
            t = talking.setdefault((f["asset"], f["remote_ip"]), {"asset": f["asset"], "remote_ip": f["remote_ip"], "bytes": 0, "verdict": "Benign"})
            t["bytes"] += f["bytes"] or 0
            t["process"] = f["process"]
            if f["verdict"] != "Benign":
                t["verdict"] = f["verdict"]
    links = sorted(talking.values(), key=lambda t: (t["verdict"] == "Benign", -t["bytes"]))[:18]
    return {"simulate": demo, "devices": [{**d, "critical_alerts": critical.get(d["name"], 0)} for d in
                        people.computers(devices.listing(db), app.state.cloud.visitors() if CLOUD else list(app.state.sockets.values()), (user["email"], people.where(request)))],
            "links": links, "peers": len({f["remote_ip"] for f in flows if not f["simulated"] and f["ts"] > time.time() - 300}),
            "assets": [{**a, "critical_alerts": critical.get(a["name"], 0)} for a in ASSETS] if demo else [],
            "flows": flows[-60:], "learning": stats.learning(pipe)}


@app.get("/api/patterns")
def get_patterns(user=Depends(current_user), db=Depends(get_db)):
    return stats.patterns(db)


# ---------- reports from other computers ----------
class Flow(BaseModel):
    remote_ip: str
    port: int = Field(ge=0, le=65535)
    proto: str = Field("tcp", max_length=8)
    inbound: bool
    process: str = Field("", max_length=60)
    duration: float = Field(ge=0, le=1e9)
    bytes_out: float | None = Field(None, ge=0, le=1e15)
    bytes_in: float | None = Field(None, ge=0, le=1e15)
    unique_ports: float = Field(1, ge=0, le=65536)
    conn_count: float = Field(1, ge=0, le=1e9)
    syn_ratio: float = Field(0, ge=0, le=1)
    regularity: float = Field(0, ge=0, le=1)

    @field_validator("remote_ip")
    @classmethod
    def check_ip(cls, v):
        return str(ip_address(v))


class FlowBatch(BaseModel):
    platform: str = Field("", max_length=20)
    flows: list[Flow] = Field(max_length=500)


@app.post("/agent/flows")
@device_app.post("/agent/flows")
async def agent_report(body: FlowBatch, request: Request, authorization: str = Header("")):
    db, pipe = app.state.db, app.state.pipeline
    device = await asyncio.to_thread(devices.by_key, db, authorization.removeprefix("Bearer "))
    if not device:
        raise HTTPException(401, "Unknown device key.")

    def work():
        devices.seen(db, device, body.platform, people.where(request))
        return pipe.process([{**f.model_dump(), "asset": device["name"], "criticality": 0.6} for f in body.flows])
    msg = await asyncio.to_thread(work)
    await broadcast(app, msg)
    return {"received": len(body.flows), "alerts": [a["id"] for a in msg["alerts"]]}


# ---------- alerts ----------
@app.get("/api/alerts")
def alerts(severity: str = "", status: str = "", q: str = "", mine: bool = False, limit: int = 100,
           user=Depends(current_user), db=Depends(get_db)):
    query = db.visible()
    if severity in SEVERITIES:
        query["severity"] = severity
    if status == "Active":
        query["status"] = {"$in": stats.ACTIVE}
    elif status in STATUSES:
        query["status"] = status
    if mine:
        query["assignee_email"] = user["email"]
    if q := q.strip()[:100]:
        text = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{f: text} for f in ("remote_ip", "threat", "asset", "city", "process")]
        if q.lstrip("#").isdigit() and len(q) < 15:
            query["$or"].append({"_id": int(q.lstrip("#"))})
    rows = db.alerts.find(query, sort=[("last_seen", -1)], limit=max(1, min(limit, 300)))
    return {"total": db.alerts.count_documents(query), "alerts": [out(a) for a in rows]}


@app.get("/api/alerts/{alert_id}")
def alert(alert_id: int, user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    a = find_alert(db, alert_id)
    return a | {"threat_info": THREATS[a["threat"]], "blocked": a["remote_ip"] in pipe.blocked}


class AlertPatch(BaseModel):
    status: Literal["Open", "Investigating", "Resolved", "False Positive"] | None = None
    assign_to_me: bool | None = None
    note: str | None = Field(None, max_length=4000)


@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id: int, body: AlertPatch, user=Depends(current_user), db=Depends(get_db)):
    find_alert(db, alert_id)
    change = {}
    if body.status:
        change["status"] = body.status
        db.log(user["email"], f"Set alert #{alert_id} to {body.status}")
    if body.assign_to_me is not None:
        change |= {"assignee": user["name"], "assignee_email": user["email"]} if body.assign_to_me else \
            {"assignee": None, "assignee_email": None}
        db.log(user["email"], f"{'Took' if body.assign_to_me else 'Released'} alert #{alert_id}")
    if body.note is not None:
        change["note"] = body.note
        db.log(user["email"], f"Edited the note on alert #{alert_id}")
    if change:
        db.alerts.update_one({"_id": alert_id}, {"$set": change})
    return find_alert(db, alert_id)


# ---------- suspicious addresses ----------
@app.get("/api/ips")
def ips(user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    return stats.suspicious_ips(db, pipe)


@app.post("/api/ips/{ip}/block")
def block(ip: str, user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    ip = valid_ip(ip)
    pipe.block(ip, user["email"])
    db.log(user["email"], f"Blocked {ip}")
    return {"ip": ip, "blocked": True}


@app.delete("/api/ips/{ip}/block")
def unblock(ip: str, user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    ip = valid_ip(ip)
    pipe.unblock(ip)
    db.log(user["email"], f"Unblocked {ip}")
    return {"ip": ip, "blocked": False}


# ---------- phishing ----------
class Message(BaseModel):
    text: str = Field(min_length=3, max_length=20000)


@app.post("/api/phishing/analyze")
def phishing(body: Message, request: Request, user=Depends(current_user)):
    return request.app.state.phishing.analyze(body.text)


@app.post("/api/phishing/alert")
def phishing_alert(body: Message, request: Request, user=Depends(current_user), db=Depends(get_db)):
    r = request.app.state.phishing.analyze(body.text)
    now = time.time()
    score, sev = severity(PHISHING, r["probability"], 0.7, 1)
    reasons = [{"label": s["name"], "weight": max(0, s["weight"])} for s in r["signals"]]
    total = sum(x["weight"] for x in reasons) or 1
    for x in reasons:
        x["weight"] /= total
    aid = db.next_id("alerts")
    db.alerts.insert_one({
        "_id": aid, "created": now, "last_seen": now, "remote_ip": "", "port": 0, "inbound": True, "process": "",
        "asset": "Email", "threat": PHISHING, "severity": sev, "score": score, "confidence": r["probability"], "count": 1,
        "status": "Open", "assignee": None, "note": "", "reasons": reasons, "city": None, "lat": None, "lon": None,
        "simulated": False})
    db.log(user["email"], f"Raised phishing alert #{aid}")
    return db.alert(aid)


# ---------- code checker ----------
class Code(BaseModel):
    code: str = Field(min_length=1, max_length=60000)
    language: str | None = None

    @field_validator("language")
    @classmethod
    def known(cls, v):
        if v and v not in LANGUAGES:
            raise ValueError("Unknown language")
        return v or None


@app.get("/api/code")
def code_info(user=Depends(current_user), db=Depends(get_db)):
    """Only results are kept, never the code itself: it may hold secrets."""
    return {"languages": LANGUAGES, "history": [out(d) for d in db.scans.find({"email": user["email"]}, {"email": 0}, sort=[("_id", -1)], limit=10)]}


@app.post("/api/code/check")
def code_check(body: Code, user=Depends(current_user), db=Depends(get_db)):
    r = check_code(body.code, body.language)
    if r["language"]:
        kinds = [i["kind"] for i in r["issues"]]
        db.scans.insert_one({"_id": db.next_id("scans"), "email": user["email"], "at": time.time(), "language": r["language"],
                             "lines": r["about"]["lines"], **{k: kinds.count(k) for k in ("threat", "security", "bug")}})
    return r


# ---------- this computer ----------
@app.get("/api/computer")
def computer_check(user=Depends(current_user)):
    return None if CLOUD else thiscomputer.check()


# ---------- assistant ----------
class Question(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    alert_id: int | None = None


@app.post("/api/assistant")
def ask(body: Question, user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    return assistant.ask(db, pipe, body.question, find_alert(db, body.alert_id) if body.alert_id else None)


# ---------- reports ----------
class NewReport(BaseModel):
    alert_id: int | None = None


@app.get("/api/reports")
def list_reports(user=Depends(current_user), db=Depends(get_db)):
    return [out(r) for r in db.reports.find(db.visible(), {"body": 0}, sort=[("_id", -1)], limit=200)]


@app.post("/api/reports")
def create_report(body: NewReport, user=Depends(current_user), db=Depends(get_db), pipe=Depends(get_pipe)):
    r = reports.incident(db, find_alert(db, body.alert_id), user["name"]) if body.alert_id else \
        reports.daily(db, pipe, user["name"])
    db.log(user["email"], f"Created report #{r['id']}")
    return r


@app.get("/api/reports/{rid}")
def read_report(rid: int, user=Depends(current_user), db=Depends(get_db)):
    return reports.get(db, rid) or _missing("Report")


@app.get("/api/reports/{rid}/markdown", response_class=PlainTextResponse)
def report_markdown(rid: int, user=Depends(current_user), db=Depends(get_db)):
    return reports.markdown(reports.get(db, rid) or _missing("Report"))


def _missing(what):
    raise HTTPException(404, f"{what} not found.")


# ---------- computers ----------
class NewDevice(BaseModel):
    name: str = Field(min_length=1, max_length=40, pattern=r"\S")


@app.get("/api/devices")
def list_devices(request: Request, user=Depends(admin_only), db=Depends(get_db)):
    return {"devices": devices.listing(db), "connection": devices.connection_info(os.getenv("VERCEL_PROJECT_PRODUCTION_URL") or request.headers.get("host", ""))}


@app.post("/api/devices")
def add_device(body: NewDevice, user=Depends(admin_only), db=Depends(get_db)):
    d = devices.add(db, body.name)
    db.log(user["email"], f"Added computer {d['name']}")
    return d


@app.delete("/api/devices/{device_id}")
def remove_device(device_id: int, user=Depends(admin_only), db=Depends(get_db)):
    d = db.devices.find_one_and_delete({"_id": device_id, "kind": "agent"}) or _missing("Computer")
    db.log(user["email"], f"Removed computer {d['name']}")
    return {"ok": True}


@app.get("/api/devices/agent")
def download_agent(user=Depends(admin_only)):
    return PlainTextResponse(AGENT_FILE.read_text())


# ---------- admin ----------
class UserPatch(BaseModel):
    role: Literal["admin", "analyst"] | None = None
    active: bool | None = None


class Settings(BaseModel):
    threshold: float | None = Field(None, ge=0.3, le=0.95)
    simulate: bool | None = None
    auto_report: bool | None = None


@app.get("/api/admin")
def admin_data(user=Depends(admin_only), db=Depends(get_db), pipe=Depends(get_pipe)):
    return {"users": [{**auth.public(u), "active": u["active"], "waiting": u.get("waiting", False), "asked_reset": u.get("asked_reset", False)} for u in db.users.find().sort("created", 1)],
            "settings": db.settings(), "mail": mail.READY, "model": pipe.detector.metrics, "learning": stats.learning(pipe),
            "audit": [{**a, "_id": str(a["_id"])} for a in db.audit.find(sort=[("at", -1)], limit=60)]}


def other_user(db, email, user):
    if email == user["email"]:
        raise HTTPException(400, "You cannot change your own access here.")
    return db.users.find_one({"_id": email}) or _missing("User")


@app.patch("/api/admin/users/{email}")
def edit_user(email: str, body: UserPatch, user=Depends(admin_only), db=Depends(get_db)):
    other_user(db, email, user)
    change = body.model_dump(exclude_none=True)
    if change:
        db.users.update_one({"_id": email}, {"$set": {**change, **({"waiting": False} if body.active else {})}})
        db.log(user["email"], f"Changed {email}: " + ", ".join(f"{k} = {v}" for k, v in change.items()))
    if body.active is False:
        db.sessions.delete_many({"email": email})
        tell(close=email)
    return {"ok": True}


@app.post("/api/admin/users/{email}/reset")
def reset_user_password(email: str, user=Depends(admin_only), db=Depends(get_db)):
    """Gives a temporary password, shown once. The person must replace it when they sign in."""
    other_user(db, email, user)
    temporary = auth.secrets.token_urlsafe(12)
    auth.set_password(db, email, temporary, must_change=True)
    tell(close=email)
    db.log(user["email"], f"Reset the password of {email}")
    return {"temporary": temporary}


@app.put("/api/admin/settings")
def save_settings(body: Settings, user=Depends(admin_only), db=Depends(get_db)):
    for k, v in body.model_dump(exclude_none=True).items():
        db.set_setting(k, v)
        db.log(user["email"], f"Set {k} to {v}")
    return db.settings()


@app.get("/api/cron/learn")
def daily_learning(pipe=Depends(get_pipe), authorization: str = Header("")):
    """Cloud mode only: called once a day by Vercel, which proves itself with CRON_SECRET."""
    if not CRON_SECRET or not hmac.compare_digest(authorization.encode(), f"Bearer {CRON_SECRET}".encode()):
        raise HTTPException(401, "Not allowed.")
    return {"learned": pipe.learn() if pipe.learn_due() else False}


@app.post("/api/admin/test-mail")
def test_mail(user=Depends(admin_only), db=Depends(get_db)):
    if not mail.READY:
        raise HTTPException(409, "Email is not set up in .env yet.")
    auth.throttle("testmail:" + user["email"], 5, 600)
    auth.tries.add("testmail:" + user["email"])
    try:
        mail.send(user["email"], "CyberSentinel test", "Email works. Password reset codes will arrive like this.\n")
    except Exception as e:
        hint = "The email username or password was refused. Gmail needs an app password." if type(e).__name__ == "SMTPAuthenticationError" else f"The email could not be sent ({type(e).__name__}). Check SMTP_HOST and SMTP_PORT in .env."
        raise HTTPException(502, hint)
    return {"to": user["email"]}


@app.post("/api/admin/learn")
def learn_now(user=Depends(admin_only), db=Depends(get_db), pipe=Depends(get_pipe)):
    if not pipe.learn():
        raise HTTPException(409, "Not enough real traffic yet, or learning is already running. Try again in a few minutes.")
    db.log(user["email"], "Retrained the model on real traffic")
    return pipe.detector.metrics


@app.delete("/api/admin/demo")
def delete_demo(user=Depends(admin_only), db=Depends(get_db)):
    n = db.alerts.delete_many({"simulated": True}).deleted_count
    db.reports.delete_many({"simulated": True})
    db.log(user["email"], f"Deleted {n} demo alerts")
    return {"deleted": n}


# ---------- live feed ----------
@app.websocket("/ws")
async def feed(ws: WebSocket):
    if CLOUD and app.state.problem:
        return await ws.close(1013)
    origin = ws.headers.get("origin")
    hosts = {urlparse("//" + ws.headers.get(h, "")).hostname for h in (("host", "x-forwarded-host") if CLOUD else ("host",))} - {None}
    if origin and urlparse(origin).hostname not in hosts:
        return await ws.close(1008)
    await ws.accept()
    who = None
    try:  # the token travels in the first message so it never appears in a URL or log
        token = await asyncio.wait_for(ws.receive_text(), 5)
        user = await asyncio.to_thread(auth.user_for, app.state.db, token)
        if not user or user["must_change"]:
            return await ws.close(4401)
        new = people.visitor(user, ws)
        first = all((v["email"], v["ip"]) != (new["email"], new["ip"]) for v in app.state.sockets.values())
        if CLOUD:
            first = await asyncio.to_thread(app.state.cloud.here, new)
            await asyncio.to_thread(catch_up, app.state.cloud)
            await ws.send_text('{"type": "people"}')  # shows at once that the connection works
        who = app.state.sockets[ws] = new
        if first:
            await broadcast(app, {"type": "people", "joined": {k: who[k] for k in ("email", "name", "system")}})
        while True:
            await ws.receive_text()
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    finally:
        app.state.sockets.pop(ws, None)
        if who and not CLOUD:  # there, connections are renewed every few minutes, so leaving is noticed by silence
            await broadcast(app, {"type": "people"})


@app.get("/{path:path}", include_in_schema=False)
def frontend(path: str):
    if path.startswith(("api/", "agent/")):
        _missing("Endpoint")
    file = (DIST_DIR / path).resolve()
    if path and file.is_relative_to(DIST_DIR.resolve()) and file.is_file():
        forever = {"Cache-Control": "public, max-age=31536000, s-maxage=31536000, immutable"} if path.startswith("assets/") else None
        return FileResponse(file, headers=forever)  # built files have a new name whenever they change
    if (DIST_DIR / "index.html").exists():
        return FileResponse(DIST_DIR / "index.html")
    return PlainTextResponse("Frontend not built yet. Run ./setup.sh", 503)
