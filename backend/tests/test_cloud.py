"""Cloud mode, with two copies of the app sharing one database. Needs its own process:
VERCEL=1 python -m pytest tests/test_cloud.py"""
import json
import os
import re
import tempfile
import time
import tomllib
from pathlib import Path

import pytest

if os.getenv("VERCEL") != "1":
    pytest.skip("run with VERCEL=1", allow_module_level=True)
os.environ |= {"CYBERSENTINEL_MODELS": tempfile.mkdtemp(), "MONGODB_URI": "", "SMTP_HOST": "", "CRON_SECRET": "only-for-this-test-run",
               "CYBERSENTINEL_LAN": "1", "CYBERSENTINEL_SHARE": "1"}

import mongomock
import numpy as np
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import auth, cloud, config, detector, people
from app.cloud import Cloud
from app.db import DB
from app.detector import Detector
from app.main import app
from app.ml.features import FEATURES, generate
from app.pipeline import Pipeline

detector.BUILT_MODEL = Path("/nonexistent")  # not the one this computer has already taught

BOSS = {"email": "boss@example.com", "password": "a long enough phrase"}
PRIYA = {"email": "priya@example.com", "password": "priya long password"}


@pytest.fixture(scope="module")
def db():
    db = app.state.db = DB(mongomock.MongoClient(tz_aware=True).test)
    auth.signup(db, "Boss", **BOSS)  # the first account is made at home, on the same database
    return db


@pytest.fixture(scope="module")
def client(db):
    with TestClient(app, headers={"x-real-ip": "198.51.100.1"}) as c:
        yield c


@pytest.fixture(scope="module")
def other(client, db):
    """A second copy of the app, as Vercel would start it."""
    return Cloud(db, Pipeline(db, Detector()), {})


def sign_in(c, who):
    r = c.post("/api/auth/login", json=who)
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


@pytest.fixture(scope="module")
def boss(client):
    return sign_in(client, BOSS)


def flow(x, remote):
    f = dict(zip(FEATURES, map(float, x)))
    return {"remote_ip": remote, "port": 22, "inbound": True, "process": "sshd", **{k: f[k] for k in FEATURES if k not in ("login_port", "peer_age")}}


def test_opens_no_ports_and_watches_nothing_itself(client, boss, db):
    assert not config.LAN and not config.SHARE and not db.devices.count_documents({})
    assert client.get("/api/computer", headers=boss).json() is None


def test_nobody_can_claim_the_first_admin_over_the_internet():
    empty = DB(mongomock.MongoClient(tz_aware=True).fresh)
    with pytest.raises(auth.HTTPException):
        auth.signup(empty, "Stranger", "s@example.com", "some long password", "203.0.113.5", remote=True)


def test_new_people_wait_for_approval(client, boss):
    assert client.post("/api/auth/signup", json={**PRIYA, "name": "Priya"}).json() == {"waiting": True}
    assert client.post("/api/auth/login", json=PRIYA).status_code == 403
    client.patch("/api/admin/users/priya@example.com", headers=boss, json={"active": True})
    sign_in(client, PRIYA)


def test_reports_reach_every_copy(client, boss, other):
    info = client.get("/api/devices", headers=boss).json()["connection"]
    assert info["cloud"] and info["url"].startswith("https://") and info["fingerprint"] is None
    key = client.post("/api/devices", headers=boss, json={"name": "Living room"}).json()["key"]
    x = generate("Brute Force", 1, np.random.default_rng(3))[0]
    r = client.post("/agent/flows", headers={"Authorization": "Bearer " + key}, json={"platform": "Darwin", "flows": [flow(x, "203.0.113.50")]})
    assert r.status_code == 200 and r.json()["alerts"]
    other.pull(force=True)
    other.pull(force=True)  # looking twice must not show it twice
    assert [f["remote_ip"] for f in other.pipe.flows] == ["203.0.113.50"]
    assert [f["remote_ip"] for f in app.state.pipeline.flows] == ["203.0.113.50"]
    late = Cloud(other.db, Pipeline(other.db, Detector()), {})  # started afterwards
    assert len(late.pipe.flows) == 1
    # both copies meet the same new address without trouble
    for c in (other, app.state.cloud):
        c.pipe.process([{**flow(x, "203.0.113.51"), "asset": "Living room", "criticality": 0.6}])


def test_blocking_and_settings_reach_every_copy(client, boss, other):
    client.post("/api/ips/203.0.113.50/block", headers=boss)
    other.db = type(other.db)(other.db.m)
    other.pipe.db = other.db
    other.pull(force=True)
    assert "203.0.113.50" in other.pipe.blocked


def test_live_feed_people_and_cut_off(client, boss, other, db):
    token = sign_in(client, PRIYA)["Authorization"].split()[1]
    headers = {"user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/140", "x-real-ip": "198.51.100.1", "origin": "https://testserver"}
    with client.websocket_connect("/ws", headers=headers) as ws:
        ws.send_text(token)
        assert json.loads(ws.receive_text()) == {"type": "people"}
        other.publish({"type": "waiting", "name": "From the other copy"})
        got = {}
        while not {"waiting", "people"} <= got.keys():
            m = json.loads(ws.receive_text())
            got[m["type"]] = m
        assert got["people"]["joined"]["name"] == "Priya"
        d = {x["name"]: x for x in client.get("/api/network", headers=boss).json()["devices"]}
        assert d["Priya's computer"]["people"] == [{"name": "Priya", "you": False}]
        assert all(x["ip"] == "" for x in d.values())  # home addresses stay private
        # reconnecting, as happens every few minutes there, is not announced again
        assert other.here(people.visitor({"email": PRIYA["email"], "name": "Priya"}, type("W", (), {"headers": headers})())) is False
        client.patch("/api/admin/users/priya@example.com", headers=boss, json={"active": False})
        with pytest.raises(WebSocketDisconnect):
            for _ in range(5):
                ws.receive_text()
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"origin": "https://evil.example"}) as ws:
            ws.receive_text()


def test_wrong_passwords_are_counted_across_copies(client, db):
    bad = {"email": BOSS["email"], "password": "wrong"}
    ip = {"x-real-ip": "203.0.113.99"}
    assert [client.post("/api/auth/login", json=bad, headers=ip).status_code for _ in range(6)] == [401] * 5 + [429]
    assert cloud.SharedTries(db).count(f"login:{BOSS['email']}:203.0.113.99", 300) == 5
    assert client.post("/api/auth/login", json=BOSS).status_code == 200  # the owner is not locked out


def test_demo_traffic_is_made_by_one_copy(client, other):
    a, b = app.state.cloud, other
    assert a.my_turn("x", 60) and not b.my_turn("x", 60) and b.my_turn("x", -1)


def test_daily_learning_is_kept_and_signed(client, other, db):
    assert client.get("/api/cron/learn").status_code == 401
    assert client.get("/api/cron/learn", headers={"Authorization": "Bearer wrong"}).status_code == 401
    now = cloud.utcnow()
    db.flows.insert_many([{"at": now, "x": x.tolist(), "label": "Benign", "alert": None} for x in generate("Benign", 1600, np.random.default_rng(1))])
    app.state.pipeline.real_rows = 1600
    assert client.get("/api/cron/learn", headers={"Authorization": "Bearer only-for-this-test-run"}).json() == {"learned": True}
    assert not other.pipe.detector.learned
    other.load_model()
    assert other.pipe.detector.learned
    db.m["models"].update_one({"_id": "detector"}, {"$set": {"data": b"tampered", "trained_at": time.time() + 99}})
    before = other.pipe.detector.metrics
    other.load_model()  # refused, not loaded
    assert other.pipe.detector.metrics is before


def test_forgot_password_takes_equally_long(client):
    def ask(email):
        t = time.monotonic()
        assert client.post("/api/auth/forgot", json={"email": email}).status_code == 200
        return time.monotonic() - t
    assert abs(ask(BOSS["email"]) - ask("nobody@example.com")) < 0.5


def test_vercel_gets_the_same_packages():
    root = Path(__file__).resolve().parents[2]
    name = lambda line: re.split(r"[=>\[]", line)[0].strip().lower()
    here = {name(l) for l in (root / "backend/requirements.txt").read_text().splitlines() if l.strip() and not l.startswith("#")}
    there = {name(d) for d in tomllib.loads((root / "pyproject.toml").read_text())["project"]["dependencies"]}
    assert here - there == {"pytest", "httpx", "mongomock"} and not there - here


def test_startup_problem_is_explained_and_heals(monkeypatch):
    """Keep last: it starts the app a second time."""
    good = app.state.db
    app.state.db = None
    try:
        with TestClient(app) as c:
            page = c.get("/")
            assert page.status_code == 503 and "set MONGODB_URI in Vercel" in page.text
            assert "MONGODB_URI" in c.get("/api/auth/state").json()["detail"]
            with pytest.raises(WebSocketDisconnect):
                with c.websocket_connect("/ws") as ws:
                    ws.receive_text()
            app.state.db, app.state.tried = good, -60  # fixed: the next visit works, without a restart
            assert c.get("/api/auth/state").status_code == 200
    finally:
        app.state.db = good


def test_connection_advice_is_specific_and_safe():
    from pymongo.errors import InvalidURI, OperationFailure, ServerSelectionTimeoutError
    from app.db import advice
    secret = "mongodb://me:hunter2@host"
    says = [advice(k(secret)) for k in (InvalidURI, OperationFailure, ServerSelectionTimeoutError)]
    assert "not written correctly" in says[0] and "password" in says[1] and "0.0.0.0/0" in says[2] and "hunter2" not in "".join(says)
