#!/usr/bin/env python3
"""CyberSentinel agent: reports this computer's network connections.

Needs only Python 3.9+. It sends who the computer talks to, which app, and how
much data moved. It never reads the contents of any traffic.

    python3 cybersentinel_agent.py --server https://192.168.1.10:8443 --fingerprint AB12...

The CyberSentinel server also imports this file to watch its own computer.
"""
import argparse
import csv
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import re
import ssl
import statistics
import subprocess
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

INTERVAL = 5          # seconds between looks
WINDOW = 60           # counts and bytes cover the last minute
MEMORY = 3600         # how long connection times are kept, to spot clockwork patterns
WAITING = {"synsent", "synreceived", "syn-sent", "syn-recv", "syn_sent", "syn_received"}


# ---------- reading connections, one parser per system ----------
def _conn(proto, lip, lport, rip, rport, state, bytes_in, bytes_out, process):
    return {"proto": proto, "lip": lip, "lport": lport, "rip": rip, "rport": rport, "state": state.lower(),
            "in": bytes_in, "out": bytes_out, "process": process[:60]}


def _addr(text, sep=":"):
    """'1.2.3.4:443' -> ('1.2.3.4', 443). Interface suffixes like %en0 are dropped."""
    host, _, port = text.rpartition(sep)
    host = host.strip("[]").split("%")[0]
    return host, int(port) if port.isdigit() else 0


def app_names(text):
    """macOS: `ps -axo pid=,comm=`. nettop cuts names at 15 letters, this has them in full."""
    rows = (line.strip().split(None, 1) for line in text.splitlines())
    return {r[0]: re.sub(r" Helper\b.*", "", r[1].rpartition("/")[2]) for r in rows if len(r) == 2}


def parse_nettop(text, names=None):
    """macOS: `nettop -L 1 -n -x`. App rows are followed by their connections."""
    conns, listening, process = [], set(), ""
    for row in csv.reader(text.splitlines()):
        if len(row) < 6 or row[1] == "":
            continue
        m = re.match(r"(tcp|udp)([46]) (\S+)<->(\S+)$", row[1])
        if not m:
            name, _, pid = row[1].rpartition(".")
            process = ((names or {}).get(pid) or name)[:60]
            continue
        sep = ":" if m[2] == "4" else "."
        (lip, lport), (rip, rport) = _addr(m[3], sep), _addr(m[4], sep)
        if rip in ("*", ""):
            if lport:
                listening.add((m[1], lport))
            continue
        conns.append(_conn(m[1], lip, lport, rip, rport, row[3], int(row[4] or 0), int(row[5] or 0), process))
    return conns, listening


def parse_ss(text):
    """Linux: `ss -Htinap`. Byte counts sit on an indented second line."""
    conns, listening = [], set()
    for line in re.sub(r"\n\s+", " ", text).splitlines():
        p = line.split()
        if len(p) < 5:
            continue
        (lip, lport), (rip, rport) = _addr(p[3]), _addr(p[4])
        if p[0] == "LISTEN":
            listening.add(("tcp", lport))
            continue
        get = lambda name: int(m[1]) if (m := re.search(rf"\b{name}:(\d+)", line)) else 0
        app = re.search(r'users:\(\("([^"]+)"', line)
        conns.append(_conn("tcp", lip, lport, rip, rport, p[0], get("bytes_received"),
                           get("bytes_sent") or get("bytes_acked"), app[1] if app else ""))
    return conns, listening


def parse_netstat(text, names=None):
    """Windows: `netstat -ano -p TCP`. Windows does not share byte counts without admin rights."""
    conns, listening = [], set()
    for line in text.splitlines():
        p = line.split()
        if len(p) != 5 or p[0] != "TCP":
            continue
        (lip, lport), (rip, rport) = _addr(p[1]), _addr(p[2])
        if rport == 0:  # the state name is translated on some systems, the 0 is not
            listening.add(("tcp", lport))
            continue
        conns.append(_conn("tcp", lip, lport, rip, rport, p[3], None, None, (names or {}).get(p[4], "")))
    return conns, listening


def _run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=20, check=True).stdout


def snapshot():
    system = platform.system()
    if system == "Darwin":
        return parse_nettop(_run("/usr/bin/nettop", "-L", "1", "-n", "-x"), app_names(_run("/bin/ps", "-axo", "pid=,comm=")))
    if system == "Linux":
        return parse_ss(_run("ss", "-Htinap"))
    if system == "Windows":
        names = {r[1]: r[0] for r in csv.reader(_run("tasklist", "/fo", "csv", "/nh").splitlines()) if len(r) > 1}
        out = [parse_netstat(_run("netstat", "-ano", "-p", p), names) for p in ("TCP", "TCPv6")]
        return out[0][0] + out[1][0], out[0][1] | out[1][1]
    raise SystemExit(f"{system} is not supported yet.")


# ---------- turning connections into measurements ----------
def _watchable(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


class Aggregator:
    """Groups connections by remote address and service, and measures the last minute."""

    def __init__(self):
        self.conns, self.first = {}, True
        self.arrivals = defaultdict(deque)   # group -> times new connections appeared
        self.moved = defaultdict(deque)      # group -> (time, bytes in, bytes out)

    def update(self, conns, listening, now):
        active, groups, seen = set(), defaultdict(list), {}
        for c in conns:
            if not _watchable(c["rip"]) or c["rip"] == c["lip"]:
                continue
            inbound = (c["proto"], c["lport"]) in listening
            group = (inbound, c["rip"], c["lport"] if inbound else c["rport"], c["proto"])
            key = (c["proto"], c["lip"], c["lport"], c["rip"], c["rport"])
            old = self.conns.get(key)
            measured = c["in"] is not None
            if old and measured and (c["in"] < old["in"] or c["out"] < old["out"]):
                old = None  # same address pair, new connection
            if old:
                moved = (c["in"] - old["in"], c["out"] - old["out"]) if measured else (0, 0)
            else:
                # What was already open at start-up moved its data before we were watching.
                moved = (c["in"], c["out"]) if measured and not self.first else (0, 0)
                if not self.first:
                    self.arrivals[group].append(now)
                    active.add(group)
            if any(moved):
                self.moved[group].append((now, *moved))
                active.add(group)
            c["since"] = old["since"] if old else now
            seen[key] = c
            groups[group].append(c)
        self.conns, self.first = seen, False
        self._forget(now)
        return [self._flow(g, groups[g], now) for g in active]

    def _forget(self, now):
        for store, keep, when in ((self.arrivals, MEMORY, lambda v: v), (self.moved, WINDOW, lambda v: v[0])):
            for g in list(store):
                while store[g] and now - when(store[g][0]) > keep:
                    store[g].popleft()
                if not store[g]:
                    del store[g]

    def _flow(self, group, conns, now):
        inbound, remote, port, proto = group
        recent = {g: sum(now - t <= WINDOW for t in ts) for g, ts in self.arrivals.items() if g[:2] == group[:2]}
        gaps = [b - a for a, b in zip(list(self.arrivals.get(group, ()))[:-1], list(self.arrivals.get(group, ()))[1:])]
        mean = statistics.fmean(gaps) if len(gaps) >= 5 else 0
        moved, measured = self.moved.get(group, ()), conns[0]["in"] is not None
        return {
            "remote_ip": remote, "port": port, "proto": proto, "inbound": inbound,
            "process": max(conns, key=lambda c: c["since"])["process"],
            "duration": round(now - min(c["since"] for c in conns), 1),
            "bytes_in": sum(m[1] for m in moved) if measured else None,
            "bytes_out": sum(m[2] for m in moved) if measured else None,
            "unique_ports": max(1, len({g[2] for g, n in recent.items() if n} | {port})),
            "conn_count": max(1, sum(recent.values())),
            "syn_ratio": round(sum(c["state"] in WAITING for c in conns) / len(conns), 3),
            "regularity": round(max(0.0, 1 - statistics.pstdev(gaps) / mean), 3) if mean else 0.0,
        }


# ---------- sending to the server ----------
def send(server, fingerprint, token, flows):
    """The server is recognised by its certificate fingerprint before anything is sent."""
    url = urlparse(server)
    if fingerprint:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    else:  # a public website: its certificate is checked the normal way
        ctx = ssl.create_default_context()
        if not ctx.cert_store_stats()["x509_ca"] and os.path.exists("/etc/ssl/cert.pem"):
            ctx.load_verify_locations("/etc/ssl/cert.pem")  # Python from python.org starts without any
    con = http.client.HTTPSConnection(url.hostname, url.port or (8443 if fingerprint else 443), timeout=30, context=ctx)
    try:
        con.connect()
        actual = hashlib.sha256(con.sock.getpeercert(binary_form=True)).hexdigest()
        if fingerprint and not hmac.compare_digest(actual, re.sub("[^0-9a-f]", "", fingerprint.lower())):
            raise SystemExit("Stopped: this is not the server you enrolled with (the fingerprint does not match).")
        con.request("POST", "/agent/flows", json.dumps({"platform": platform.system(), "flows": flows}),
                    {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        res = con.getresponse()
        res.read()
        if res.status in (401, 403):
            raise SystemExit("Stopped: the server did not accept this device key. Create a new one on the Computers page.")
        if res.status != 200:
            raise OSError(f"server answered {res.status}")
    finally:
        con.close()


def main():
    ap = argparse.ArgumentParser(description="Report this computer's connections to CyberSentinel.")
    ap.add_argument("--server", required=True, help="https address shown on the Computers page")
    ap.add_argument("--fingerprint", default="", help="certificate fingerprint, when the Computers page shows one")
    ap.add_argument("--every", type=int, default=INTERVAL, help="seconds between reports (default %(default)s)")
    args = ap.parse_args()
    if urlparse(args.server).scheme != "https":
        raise SystemExit("The server address must start with https://")
    token = os.environ.get("CYBERSENTINEL_DEVICE_KEY") or getpass.getpass("Device key: ").strip()
    every = min(max(args.every, INTERVAL), 60)
    agg, wait, waiting, due = Aggregator(), every, [], 0
    print("Watching this computer. Press Ctrl+C to stop.")
    while True:
        started = time.time()
        try:
            waiting = (waiting + agg.update(*snapshot(), started))[-500:]
            if started >= due:
                send(args.server, args.fingerprint, token, waiting)
                waiting, wait, due = [], every, started + every
        except (OSError, http.client.HTTPException, subprocess.SubprocessError) as e:
            wait = min(wait * 2, 120)
            due = time.time() + wait
            print(f"{time.strftime('%H:%M:%S')} Could not report ({e}). Trying again in {wait} seconds.")
        time.sleep(max(1, INTERVAL - (time.time() - started)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
