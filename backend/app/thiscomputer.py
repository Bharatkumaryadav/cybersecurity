"""A read-only security check of the computer CyberSentinel runs on. It changes nothing."""
import platform
import re
import subprocess
import threading
import time

KEEP_SECONDS = 30
_lock, _cache = threading.Lock(), {"at": 0.0, "value": None}


def _run(*cmd) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=8).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _item(name, text, good, bad, ok_text, bad_text, advice):
    """Unknown stays unknown: a check that could not run is never shown as safe."""
    ok = True if re.search(good, text, re.I) else False if re.search(bad, text, re.I) else None
    return {"name": name, "ok": ok, "state": {True: ok_text, False: bad_text, None: "Could not check"}[ok], "advice": advice if ok is False else ""}


def _mac():
    return [
        _item("Firewall", _run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"), r"enabled|State = [12]", r"disabled|State = 0", "On", "Off",
              "Turn it on in System Settings > Network > Firewall."),
        _item("Disk encryption (FileVault)", _run("/usr/bin/fdesetup", "status"), r"is On", r"is Off", "On", "Off", "Turn it on in System Settings > Privacy & Security > FileVault."),
        _item("System protection (SIP)", _run("/usr/bin/csrutil", "status"), r"status: enabled", r"status: disabled", "On", "Off", "Turn it back on from macOS Recovery with: csrutil enable"),
        _item("App check (Gatekeeper)", _run("/usr/sbin/spctl", "--status"), r"assessments enabled", r"assessments disabled", "On", "Off", "Turn it on in System Settings > Privacy & Security."),
    ]


def _windows():
    return [_item("Firewall", _run("netsh", "advfirewall", "show", "allprofiles", "state"), r"\A(?!.*\bOFF\b).*\bON\b", r"\bOFF\b", "On", "Off for at least one network type", "Turn it on in Windows Security > Firewall & network protection.")]


def parse_lsof(text) -> list[dict]:
    ports = {}
    for row in text.splitlines()[1:]:
        m = re.match(r"(\S+)\s.*\sTCP (\S+):(\d+) \(LISTEN\)", row)
        if m and not m[2].startswith(("127.", "[::1]", "localhost")):
            ports[int(m[3])] = re.sub(r"\\x([0-9a-f]{2})", lambda x: chr(int(x[1], 16)), m[1])
    return [{"port": p, "app": a} for p, a in sorted(ports.items())]


def parse_ss(text) -> list[dict]:
    ports = {}
    for row in text.splitlines():
        c = row.split()
        if len(c) >= 5 and not c[3].startswith(("127.", "[::1]")):
            app = re.search(r'\(\("([^"]+)"', row)
            ports[int(c[3].rpartition(":")[2])] = app[1] if app else ""
    return [{"port": p, "app": a} for p, a in sorted(ports.items())]


def check() -> dict:
    with _lock:
        if time.time() - _cache["at"] > KEEP_SECONDS:
            system = platform.system()
            ports = parse_lsof(_run("/usr/sbin/lsof", "+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN")) if system == "Darwin" else \
                parse_ss(_run("ss", "-Htlnp")) if system == "Linux" else None
            _cache.update(at=time.time(), value={"checks": _mac() if system == "Darwin" else _windows() if system == "Windows" else [], "ports": ports})
        return _cache["value"]
