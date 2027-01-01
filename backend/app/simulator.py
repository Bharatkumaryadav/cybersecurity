"""Demo mode only: pretend normal traffic plus short attack campaigns.

External addresses come from ranges reserved for documentation (RFC 5737), so the
demo never points a finger at a real machine. Cities are made up per address.
"""
import numpy as np

from .config import ASSETS
from .ml.features import ATTACKS, FEATURES, generate, generate_novel

CITIES = [("Sao Paulo", -23.5, -46.6), ("Toronto", 43.7, -79.4), ("London", 51.5, -0.1), ("Frankfurt", 50.1, 8.7),
          ("Lagos", 6.5, 3.4), ("Nairobi", -1.3, 36.8), ("Dubai", 25.2, 55.3), ("Mumbai", 19.1, 72.9),
          ("Singapore", 1.35, 103.8), ("Tokyo", 35.7, 139.7), ("Sydney", -33.9, 151.2), ("Dallas", 32.8, -96.8),
          ("Mexico City", 19.4, -99.1), ("Stockholm", 59.3, 18.1)]
HOSTILE = [f"203.0.113.{i}" for i in range(10, 52)]
FRIENDLY = [f"198.51.100.{i}" for i in range(1, 200)]
LOCATION = {ip: CITIES[i % len(CITIES)] for i, ip in enumerate(HOSTILE + FRIENDLY)}

TARGETS = {  # where each attack usually lands: (asset names, ports)
    "DDoS": (["Web Server", "Edge Firewall", "Mail Gateway"], [80, 443]),
    "Port Scan": (["Edge Firewall", "Web Server", "File Storage", "Workstation 14"], [22, 445, 3389, 8080]),
    "Brute Force": (["Auth Server", "Mail Gateway", "Customer DB"], [22, 389, 993, 5432]),
    "Data Exfiltration": (["Customer DB", "File Storage", "Workstation 27"], [443, 21]),
    "C2 Beacon": (["Workstation 14", "Workstation 27", "Mail Gateway"], [443, 8443, 53]),
    "Novel": (["File Storage", "Workstation 27"], [4444, 9001]),
}
OUTBOUND = {"Data Exfiltration", "C2 Beacon", "Novel"}
BY_NAME = {a["name"]: a for a in ASSETS}


class Simulator:
    def __init__(self, seed=None):
        self.rng = np.random.default_rng(seed)
        self.campaigns: list[dict] = []

    def new_campaign(self, kind=None) -> dict:
        kind = kind or str(self.rng.choice([*ATTACKS, "Novel"], p=[.2, .26, .24, .11, .14, .05]))
        assets, ports = TARGETS[kind]
        return {"kind": kind, "ip": str(self.rng.choice(HOSTILE)), "asset": BY_NAME[str(self.rng.choice(assets))],
                "port": int(self.rng.choice(ports)), "ticks": int(self.rng.integers(4, 14))}

    def flow(self, x, remote, asset, port, outbound) -> dict:
        return {"remote_ip": remote, "port": port, "inbound": not outbound, "process": "", "asset": asset["name"],
                "criticality": asset["criticality"], "simulated": True, **dict(zip(FEATURES, map(float, x)))}

    def campaign_flows(self, c, n) -> list[dict]:
        X = generate_novel(n, self.rng) if c["kind"] == "Novel" else generate(c["kind"], n, self.rng)
        return [self.flow(x, c["ip"], c["asset"], c["port"], c["kind"] in OUTBOUND) for x in X]

    def tick(self) -> list[dict]:
        n = int(self.rng.poisson(12))
        flows = [self.flow(x, str(self.rng.choice(FRIENDLY)), ASSETS[self.rng.integers(len(ASSETS))],
                           int(self.rng.choice([443, 443, 80, 53, 25, 5432])), bool(self.rng.random() < .4))
                 for x in generate("Benign", n, self.rng)]
        if len(self.campaigns) < 2 and self.rng.random() < 0.035:
            self.campaigns.append(self.new_campaign())
        for c in self.campaigns:
            flows += self.campaign_flows(c, int(self.rng.integers(1, 4)))
            c["ticks"] -= 1
        self.campaigns = [c for c in self.campaigns if c["ticks"] > 0]
        self.rng.shuffle(flows)
        return flows
