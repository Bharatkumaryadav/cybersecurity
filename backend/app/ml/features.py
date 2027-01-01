"""The traffic features the model sees, and a synthetic generator for each class.

Every feature can be measured on a real computer without reading traffic contents.

Classes deliberately overlap (backups look like exfiltration, health checks look
like beacons, admins open remote sessions) so the model has to learn something.
`peer_age` is what separates a backup to a known address from data theft to a new one.
"""
import numpy as np

FEATURES = ["duration", "bytes_out", "bytes_in", "unique_ports", "conn_count",
            "login_port", "syn_ratio", "regularity", "peer_age"]

LABELS = {
    "duration": "Connection duration (s)", "bytes_out": "Bytes sent out (1 min)",
    "bytes_in": "Bytes received (1 min)",
    "unique_ports": "Different ports contacted (1 min)", "conn_count": "Connections from source (1 min)",
    "login_port": "Service that accepts logins (1 = yes)",
    "syn_ratio": "Share of unfinished handshakes",
    "regularity": "Timing regularity (1 = clockwork)",
    "peer_age": "Days since this address was first seen",
}

ATTACKS = ["DDoS", "Port Scan", "Brute Force", "Data Exfiltration", "C2 Beacon"]
CLASSES = ["Benign", *ATTACKS]


def _ln(rng, median, sigma, n):
    return rng.lognormal(np.log(median), sigma, n)


def _rows(rng, n, *, dur, out, inn, ports, conns, login, syn, reg, age=(0.3, 1.6)):
    duration = _ln(rng, *dur, n)
    bytes_out, bytes_in = _ln(rng, *out, n), _ln(rng, *inn, n)
    return np.column_stack([
        duration, bytes_out, bytes_in,
        1 + rng.poisson(ports, n), 1 + rng.poisson(_ln(rng, *conns, n)), rng.binomial(1, login, n),
        rng.beta(*syn, n), rng.beta(*reg, n), _ln(rng, *age, n),
    ]).round(4)


def generate(label: str, n: int, rng: np.random.Generator) -> np.ndarray:
    if label == "Benign":
        kinds = rng.choice(5, n, p=[0.80, 0.06, 0.06, 0.05, 0.03])
        normal = dict(dur=(4, 1.1), out=(4e3, 1.3), inn=(3e4, 1.5), ports=0.6,
                      conns=(6, 0.7), login=0.08, syn=(1.5, 20), reg=(2, 6), age=(40, 1.6))
        variants = [
            normal,
            {**normal, "dur": (60, 0.9), "out": (2e7, 1.1), "age": (120, 1.0)},  # backups
            {**normal, "reg": (12, 3), "out": (600, 0.5), "inn": (900, 0.5)},         # health checks
            {**normal, "login": 1.0, "conns": (4, 0.8), "dur": (300, 1.2)},           # remote admin sessions
            {**normal, "ports": 7, "conns": (40, 0.6), "syn": (3, 9)},                # inventory tools
        ]
        out = np.empty((n, len(FEATURES)))
        for i, spec in enumerate(variants):
            mask = kinds == i
            out[mask] = _rows(rng, int(mask.sum()), **spec)
        return out
    specs = {
        "DDoS": dict(dur=(1.2, 0.8), out=(900, 0.8), inn=(2.5e5, 1.1), ports=0.4,
                     conns=(420, 0.8), login=0.02, syn=(9, 2.5), reg=(3, 4)),
        "Port Scan": dict(dur=(0.4, 0.9), out=(300, 0.6), inn=(400, 0.7), ports=70,
                          conns=(110, 0.7), login=0.3, syn=(8, 3), reg=(4, 4)),
        "Brute Force": dict(dur=(2, 0.7), out=(1800, 0.6), inn=(2400, 0.6), ports=0.3,
                            conns=(45, 0.7), login=0.97, syn=(2, 12), reg=(5, 4)),
        "Data Exfiltration": dict(dur=(140, 0.9), out=(2.2e8, 1.0), inn=(3e4, 1.0), ports=0.3,
                                  conns=(4, 0.6), login=0.05, syn=(1.5, 20), reg=(2, 5)),
        "C2 Beacon": dict(dur=(0.7, 0.6), out=(380, 0.5), inn=(240, 0.5), ports=0.1,
                          conns=(14, 0.4), login=0.01, syn=(1.5, 15), reg=(30, 1.5)),
    }
    return _rows(rng, n, **specs[label])


def generate_novel(n: int, rng: np.random.Generator) -> np.ndarray:
    """Traffic outside every trained class: an hours-long, steady two-way tunnel to a familiar address."""
    return _rows(rng, n, dur=(20000, 0.3), out=(6e6, 0.4), inn=(6e6, 0.4), ports=3,
                 conns=(2, 0.3), login=0, syn=(1, 60), reg=(8, 8), age=(200, 0.5))


def dataset(seed: int = 7, benign: int = 20000, per_attack: int = 2500):
    rng = np.random.default_rng(seed)
    parts = [(generate(c, benign if c == "Benign" else per_attack, rng), c) for c in CLASSES]
    X = np.vstack([p for p, _ in parts])
    y = np.concatenate([np.full(len(p), c) for p, c in parts])
    return X, y
