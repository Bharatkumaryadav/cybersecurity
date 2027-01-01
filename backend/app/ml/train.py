"""Train the detection models.

    python -m app.ml.train                    # starter model
    python -m app.ml.train --csv flows.csv    # your own labelled data

The starter model learns attacks from generated examples. Once CyberSentinel has
seen enough real traffic it calls train(real=...) to learn what is normal here.
The CSV needs the FEATURES columns plus `label` (Benign or a name from ATTACKS).
"""
import argparse
import csv
import json
import os
import time

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.mixture import GaussianMixture
from sklearn.model_selection import train_test_split

from ..config import DEFAULT_THRESHOLD, MODEL_DIR
from .features import CLASSES, FEATURES, dataset

# peer_age only ever grows, so "older than last week" must not count as unusual.
ANOMALY_COLS = [i for i, f in enumerate(FEATURES) if f != "peer_age"]


def load_csv(path: str):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows or (missing := [c for c in [*FEATURES, "label"] if c not in rows[0]]):
        raise SystemExit(f"CSV is empty or missing columns: {missing if rows else 'all'}")
    y = np.array([r["label"] for r in rows])
    if unknown := set(y) - set(CLASSES):
        raise SystemExit(f"Unknown labels {sorted(unknown)}. Use: {CLASSES}")
    if "Benign" not in y or len(set(y)) < 2:
        raise SystemExit("Need Benign rows and at least one attack label.")
    return np.array([[float(r[c]) for c in FEATURES] for r in rows]), y


def learn_normal(X, k, quantile, margin=0.0):
    """Learns how normal measurements move together; anything very unlikely is an anomaly."""
    Z = np.log1p(X[:, ANOMALY_COLS])
    model = GaussianMixture(k, reg_covar=1e-2, random_state=7).fit(Z)
    return {"model": model, "cutoff": float(np.quantile(model.score_samples(Z), quantile)) - margin}


def train(csv_path: str | None = None, real: np.ndarray | None = None) -> dict:
    X, y = load_csv(csv_path) if csv_path else dataset()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, stratify=y, random_state=7)
    demo = learn_normal(Xtr[ytr == "Benign"], 8, 0.0002)
    weight, live, real_test = np.ones(len(ytr)), None, None
    if real is not None:
        cut = int(len(real) * 0.75)  # learn from the older part, test on the newest
        seen, real_test = real[:cut], real[cut:]
        live = learn_normal(seen, 6, 0.001, margin=8.0)
        Xtr, ytr = np.vstack([Xtr, seen]), np.concatenate([ytr, np.full(cut, "Benign")])
        weight = np.concatenate([weight, np.full(cut, 3.0)])

    clf = RandomForestClassifier(n_estimators=80, min_samples_leaf=3, random_state=7,
                                 n_jobs=max(1, (os.cpu_count() or 2) // 2)).fit(Xtr, ytr, sample_weight=weight)
    clf.n_jobs = 1  # live batches are small; threads would only add overhead
    b = list(clf.classes_).index("Benign")

    def verdicts(rows):  # the way it is used live: an alert needs DEFAULT_THRESHOLD confidence
        p = clf.predict_proba(rows)
        return np.where(1 - p[:, b] >= DEFAULT_THRESHOLD,
                        np.delete(clf.classes_, b)[np.delete(p, b, axis=1).argmax(1)], "Benign")

    pred = verdicts(Xte)
    names = [c for c in CLASSES if c in clf.classes_]
    rep = classification_report(yte, pred, labels=names, output_dict=True, zero_division=0)
    attack, flagged = yte != "Benign", pred != "Benign"
    metrics = {
        "source": "your CSV" if csv_path else "generated", "trained_at": time.time(), "test_rows": len(Xte),
        "accuracy": float((pred == yte).mean()), "detection_rate": float(flagged[attack].mean()),
        "false_positive_rate": float(flagged[~attack].mean()),
        "real_rows": 0 if real is None else len(real),
        "real_false_alarms": None if real is None else float(
            ((verdicts(real_test) != "Benign") | _odd(live, real_test)).mean()),
        "classes": [{"name": c, "precision": rep[c]["precision"], "recall": rep[c]["recall"],
                     "rows": int(rep[c]["support"])} for c in names],
        "importance": sorted(({"feature": f, "value": float(v)} for f, v in
                              zip(FEATURES, clf.feature_importances_)), key=lambda d: -d["value"]),
    }
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {"features": FEATURES, "clf": clf, "demo": demo, "live": live, "baseline": np.median(seen if real is not None else Xtr[ytr == "Benign"], axis=0),
              "metrics": metrics}
    joblib.dump(bundle, MODEL_DIR / "detector.tmp")
    (MODEL_DIR / "detector.tmp").replace(MODEL_DIR / "detector.joblib")
    return bundle


def _odd(normal, X):
    return normal["model"].score_samples(np.log1p(X[:, ANOMALY_COLS])) < normal["cutoff"]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv")
    m = train(ap.parse_args().csv)["metrics"]
    print(f"Trained on {m['source']} data, tested on {m['test_rows']} unseen rows")
    print(f"accuracy {m['accuracy']:.1%} | attacks caught {m['detection_rate']:.1%} | "
          f"false alarms {m['false_positive_rate']:.2%}")
    print(json.dumps({c["name"]: {"precision": round(c["precision"], 3), "recall": round(c["recall"], 3)} for c in m["classes"]}, indent=1))
