"""Loads the trained models, classifies flows and explains each decision."""
import joblib
import numpy as np

from .config import ANOMALY, BUILT_MODEL, CLOUD, LEARNING_THRESHOLD, MODEL_DIR
from .ml.features import FEATURES, LABELS
from .ml.train import ANOMALY_COLS, train


class Detector:
    def __init__(self):
        path = MODEL_DIR / "detector.joblib"
        if CLOUD and not path.exists():
            path = BUILT_MODEL
        bundle = joblib.load(path) if path.exists() else {}
        if bundle.get("features") != FEATURES:
            print("Training the starter model...")
            bundle = train()
        self.use(bundle)

    def use(self, b):
        self.clf, self.demo, self.live = b["clf"], b["demo"], b["live"]
        self.baseline, self.metrics = b["baseline"], b["metrics"]
        self.classes = [str(c) for c in self.clf.classes_]
        self.benign = self.classes.index("Benign")

    @property
    def learned(self) -> bool:
        return self.live is not None

    def _oddness(self, X, normal):
        """Above 0 means further from normal than the cutoff allows."""
        return normal["cutoff"] - normal["model"].score_samples(np.log1p(X[:, ANOMALY_COLS]))

    def classify(self, X: np.ndarray, threshold: float, simulated=False) -> list[tuple[str, float]]:
        """(label, confidence) per row. Real traffic is judged against what was learned here;
        until that exists, only near-certain matches with a known attack count."""
        normal = self.demo if simulated else self.live
        if normal is None:
            threshold = max(threshold, LEARNING_THRESHOLD)
        odd = self._oddness(X, normal) if normal else np.full(len(X), -1.0)
        out = []
        for p, s in zip(self.clf.predict_proba(X), odd):
            attack = 1 - p[self.benign]
            if attack >= threshold:
                best = max((i for i in range(len(p)) if i != self.benign), key=lambda i: p[i])
                out.append((self.classes[best], float(attack)))
            elif s > 0:
                out.append((ANOMALY, float(min(0.95, 0.6 + s / 200))))
            else:
                out.append(("Benign", float(p[self.benign])))
        return out

    def explain(self, x: np.ndarray, label: str, simulated=False) -> list[dict]:
        """Why: reset each feature to its normal value and see how much the verdict weakens."""
        trials = np.tile(x, (len(FEATURES) + 1, 1))
        for i in range(len(FEATURES)):
            trials[i + 1, i] = self.baseline[i]
        if label == ANOMALY:
            s = self._oddness(trials, self.demo if simulated else self.live)
        else:
            s = self.clf.predict_proba(trials)[:, self.classes.index(label)]
        drops = np.maximum(0, s[0] - s[1:])
        total = drops.sum() or 1
        return [{"feature": FEATURES[i], "label": LABELS[FEATURES[i]], "value": float(x[i]),
                 "normal": float(self.baseline[i]), "weight": float(drops[i] / total)}
                for i in np.argsort(-drops)[:4] if drops[i] > 0]
