"""Phishing detection: readable signals feeding a small logistic regression.

Training messages are generated from templates, so treat the score as a triage
aid. Every verdict lists the signals behind it.
"""
import difflib
import random
import re
from urllib.parse import urlparse

import numpy as np
from sklearn.linear_model import LogisticRegression

BRANDS = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook", "instagram",
          "linkedin", "dropbox", "docusign", "chase", "wellsfargo", "dhl", "fedex"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rb.gy"}
RISKY_TLDS = {"zip", "xyz", "top", "click", "tk", "ml", "gq", "cf", "ga", "work", "support", "rest"}
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.I)
LEET = str.maketrans("013457", "oleast")

SIGNALS = {
    "lookalike": "Link imitates a well-known brand",
    "ip_link": "Link uses a raw IP address instead of a name",
    "risky_tld": "Link ends in a domain type often abused",
    "shortener": "Link hides its destination behind a shortener",
    "odd_link": "Link has an unusual structure (@ sign, many dots or hyphens)",
    "insecure": "Link is not encrypted (http)",
    "urgency": "Pushes you to act quickly",
    "threat": "Threatens a loss or account closure",
    "credentials": "Asks for a password, code or payment details",
    "money": "Mentions a prize, refund, invoice or gift card",
    "generic": "Generic greeting instead of your name",
}
PATTERNS = {
    "urgency": r"\b(urgent|immediately|right away|within \d+ (?:hours?|minutes?)|act now|asap|final (?:notice|warning)|expires? (?:today|soon))\b",
    "threat": r"\b(suspend(?:ed)?|(?:be|been) (?:locked|closed|deactivated|terminated|limited)|unusual (?:activity|sign-?in)|legal action|lose access)\b",
    "credentials": r"\b(?:(?:verify|confirm|update|enter|provide|validate)\b.{0,40}\b(?:password|account|identity|card|bank|billing|credentials|details|ssn|code|login))\b",
    "money": r"\b(gift cards?|you(?:'ve| have) won|prize|refund|wire transfer|overdue invoice|lottery|bitcoin|crypto wallet|reward)\b",
    "generic": r"\bdear (?:customer|user|client|member|sir|account holder|valued \w+)\b",
}


def _link_signals(url: str) -> set[str]:
    try:
        u = urlparse(url if "://" in url else "http://" + url)
        host = (u.hostname or "").lower()
    except ValueError:
        return {"odd_link"}
    found = set()
    parts = host.split(".")
    if re.fullmatch(r"[\d.]+", host) or ":" in host:
        return {"ip_link"} | ({"insecure"} if u.scheme == "http" else set())
    main = parts[-2] if len(parts) > 1 else host
    if main not in BRANDS:
        tokens = [t for t in re.split(r"[.\-]", host) if t]
        for t in tokens:
            if any(b == t or b == t.translate(LEET) or
                   (len(t) > 4 and difflib.SequenceMatcher(None, b, t).ratio() >= 0.88) for b in BRANDS):
                found.add("lookalike")
    if parts[-1] in RISKY_TLDS:
        found.add("risky_tld")
    if host in SHORTENERS:
        found.add("shortener")
    if "@" in u.netloc or host.count(".") >= 4 or host.count("-") >= 3 or host.startswith("xn--"):
        found.add("odd_link")
    if url.lower().startswith("http://"):
        found.add("insecure")
    return found


def extract(text: str) -> tuple[set[str], list[dict]]:
    links, found = [], set()
    for url in list(dict.fromkeys(URL_RE.findall(text)))[:20]:
        s = _link_signals(url)
        links.append({"url": url[:300], "signals": [SIGNALS[x] for x in sorted(s)]})
        found |= s
    for name, pat in PATTERNS.items():
        if re.search(pat, text, re.I | re.S):
            found.add(name)
    return found, links


def _corpus(n=1500):
    r = random.Random(7)
    bad_links = ["http://paypa1-secure.xyz/login", "http://198.51.100.7/verify", "https://bit.ly/3xYz",
                 "http://microsoft.account-check.top/reset", "https://amaz0n-support.click/refund",
                 "http://secure-login-update-bank.com/a", "https://login.portal-check.com/session", ""]
    bad = ["Dear customer,", "Your account will be suspended.", "Act now, within 24 hours.",
           "Please verify your password to continue.", "You have won a prize.", "We noticed unusual activity.",
           "Confirm your billing details.", "Buy gift cards and send me the codes.", "This is the final notice."]
    good_links = ["https://github.com/team/repo/pull/12", "https://docs.google.com/document/d/abc",
                  "https://www.amazon.com/orders", "https://intranet.example.com/wiki",
                  "http://intranet.example.com/menu", "", "", ""]
    good = ["Hi Sam,", "Notes from today's meeting are attached.", "Lunch is at noon on Friday.",
            "Can you review my pull request?", "Your order has shipped.", "The build finished without errors.",
            "See you at the workshop next week.", "Thanks for the update.", "Here is the agenda."]
    noise = ["This is urgent, can you look today?", "The invoice is attached; your refund was processed.",
             "Please update your account details in the HR portal.", "Dear customer, thank you for your order."]
    texts, y = [], []
    for _ in range(n):
        texts.append(" ".join(r.sample(bad, r.randint(2, 4)) + r.sample(good, r.randint(0, 2)) + [r.choice(bad_links)]))
        y.append(1)
        texts.append(" ".join(r.sample(good, r.randint(2, 4)) + ([r.choice(noise)] if r.random() < .3 else [])
                              + [r.choice(good_links)]))
        y.append(0)
    return texts, y


class PhishingDetector:
    names = list(SIGNALS)

    def __init__(self):
        texts, y = _corpus()
        self.model = LogisticRegression().fit(np.array([self._vec(extract(t)[0]) for t in texts]), y)

    def _vec(self, found):
        return [float(n in found) for n in self.names]

    def analyze(self, text: str) -> dict:
        found, links = extract(text)
        p = float(self.model.predict_proba([self._vec(found)])[0][1])
        coef = dict(zip(self.names, self.model.coef_[0]))
        verdict = "Phishing" if p >= 0.8 else "Suspicious" if p >= 0.45 else "Looks safe"
        return {"probability": round(min(p, 0.99), 4), "verdict": verdict, "links": links,
                "signals": [{"name": SIGNALS[n], "weight": round(float(coef[n]), 2)}
                            for n in sorted(found, key=lambda n: -coef[n])]}
