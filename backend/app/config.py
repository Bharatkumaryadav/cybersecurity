"""Paths, assets and threat knowledge shared by the whole backend."""
import os
from pathlib import Path

from dotenv import load_dotenv

BACKEND = Path(__file__).resolve().parent.parent
load_dotenv(BACKEND.parent / ".env")

MONGODB_URI = os.getenv("MONGODB_URI", "").strip()
MONGODB_DB = os.getenv("MONGODB_DB", "").strip() or "cybersentinel"
DATA_DIR = BACKEND / "data"  # certificate for the device port
CLOUD = os.getenv("VERCEL") == "1"  # Vercel sets this itself
CRON_SECRET = os.getenv("CRON_SECRET", "").strip()  # proves the daily job really comes from Vercel
BUILT_MODEL = BACKEND / "models" / "detector.joblib"
# In the cloud only /tmp can be written to.
MODEL_DIR = Path(os.getenv("CYBERSENTINEL_MODELS") or ("/tmp/cybersentinel" if CLOUD else BACKEND / "models"))
AGENT_FILE = BACKEND.parent / "agent" / "cybersentinel_agent.py"
LAN = not CLOUD and os.getenv("CYBERSENTINEL_LAN") == "1"
LAN_PORT = int(os.getenv("CYBERSENTINEL_LAN_PORT", "8443"))
# Email account used to send password reset codes
SMTP_HOST, SMTP_PORT = os.getenv("SMTP_HOST", "").strip(), int(os.getenv("SMTP_PORT") or 587)
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "").strip()
if SMTP_HOST == "smtp.gmail.com":
    SMTP_PASSWORD = SMTP_PASSWORD.replace(" ", "")  # Google shows app passwords with spaces
SMTP_FROM = os.getenv("SMTP_FROM", "").strip() or SMTP_USER
SHARE = not CLOUD and os.getenv("CYBERSENTINEL_SHARE") == "1"  # let other computers open the dashboard itself
SHARE_PORT = int(os.getenv("CYBERSENTINEL_SHARE_PORT", "8444"))
DIST_DIR = BACKEND.parent / "frontend" / "dist"

# The pretend company network, used only while demo attacks are switched on.
ASSETS = [
    {"name": "Edge Firewall", "ip": "10.0.0.1", "kind": "firewall", "criticality": 0.9},
    {"name": "Web Server", "ip": "10.0.1.10", "kind": "server", "criticality": 0.8},
    {"name": "Auth Server", "ip": "10.0.1.20", "kind": "server", "criticality": 0.95},
    {"name": "Mail Gateway", "ip": "10.0.1.30", "kind": "server", "criticality": 0.7},
    {"name": "Customer DB", "ip": "10.0.2.10", "kind": "database", "criticality": 1.0},
    {"name": "File Storage", "ip": "10.0.2.20", "kind": "database", "criticality": 0.75},
    {"name": "Workstation 14", "ip": "10.0.3.14", "kind": "endpoint", "criticality": 0.4},
    {"name": "Workstation 27", "ip": "10.0.3.27", "kind": "endpoint", "criticality": 0.4},
]

LOGIN_PORTS = {21, 22, 23, 389, 445, 636, 993, 995, 1433, 3306, 3389, 5432, 5900, 5985}
LEARN_ROWS = 1500        # real flows to see before judging what is unusual here
LEARNING_THRESHOLD = 0.9  # until then, only raise alerts we are very sure about

DEFAULT_THRESHOLD = 0.6  # how sure the model must be before it raises an alert

ANOMALY = "Unknown Anomaly"
PHISHING = "Phishing"

# impact feeds severity scoring; mitre ids are MITRE ATT&CK techniques.
THREATS = {
    "DDoS": {
        "impact": 0.80, "mitre": "T1498", "tactic": "Impact",
        "what": "A flood of traffic meant to make a service unavailable.",
        "steps": ["Turn on rate limiting or upstream DDoS scrubbing for the target.",
                  "Block the source address at the edge firewall.",
                  "Check the target service is still answering normal users."],
    },
    "Port Scan": {
        "impact": 0.35, "mitre": "T1046", "tactic": "Discovery",
        "what": "Someone is probing many ports to learn which services are exposed.",
        "steps": ["Block the source if it is not an approved scanner.",
                  "Close or firewall any port that did not need to be reachable.",
                  "Watch for follow-up activity from the same address."],
    },
    "Brute Force": {
        "impact": 0.60, "mitre": "T1110", "tactic": "Credential Access",
        "what": "Repeated login attempts trying to guess a password.",
        "steps": ["Check whether any attempt from this source succeeded.",
                  "Lock or reset the targeted accounts and require MFA.",
                  "Block the source address."],
    },
    "Data Exfiltration": {
        "impact": 0.95, "mitre": "T1048", "tactic": "Exfiltration",
        "what": "An unusually large amount of data is leaving an internal host.",
        "steps": ["Isolate the internal host from the network.",
                  "Identify which files or tables were read before the transfer.",
                  "Block the destination and preserve logs for investigation."],
    },
    "C2 Beacon": {
        "impact": 0.85, "mitre": "T1071", "tactic": "Command and Control",
        "what": "A host is calling out at regular intervals, like malware checking in.",
        "steps": ["Isolate the internal host and capture memory if possible.",
                  "Find the process that opened the connection.",
                  "Block the destination and search other hosts for the same traffic."],
    },
    ANOMALY: {
        "impact": 0.30, "mitre": "-", "tactic": "Unclassified",
        "what": "Traffic that matches no known attack but is far from normal behaviour.",
        "steps": ["Compare with planned changes, backups or new software.",
                  "Inspect the flow and mark it as a false positive if it is expected."],
    },
    PHISHING: {
        "impact": 0.65, "mitre": "T1566", "tactic": "Initial Access",
        "what": "A message that tries to trick someone into giving up credentials or money.",
        "steps": ["Remove the message from all mailboxes that received it.",
                  "Ask recipients whether they clicked; reset passwords if they did.",
                  "Block the linked domain at the mail gateway and DNS."],
    },
}

SEVERITIES = ["Critical", "High", "Medium", "Low"]
STATUSES = ["Open", "Investigating", "Resolved", "False Positive"]


def severity(threat: str, confidence: float, criticality: float, count: int) -> tuple[int, str]:
    """Risk score 0-100: impact 45%, confidence 25%, asset value 20%, repetition 10%."""
    score = 100 * (0.45 * THREATS[threat]["impact"] + 0.25 * confidence
                   + 0.20 * criticality + 0.10 * min(1, count / 20))
    label = "Critical" if score >= 85 else "High" if score >= 70 else "Medium" if score >= 45 else "Low"
    return round(score), label
