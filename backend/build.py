"""Runs on Vercel while deploying: builds the dashboard and trains the starter model."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"


def run(*cmd, **env):
    subprocess.run(cmd, cwd=ROOT, env={**os.environ, **env}, check=True)


run("npm", "--prefix", str(FRONTEND), "ci", "--include=dev", "--no-fund", "--no-audit")
run("npm", "--prefix", str(FRONTEND), "run", "build")
shutil.rmtree(FRONTEND / "node_modules")  # only needed for building, and far too big to ship
run(sys.executable, "-m", "backend.app.ml.train", CYBERSENTINEL_MODELS=str(ROOT / "backend" / "models"))
