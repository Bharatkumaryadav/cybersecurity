#!/bin/sh
# One-time setup: installs packages, trains the models, builds the dashboard.
set -e
cd "$(dirname "$0")"
PY=""
for c in python3.13 python3.12 python3.11 python3; do
  if command -v "$c" >/dev/null && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then PY=$c; break; fi
done
[ -n "$PY" ] || { echo "Python 3.11 or newer is needed: https://www.python.org/downloads/"; exit 1; }
command -v npm >/dev/null || { echo "Node.js 20.19 or newer is needed: https://nodejs.org/"; exit 1; }
[ -d backend/.venv ] || "$PY" -m venv backend/.venv
echo "Installing Python packages..."; backend/.venv/bin/pip install -q --disable-pip-version-check -r backend/requirements.txt
echo "Training the models...";        (cd backend && .venv/bin/python -m app.ml.train)
echo "Building the dashboard...";     (cd frontend && npm ci --no-fund --no-audit && npm run build)
[ -f .env ] || { cp .env.example .env; chmod 600 .env; }
echo
if grep -qE '^MONGODB_URI=.+' .env; then echo "Done. Start it with ./start.sh"
else echo "Done. Next: open .env, set MONGODB_URI to your MongoDB address, then run ./start.sh"; fi
