#!/bin/sh
# Starts everything on this computer only.
cd "$(dirname "$0")/backend" || exit 1
[ -x .venv/bin/python ] && [ -f ../frontend/dist/index.html ] || { echo "Run ./setup.sh first."; exit 1; }
[ -n "$MONGODB_URI" ] || grep -qE '^MONGODB_URI=.+' ../.env 2>/dev/null || { echo "No database yet: open .env and set MONGODB_URI, then run this again."; exit 1; }
echo "CyberSentinel: http://127.0.0.1:${PORT:-8000}   (Ctrl+C to stop)"
exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port "${PORT:-8000}" --log-level warning
