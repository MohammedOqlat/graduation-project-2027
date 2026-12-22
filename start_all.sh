#!/usr/bin/env bash
# SCANIX - start all 5 services in this terminal. Press Ctrl+C to stop them all.
cd "$(dirname "$0")" || exit 1

PY=python3
command -v python3 >/dev/null || PY=python

# when this script ends, stop every service it started
trap 'kill $(jobs -p) 2>/dev/null' EXIT
trap 'exit' INT TERM

for service in detection analysis dashboard remediation gateway; do
    (cd "$service" && exec "$PY" main.py) &
done

echo "Gateway test page: http://127.0.0.1:8004/docs"
echo "Dashboard:         http://127.0.0.1:8002"
wait
