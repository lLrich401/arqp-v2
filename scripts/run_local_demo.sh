#!/usr/bin/env bash
set -euo pipefail
python examples/server.py &
SERVER_PID=$!
sleep 1
python examples/client.py
kill $SERVER_PID || true
