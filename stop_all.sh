#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$ROOT_DIR/logs"

for name in backend frontend design; do
  pid_file="$LOG_DIR/${name}.pid"
  if [[ -f "$pid_file" ]]; then
    pid="$(cat "$pid_file")"
    if kill -0 "$pid" 2>/dev/null; then
      echo "Stopping $name (PID $pid)..."
      pkill -P "$pid" 2>/dev/null || true
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$pid_file"
  fi
done

# Kill any orphaned child vite/uvicorn processes left over from npm subshells
pkill -f "vite.*--port 5200" 2>/dev/null || true
pkill -f "vite.*--port 5201" 2>/dev/null || true
pkill -f "uvicorn.*--port 8091" 2>/dev/null || true

echo "Done. (PostgreSQL container left running; stop with: docker compose -f infra/docker-compose.yml down)"
