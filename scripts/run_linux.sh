#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"

backend_only=false
frontend_only=false
for arg in "$@"; do
  case "$arg" in
    --backend) backend_only=true ;;
    --frontend) frontend_only=true ;;
  esac
done

echo "Starting Tor Traffic Analysis System (Linux)"

if [ "$frontend_only" = false ]; then
  echo "Setting up backend..."
  cd "$ROOT/backend"
  python3 -m venv venv || true
  . "./venv/bin/activate"
  pip install --upgrade pip
  pip install -r requirements.txt
  echo "Launching backend API..."
  PAGER=cat nohup python main.py >/tmp/backend.log 2>&1 &
fi

if [ "$backend_only" = false ]; then
  echo "Setting up frontend..."
  cd "$ROOT/frontend"
  if [ ! -d node_modules ]; then
    npm install
  fi
  echo "Launching frontend dev server..."
  nohup npm run dev >/tmp/frontend.log 2>&1 &
fi

echo "Backend: http://localhost:8000  Frontend: http://localhost:3000"
