#!/usr/bin/env bash
# Safe setup from an existing V8Box checkout. Never replaces source files or deletes volumes.
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -f package-lock.json || ! -f server.ts ]]; then
  echo "Run this installer from the existing V8Box repository checkout." >&2
  exit 1
fi
if ! command -v docker >/dev/null || ! docker compose version >/dev/null; then
  echo "Install Docker Engine and the Compose plugin first (or use the Node 24 Lite instructions)." >&2
  exit 1
fi
profile="${1:-lite}"
case "$profile" in lite) compose=docker-compose.lite.yml;; standard) compose=docker-compose.yml;; *) echo "Usage: ./install.sh [lite|standard]"; exit 1;; esac
if [[ ! -f .env ]]; then
  umask 077
  password="$(openssl rand -hex 24)"
  master="$(openssl rand -hex 32)"
  printf 'DOMAIN=localhost\nADMIN_PASSWORD=%s\nV8BOX_MASTER_KEY=%s\nV8BOX_BIND_ADDRESS=127.0.0.1\n' "$password" "$master" > .env
  echo "Created private .env. Read ADMIN_PASSWORD from it locally; retain V8BOX_MASTER_KEY securely."
fi
docker compose --env-file .env -f "$compose" up -d --build
echo "Started $profile profile. Check readiness at http://localhost:8080/ready and open /admin/login."
