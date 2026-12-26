#!/bin/sh
set -eu
cd /app
expected="$(sha256sum package-lock.json | cut -d ' ' -f1)"
if [ ! -f node_modules/.v8box-lock ] || [ "$(cat node_modules/.v8box-lock)" != "$expected" ]; then
  npm ci --omit=dev --no-audit --no-fund --ignore-scripts
  printf '%s\n' "$expected" > node_modules/.v8box-lock
fi
exec "$@"
