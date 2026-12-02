#!/bin/sh
# REA cloud entrypoint: one durable volume, image-owned releases.
set -eu
SEED="${RF_SEED_DIR:-/opt/rea-seed}"
PROJECT="${RF_PROJECT_ROOT:-/var/forge/project}"
DATA="${RF_DATA_DIR:-/var/forge/runtime}"
PORT="${PORT:-8000}"
case "$PORT" in ''|*[!0-9]*) echo 'PORT must be numeric' >&2; exit 2 ;; esac
if [ ! -f "$SEED/engine/restore_database.py" ]; then
  echo 'Seed archive is missing the reconstruction engine' >&2
  exit 1
fi
mkdir -p "$PROJECT" "$DATA"
if [ ! -f "$PROJECT/engine/restore_database.py" ]; then
  if [ -n "$(ls -A "$PROJECT")" ]; then
    echo 'Project directory contains unknown data; refusing to overwrite' >&2
    exit 1
  fi
  echo 'REA: seeding original preserved project onto durable storage'
  cp -a "$SEED/." "$PROJECT/"
else
  # Update shipped application/engine code on each release without deleting or
  # reinitializing generated C++, SQLite evidence, user uploads, or job history.
  echo 'REA: applying versioned application code'
  for dir in web engine tests ghidra_scripts; do
    if [ -d "$SEED/$dir" ]; then
      mkdir -p "$PROJECT/$dir"
      cp -a "$SEED/$dir/." "$PROJECT/$dir/"
    fi
  done
fi
mkdir -p "$PROJECT/analysis" "$PROJECT/validation" "$DATA/uploads" "$DATA/exports"
if [ ! -f "$PROJECT/analysis/functions.sqlite" ]; then
  if [ -f "$PROJECT/analysis/functions.sqlite.xz" ] && [ -f "$PROJECT/analysis/functions.sqlite.sha256" ]; then
    echo 'REA: restoring SHA-256-verified SQLite database'
    python "$PROJECT/engine/restore_database.py" --project "$PROJECT"
  else
    echo 'REA: starting with an empty workspace; upload an ELF64 binary to initialize a project'
  fi
fi
# No accounts or tokens. Restrict access at the network/proxy layer when hosted.
export RF_PROJECT_ROOT="$PROJECT" RF_DATA_DIR="$DATA"
cd "$PROJECT"
echo "REA: serving on port $PORT"
exec uvicorn web.server:app --host 0.0.0.0 --port "$PORT" --workers 1