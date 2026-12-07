#!/usr/bin/env sh
set -eu
REMOTE="${1:-}"
if [ -z "$REMOTE" ]; then echo "Usage: $0 git@codefloe.com:USER/vaultsync.git" >&2; exit 2; fi
if [ ! -d .git ]; then git init; git branch -M main; fi
git add .
if ! git diff --cached --quiet; then git commit -m "Initial VaultSync 0.1.0-alpha"; fi
if git remote get-url origin >/dev/null 2>&1; then git remote set-url origin "$REMOTE"; else git remote add origin "$REMOTE"; fi
git push -u origin main
