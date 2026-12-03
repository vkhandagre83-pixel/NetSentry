#!/usr/bin/env bash
# NetSentry - ek command mein local changes GitHub par.
#
#   bash sync.sh                    # default message
#   bash sync.sh "fix: parser bug"  # apna message
#   make sync M="fix: parser bug"
#
# Kya karta hai: saare tracked/untracked changes stage karta hai (.gitignore
# waise hi respect hota hai - .env, data/, logs/, *.db, *.pcap kabhi add nahi
# honge), commit banata hai aur current branch ko origin par push karta hai.
set -euo pipefail

cd "$(dirname "$0")"

branch="$(git rev-parse --abbrev-ref HEAD)"
msg="${1:-chore: sync local changes}"

git add -A

if git diff --cached --quiet; then
  echo "Kuch change nahi hai - commit/push skip."
  exit 0
fi

echo "Staged files:"
git diff --cached --name-status | sed 's/^/  /'

git commit -m "$msg"

if git rev-parse --abbrev-ref --symbolic-full-name '@{u}' >/dev/null 2>&1; then
  git push origin "$branch"
else
  git push -u origin "$branch"
fi

echo "Done: $branch -> origin (commit $(git rev-parse --short HEAD))"
