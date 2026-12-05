#!/usr/bin/env bash
# NetSentry - push local changes to GitHub with a single command.
#
#   bash sync.sh                    # default message
#   bash sync.sh "fix: parser bug"  # your own message
#   make sync M="fix: parser bug"
#
# What it does: stages all tracked/untracked changes (.gitignore is respected
# as usual - .env, data/, logs/, *.db and *.pcap are never added), creates a
# commit and pushes the current branch to origin.
set -euo pipefail

cd "$(dirname "$0")"

branch="$(git rev-parse --abbrev-ref HEAD)"
msg="${1:-chore: sync local changes}"

git add -A

if git diff --cached --quiet; then
  echo "No changes - skipping commit/push."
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
