"""Auto-push watcher: git commit + push as soon as the folder changes.

No extra dependency - it polls `git status --porcelain`, so .gitignore rules are
respected automatically (data/, logs/, .env, *.db and *.pcap are never staged).

    python autopush.py                 # default: 2s poll, 2.5s debounce
    python autopush.py --once          # check + push once, then exit
    make watch                         # same as default

If the push fails the commit stays local and the watcher retries every `--retry`
seconds; it also prints git's error together with the direct fix.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def stamp() -> str:
    return datetime.now().strftime("%H:%M:%S")


def log(message: str) -> None:
    print(f"[{stamp()}] {message}", flush=True)


def git(*args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=check
    )


def status() -> str:
    # Do not strip the leading space: porcelain's first column is the status.
    return git("status", "--porcelain").stdout.rstrip("\n")


def branch() -> str:
    return git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip() or "master"


def unpushed() -> int:
    result = git("rev-list", "--count", "@{u}..HEAD")
    if result.returncode != 0:
        return 0
    try:
        return int(result.stdout.strip())
    except ValueError:
        return 0


def explain(stderr: str, br: str) -> list[str]:
    """Turn git stderr into a direct fix so you never have to guess after a failure."""
    text = stderr.lower()
    hints: list[str] = []
    if any(k in text for k in ("non-fast-forward", "rejected", "fetch first")):
        hints.append(
            "There are new commits on the remote. Run `git pull --rebase` - the watcher "
            "pushes by itself on the next change."
        )
    if any(k in text for k in ("authentication failed", "could not read username",
                               "permission denied", "403", "invalid username")):
        hints.append(
            "GitHub auth failed. Check `gh auth status`, then run `gh auth login` "
            "(repo + workflow scope)."
        )
    if any(k in text for k in ("could not resolve host", "unable to access",
                               "timed out", "connection refused", "network")):
        hints.append(
            "GitHub is unreachable (network). Check the internet connection; "
            "the watcher keeps retrying by itself."
        )
    if "no upstream" in text or "has no upstream branch" in text:
        hints.append(f"No upstream is set: `git push -u origin {br}`.")
    if "index.lock" in text:
        hints.append(
            "Another git command is currently running (.git/index.lock). "
            "Wait for it to finish."
        )
    if "please tell me who you are" in text or "unable to auto-detect email" in text:
        hints.append('Set your git identity: `git config user.name "..."` and `git config user.email "..."`.')
    if not hints:
        hints.append("git push failed - the full error (stderr) is above.")
    return hints


def report_failure(step: str, result: subprocess.CompletedProcess[str], br: str) -> None:
    print("", flush=True)
    print("!" * 72, flush=True)
    log(f"{step} FAILED (exit {result.returncode})")
    stderr = (result.stderr or result.stdout or "").strip()
    for line in stderr.splitlines() or ["(git produced no error output)"]:
        print(f"    {line}", flush=True)
    print("  Fix:", flush=True)
    for hint in explain(stderr, br):
        print(f"    - {hint}", flush=True)
    print("!" * 72, flush=True)
    print("", flush=True)


def push(br: str) -> bool:
    result = git("push", "origin", br)
    if result.returncode != 0:
        report_failure("push", result, br)
        return False
    log(f"pushed {br} -> origin ({git('rev-parse', '--short', 'HEAD').stdout.strip()})")
    return True


def sync_once(br: str, message: str | None) -> bool:
    changes = status()
    if not changes.strip():
        return True

    files = [line[3:] for line in changes.splitlines() if line.strip()]
    log(f"{len(files)} change(s) detected: {', '.join(files[:6])}{' ...' if len(files) > 6 else ''}")

    add = git("add", "-A")
    if add.returncode != 0:
        report_failure("git add", add, br)
        return False

    if git("diff", "--cached", "--quiet").returncode == 0:
        log("Nothing worth staging (only ignored files changed).")
        return True

    commit_message = message or f"auto: sync {len(files)} file(s) at {stamp()}"
    commit = git("commit", "-m", commit_message)
    if commit.returncode != 0:
        report_failure("commit", commit, br)
        return False
    log(f"commit: {commit_message}")

    return push(br)


def main() -> int:
    parser = argparse.ArgumentParser(description="NetSentry auto-push watcher")
    parser.add_argument("--interval", type=float, default=2.0, help="poll interval seconds")
    parser.add_argument("--debounce", type=float, default=2.5, help="wait for file writes to settle")
    parser.add_argument("--retry", type=float, default=30.0, help="failed push retry seconds")
    parser.add_argument("--message", default=None, help="fixed commit message")
    parser.add_argument("--once", action="store_true", help="sync once and exit")
    args = parser.parse_args()

    if git("rev-parse", "--is-inside-work-tree").returncode != 0:
        print(f"ERROR: {ROOT} is not a git repository.", file=sys.stderr)
        return 2

    br = branch()
    last_status = status()
    last_attempt = 0.0

    if args.once:
        return 0 if sync_once(br, args.message) else 1

    log(f"watching {ROOT} on branch {br} (poll {args.interval}s, debounce {args.debounce}s)")
    log("press Ctrl+C to stop")

    # Push any changes that are already pending at startup right away.
    if last_status:
        log(f"pending changes found - {len(last_status.splitlines())} file(s)")
        sync_once(br, args.message)
        last_attempt = time.monotonic()
        last_status = status()

    try:
        while True:
            time.sleep(args.interval)
            current = status()

            if current != last_status:
                time.sleep(args.debounce)
                settled = status()
                if settled != current:
                    last_status = settled
                    continue
                if sync_once(br, args.message):
                    last_attempt = time.monotonic()
                last_status = status()
                continue

            if current:
                continue

            # After a failed push the commit stays local; retry it.
            if unpushed() and time.monotonic() - last_attempt >= args.retry:
                last_attempt = time.monotonic()
                push(br)
    except KeyboardInterrupt:
        log("watcher stopped.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
