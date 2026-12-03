"""Auto-push watcher: folder me change hote hi git commit + push.

Koi extra dependency nahi - `git status --porcelain` ko poll karta hai, isliye
.gitignore ke rules khud hi respect hote hain (data/, logs/, .env, *.db, *.pcap
kabhi stage nahi honge).

    python autopush.py                 # default: 2s poll, 2.5s debounce
    python autopush.py --once          # bas ek baar check + push karke exit
    make watch                         # same as default

Push fail ho to commit local rehta hai aur watcher har `--retry` seconds me
dobara try karta hai; error ke saath seedha fix bhi print hota hai.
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
    # Leading space mat kaato: porcelain ka pehla column hi status hai.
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
    """git stderr ko seedhe fix me badlo, taaki fail hone par guess na karna pade."""
    text = stderr.lower()
    hints: list[str] = []
    if any(k in text for k in ("non-fast-forward", "rejected", "fetch first")):
        hints.append(
            "Remote par naye commits hain. `git pull --rebase` chalao - "
            "agla change aane par watcher khud push kar dega."
        )
    if any(k in text for k in ("authentication failed", "could not read username",
                               "permission denied", "403", "invalid username")):
        hints.append(
            "GitHub auth fail. `gh auth status` dekho, phir `gh auth login` "
            "(repo + workflow scope) chalao."
        )
    if any(k in text for k in ("could not resolve host", "unable to access",
                               "timed out", "connection refused", "network")):
        hints.append(
            "GitHub reachable nahi (network). Internet check karo; "
            "watcher apne aap retry karta rahega."
        )
    if "no upstream" in text or "has no upstream branch" in text:
        hints.append(f"Upstream set nahi hai: `git push -u origin {br}`.")
    if "index.lock" in text:
        hints.append(
            "Koi dusra git command abhi chal raha hai (.git/index.lock). "
            "Uske khatam hone ka wait karo."
        )
    if "please tell me who you are" in text or "unable to auto-detect email" in text:
        hints.append('Git identity set karo: `git config user.name "..."` aur `git config user.email "..."`.')
    if not hints:
        hints.append("git push fail hua - poori error (stderr) upar hai.")
    return hints


def report_failure(step: str, result: subprocess.CompletedProcess[str], br: str) -> None:
    print("", flush=True)
    print("!" * 72, flush=True)
    log(f"{step} FAIL hua (exit {result.returncode})")
    stderr = (result.stderr or result.stdout or "").strip()
    for line in stderr.splitlines() or ["(git ne koi error output nahi diya)"]:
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
    log(f"{len(files)} change mile: {', '.join(files[:6])}{' ...' if len(files) > 6 else ''}")

    add = git("add", "-A")
    if add.returncode != 0:
        report_failure("git add", add, br)
        return False

    if git("diff", "--cached", "--quiet").returncode == 0:
        log("Stage karne layak kuch nahi (sirf ignored files badle).")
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
    parser.add_argument("--debounce", type=float, default=2.5, help="file write shant hone ka wait")
    parser.add_argument("--retry", type=float, default=30.0, help="failed push retry seconds")
    parser.add_argument("--message", default=None, help="fixed commit message")
    parser.add_argument("--once", action="store_true", help="ek baar sync karke exit")
    args = parser.parse_args()

    if git("rev-parse", "--is-inside-work-tree").returncode != 0:
        print(f"ERROR: {ROOT} git repository nahi hai.", file=sys.stderr)
        return 2

    br = branch()
    last_status = status()
    last_attempt = 0.0

    if args.once:
        return 0 if sync_once(br, args.message) else 1

    log(f"watching {ROOT} on branch {br} (poll {args.interval}s, debounce {args.debounce}s)")
    log("rokne ke liye Ctrl+C dabao")

    # Start hote waqt jo changes pehle se pade hain, unhe turant push karo.
    if last_status:
        log(f"pending changes mile - {len(last_status.splitlines())} file(s)")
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

            # Push fail hone ke baad commit local reh jaata hai; usse retry karo.
            if unpushed() and time.monotonic() - last_attempt >= args.retry:
                last_attempt = time.monotonic()
                push(br)
    except KeyboardInterrupt:
        log("watcher band.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
