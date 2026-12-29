"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .audit import audit_file, severity_at_least
from .policy import load_policy
from .report import to_json, to_markdown, to_rehash_csv, to_text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hashaudit", description="Audit a user-table export for weak, legacy and shared password hashes.")
    ap.add_argument("export", help="CSV, TSV, JSON or JSONL export of your own user table")
    ap.add_argument("--hash-col", help="column holding the password hash (auto-detected)")
    ap.add_argument("--id-col", help="column identifying the user (auto-detected)")
    ap.add_argument("--login-col", help="last-login timestamp column (auto-detected)")
    ap.add_argument("--stale-days", type=int, default=180, help="accounts idle longer than this need a reset, not rehash-on-login (default 180)")
    ap.add_argument("--policy", help="JSON file overriding the default OWASP cost minimums")
    ap.add_argument("--json", metavar="FILE", help="write the full JSON report")
    ap.add_argument("--md", metavar="FILE", help="write a Markdown summary")
    ap.add_argument("--plan", metavar="FILE", help="write the per-user rehash / reset plan as CSV")
    ap.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "never"], help="exit 1 at or above this severity (default high)")
    ap.add_argument("--version", action="version", version=f"hashaudit {__version__}")
    args = ap.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        result = audit_file(args.export, policy, id_col=args.id_col, hash_col=args.hash_col, login_col=args.login_col, stale_days=args.stale_days)
    except (OSError, ValueError) as exc:
        print(f"hashaudit: {exc}", file=sys.stderr)
        return 2

    sys.stdout.write(to_text(result))
    for target, render in ((args.json, to_json), (args.md, to_markdown), (args.plan, to_rehash_csv)):
        if target:
            Path(target).write_text(render(result), encoding="utf-8")
    if args.fail_on != "never" and severity_at_least(result.worst(), args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
