"""Command-line utilities for the AgentShield policy gateway.

Usage:
    python -m backend.cli lint backend/policies/default.yaml
    python -m backend.cli hash backend/policies/default.yaml

The linter is a pure function of the policy, so it runs in CI without a
database, a server, or any network access.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from .gateway import lint_policy, load_policy

_LEVEL_ORDER = {"error": 0, "warning": 1, "info": 2}


def _cmd_lint(args: argparse.Namespace) -> int:
    path = Path(args.path)
    try:
        policy = load_policy(path)
    except Exception as exc:  # noqa: BLE001 - reported to the operator
        print(f"invalid policy: {exc}", file=sys.stderr)
        return 2

    issues = lint_policy(policy)
    for issue in issues:
        print(f"{issue.level:7} {issue.rule_id:10} {issue.message}")
        if issue.hint:
            print(f"        hint: {issue.hint}")

    errors = sum(1 for issue in issues if issue.level == "error")
    warnings = sum(1 for issue in issues if issue.level == "warning")
    print(
        f"\n{policy.id} v{policy.version}: {len(policy.rules)} rules, "
        f"{errors} error(s), {warnings} warning(s)"
    )
    return 1 if errors else 0


def _cmd_hash(args: argparse.Namespace) -> int:
    path = Path(args.path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(digest)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    lint = sub.add_parser("lint", help="validate a policy and report lint issues")
    lint.add_argument("path", help="path to the policy YAML file")
    lint.set_defaults(func=_cmd_lint)

    digest = sub.add_parser("hash", help="print the SHA-256 of a policy file")
    digest.add_argument("path", help="path to the policy YAML file")
    digest.set_defaults(func=_cmd_hash)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
