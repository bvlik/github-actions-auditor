"""CLI: audit GitHub Actions workflow files for security issues.

    gha-audit                       # audits .github/workflows/
    gha-audit path/to/workflow.yml  # a single file or directory
    gha-audit --list-rules          # show the rule catalog
    gha-audit --json                # machine-readable findings

Exit code is 1 when any HIGH finding is present, so it drops into CI.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from .models import Severity
from .rules import audit, catalog


def _iter_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            files.extend(sorted(path.rglob("*.yml")))
            files.extend(sorted(path.rglob("*.yaml")))
        elif path.is_file():
            files.append(path)
    return files


def _load(path: Path) -> object:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _print_rules() -> int:
    for rule_id, sev, title in catalog():
        print(f"  {rule_id}  {sev:<6}  {title}")
    return 0


def _run(paths: list[str], as_json: bool) -> int:
    files = _iter_files(paths)
    if not files:
        print("[REJECT] no workflow files found", file=sys.stderr)
        return 1

    results: dict[str, list] = {}
    worst = Severity.LOW
    total = 0
    for path in files:
        try:
            findings = audit(_load(path))
        except yaml.YAMLError as exc:
            print(f"[ERROR] {path}: invalid YAML: {exc}", file=sys.stderr)
            return 2
        if findings:
            results[str(path)] = findings
            total += len(findings)
            worst = max(worst, max(f.severity for f in findings))

    if as_json:
        payload = {
            str(p): [
                {"rule": f.rule_id, "severity": f.severity.name, "message": f.message,
                 "location": f.location}
                for f in fs
            ]
            for p, fs in results.items()
        }
        print(json.dumps(payload, indent=2))
        return 1 if worst >= Severity.HIGH else 0

    if not results:
        print(f"[PASS] {len(files)} workflow(s) audited, no issues found.")
        return 0
    for path, findings in results.items():
        print(f"\n{path}")
        for f in findings:
            where = f" ({f.location})" if f.location else ""
            print(f"  {f.severity.tag} {f.rule_id}{where}: {f.message}")
    print(f"\n{total} finding(s) across {len(results)} workflow(s).", file=sys.stderr)
    return 1 if worst >= Severity.HIGH else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gha-audit",
        description="Static security audit of GitHub Actions workflows.",
    )
    parser.add_argument("paths", nargs="*", default=[".github/workflows"],
                        help="workflow files or directories (default: .github/workflows)")
    parser.add_argument("--list-rules", action="store_true", help="list the rule catalog and exit")
    parser.add_argument("--json", action="store_true", help="emit findings as JSON")
    args = parser.parse_args(argv)

    if args.list_rules:
        return _print_rules()
    return _run(args.paths or [".github/workflows"], args.json)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
