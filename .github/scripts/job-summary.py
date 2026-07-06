#!/usr/bin/env python3
"""Write a per-job finding count into GITHUB_STEP_SUMMARY."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def count_report(path: Path) -> int:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)

    name = path.name
    if name == "semgrep.json":
        return len(data.get("results", []))
    if name == "gitleaks.json":
        return len(data) if isinstance(data, list) else len(data.get("findings", []))
    if name.startswith("trivy"):
        total = 0
        for result in data.get("Results", []):
            total += len(result.get("Vulnerabilities", []) or [])
            total += len(result.get("Misconfigurations", []) or [])
            total += len(result.get("Secrets", []) or [])
        return total
    if name == "bandit.json":
        return len(data.get("results", []))
    if name == "npm-audit.json":
        metadata = data.get("metadata", {}).get("vulnerabilities", {})
        if metadata:
            return sum(
                metadata.get(key, 0)
                for key in ("info", "low", "moderate", "high", "critical")
            )
        return len(data.get("vulnerabilities", {}))
    if name == "hadolint.json":
        return len(data) if isinstance(data, list) else 0
    if name == "eslint-security.json":
        if isinstance(data, list):
            return sum(len(file.get("messages", [])) for file in data)
        return 0
    return 0


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: job-summary.py <title> <report.json> [report2.json ...]", file=sys.stderr)
        return 1

    title = sys.argv[1]
    paths = [Path(arg) for arg in sys.argv[2:]]
    existing = [path for path in paths if path.exists()]

    if existing:
        total = sum(count_report(path) for path in existing)
        label = "Findings"
        if title == "Gitleaks":
            label = "Secrets found"
        elif title == "npm audit":
            label = "Vulnerabilities"
        elif title == "Hadolint":
            label = "Issues"
        value = str(total)
    else:
        label = "Findings"
        value = "n/a"

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    block = f"## {title}\n- {label}: **{value}**\n"
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(block)
    else:
        print(block, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
