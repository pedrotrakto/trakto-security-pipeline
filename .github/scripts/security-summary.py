#!/usr/bin/env python3
"""Aggregate security scan JSON reports into a GitHub Actions step summary."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from semgrep_report import format_semgrep_markdown, load_semgrep_report


REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "reports"))


def load_json(path: Path):
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (json.JSONDecodeError, OSError):
        return None


def count_semgrep(data) -> int:
    return len(data.get("results", []))


def count_gitleaks(data) -> int:
    if isinstance(data, list):
        return len(data)
    return len(data.get("findings", []))


def count_trivy(data) -> int:
    total = 0
    for result in data.get("Results", []):
        total += len(result.get("Vulnerabilities", []) or [])
        total += len(result.get("Misconfigurations", []) or [])
        total += len(result.get("Secrets", []) or [])
    return total


def count_bandit(data) -> int:
    return len(data.get("results", []))


def count_npm_audit(data) -> int:
    metadata = data.get("metadata", {}).get("vulnerabilities", {})
    if metadata:
        return sum(metadata.get(key, 0) for key in ("info", "low", "moderate", "high", "critical"))
    return len(data.get("vulnerabilities", {}))


def count_hadolint(data) -> int:
    if isinstance(data, list):
        return len(data)
    return 0


def count_eslint(data) -> int:
    if not isinstance(data, list):
        return 0
    return sum(len(file.get("messages", [])) for file in data)


COUNTERS = {
    "semgrep.json": ("Semgrep", "semgrep", count_semgrep),
    "gitleaks.json": ("Gitleaks", "gitleaks", count_gitleaks),
    "trivy-fs.json": ("Trivy (filesystem)", "trivy", count_trivy),
    "trivy-dockerfile.json": ("Trivy (Dockerfile)", "trivy", count_trivy),
    "bandit.json": ("Bandit", "bandit", count_bandit),
    "npm-audit.json": ("npm audit", "npm-audit", count_npm_audit),
    "hadolint.json": ("Hadolint", "hadolint", count_hadolint),
    "eslint-security.json": ("ESLint security", "eslint-security", count_eslint),
}


def parse_job_results() -> dict[str, str]:
    raw = os.environ.get("JOB_RESULTS_JSON", "{}")
    try:
        needs = json.loads(raw)
        return {
            name: data.get("result", "unknown")
            for name, data in needs.items()
            if isinstance(data, dict)
        }
    except json.JSONDecodeError:
        return {}


def status_icon(result: str, findings: int) -> str:
    if result in ("cancelled", "skipped"):
        return "⚪"
    if result == "failure" or findings > 0:
        return "❌"
    return "✅"


def main() -> int:
    job_results = parse_job_results()
    rows: list[tuple[str, str, str, str]] = []
    total_findings = 0
    pr_number = os.environ.get("GITHUB_EVENT_PULL_REQUEST_NUMBER")

    for filename, (tool_name, job_key, counter) in COUNTERS.items():
        data = load_json(REPORTS_DIR / filename)
        findings = counter(data) if data is not None else -1
        result = job_results.get(job_key, "unknown")

        if findings >= 0:
            total_findings += findings
            display_findings = str(findings)
        else:
            display_findings = "n/a"

        rows.append(
            (
                tool_name,
                status_icon(result, max(findings, 0)),
                display_findings,
                result,
            )
        )

    failed_jobs = sum(
        1
        for job_key in {
            "semgrep",
            "gitleaks",
            "trivy",
            "bandit",
            "npm-audit",
            "hadolint",
            "eslint-security",
        }
        if job_results.get(job_key) == "failure"
    )

    lines = [
        "# Security Scan Summary",
        "",
        "> **🔕 Ignorar / 📋 Linear:** role até a seção **Semgrep — Detalhes** "
        "(cada achado tem uma linha com links). "
        + (
            f"Neste PR, o mesmo relatório está no **comentário do bot** (aba Conversation)."
            if pr_number
            else "Em **PRs**, o relatório também aparece como comentário do bot."
        ),
        "",
        f"**Total findings:** {total_findings}",
        f"**Failed jobs:** {failed_jobs}",
        "",
    ]

    try:
        from security_suppressions import format_actions_markdown

        pr_number = os.environ.get("GITHUB_EVENT_PULL_REQUEST_NUMBER")
        lines.extend([format_actions_markdown(pr_number=pr_number).rstrip(), ""])
    except ImportError:
        pass

    lines.extend(
        [
            "| Tool | Status | Findings | Job result |",
            "|------|--------|----------|------------|",
        ]
    )

    for tool_name, icon, findings, result in rows:
        lines.append(f"| {tool_name} | {icon} | {findings} | {result} |")

    semgrep_data = load_semgrep_report(REPORTS_DIR / "semgrep.json")
    details_file = REPORTS_DIR / "semgrep-details.md"
    if details_file.exists():
        semgrep_details = details_file.read_text(encoding="utf-8").strip() + "\n"
    else:
        semgrep_details = format_semgrep_markdown(semgrep_data)
    lines.extend(["", semgrep_details.rstrip()])

    lines.extend(
        [
            "",
            "## Artifacts",
            "",
            "Download all JSON/Markdown reports from the **security-reports** artifact.",
            "- `semgrep.json` — relatório completo",
            "- `semgrep-details.md` — detalhes formatados do Semgrep",
        ]
    )

    run_id = os.environ.get("GITHUB_RUN_ID")
    repository = os.environ.get("GITHUB_REPOSITORY")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    if run_id and repository:
        lines.append("")
        lines.append(f"[View workflow run]({server_url}/{repository}/actions/runs/{run_id})")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    output = "\n".join(lines) + "\n"
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(output)
    else:
        print(output)

    summary_file = REPORTS_DIR / "summary.md"
    summary_file.parent.mkdir(parents=True, exist_ok=True)
    summary_file.write_text(output, encoding="utf-8")

    details_file = REPORTS_DIR / "semgrep-details.md"
    if not details_file.exists():
        details_file.write_text(semgrep_details, encoding="utf-8")

    return 0


if __name__ == "__main__":
    sys.exit(main())
