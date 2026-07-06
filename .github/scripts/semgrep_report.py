#!/usr/bin/env python3
"""Format Semgrep JSON results as a readable Markdown report."""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path
from typing import Any


SEVERITY_ORDER = {"ERROR": 0, "WARNING": 1, "INFO": 2}
SEVERITY_LABEL = {
    "ERROR": "🔴 ERROR",
    "WARNING": "🟡 WARNING",
    "INFO": "🔵 INFO",
}


def load_semgrep_report(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (json.JSONDecodeError, OSError):
        return None


def _severity(result: dict[str, Any]) -> str:
    extra = result.get("extra", {})
    severity = str(extra.get("severity", "INFO")).upper()
    return severity if severity in SEVERITY_ORDER else "INFO"


def _line_ref(result: dict[str, Any]) -> str:
    start = result.get("start", {}).get("line", "?")
    end = result.get("end", {}).get("line", start)
    if start == end:
        return f"L{start}"
    return f"L{start}-{end}"


def _metadata_tags(result: dict[str, Any]) -> str:
    metadata = result.get("extra", {}).get("metadata", {})
    tags: list[str] = []

    cwe = metadata.get("cwe")
    if isinstance(cwe, list) and cwe:
        tags.append(f"**CWE:** {cwe[0]}")

    owasp = metadata.get("owasp")
    if isinstance(owasp, list) and owasp:
        tags.append(f"**OWASP:** {owasp[0]}")

    return " | ".join(tags)


def _read_source_snippet(result: dict[str, Any], context: int = 2) -> str | None:
    path = result.get("path")
    start_line = result.get("start", {}).get("line")
    end_line = result.get("end", {}).get("line", start_line)
    if not path or not start_line:
        return None

    root = Path(os.environ.get("GITHUB_WORKSPACE", "."))
    file_path = root / path
    if not file_path.exists():
        return None

    try:
        file_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    start_idx = max(0, start_line - 1 - context)
    end_idx = min(len(file_lines), end_line + context)
    snippet: list[str] = []

    for index in range(start_idx, end_idx):
        marker = ">>>" if start_line - 1 <= index < end_line else "   "
        snippet.append(f"{marker} {index + 1:4d} | {file_lines[index]}")

    return "\n".join(snippet) if snippet else None


def _code_block(result: dict[str, Any]) -> str:
    lines = result.get("extra", {}).get("lines", "").strip()
    if lines in {"", "requires login"}:
        lines = _read_source_snippet(result) or ""

    if not lines:
        return "_Trecho de código não disponível no relatório._"

    path = result.get("path", "")
    ext = Path(path).suffix.lower()
    lang = {
        ".py": "python",
        ".ts": "typescript",
        ".js": "javascript",
        ".tsx": "tsx",
        ".jsx": "jsx",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".json": "json",
        ".dockerfile": "dockerfile",
    }.get(ext, "")

    if path.endswith("Dockerfile"):
        lang = "dockerfile"

    fence = f"```{lang}".rstrip()
    return f"{fence}\n{lines}\n```"


def _format_finding(result: dict[str, Any], *, pr_number: str | None = None) -> str:
    path = result.get("path", "unknown")
    check_id = result.get("check_id", "unknown-rule")
    message = result.get("extra", {}).get("message", "Sem descrição.").strip()
    message = " ".join(message.split())
    severity = _severity(result)
    label = SEVERITY_LABEL.get(severity, severity)
    tags = _metadata_tags(result)

    block = [
        f"### {label} — `{path}:{_line_ref(result)}`",
        "",
        f"**Regra:** `{check_id}`",
        "",
        f"**Motivo:** {message}",
        "",
        _code_block(result),
    ]

    if tags:
        block.extend(["", tags])

    start_line = result.get("start", {}).get("line", "")
    try:
        from action_links import ignore_buttons_markdown

        run_id = os.environ.get("GITHUB_RUN_ID")
        repository = os.environ.get("GITHUB_REPOSITORY")
        server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        run_url = (
            f"{server_url}/{repository}/actions/runs/{run_id}"
            if run_id and repository
            else None
        )
        buttons = ignore_buttons_markdown(
            scanner="semgrep",
            rule_id=check_id,
            path=path,
            line=start_line,
            message=message,
            pr_number=pr_number,
            run_url=run_url,
            waiveable=True,
        )
        block.extend(["", buttons, ""])
    except ImportError:
        ignore_cmd = (
            f"/security-ignore semgrep {check_id} {path} {start_line} motivo-aqui"
        )
        block.extend(["", f"🔕 Ignorar: `{ignore_cmd}`", ""])

    block.append("---")
    block.append("")
    return "\n".join(block)


def format_semgrep_markdown(
    data: dict[str, Any] | None,
    *,
    max_findings: int | None = None,
    pr_number: str | None = None,
) -> str:
    if not data:
        return "## Semgrep — Detalhes\n\n_Sem relatório Semgrep disponível._\n"

    results = list(data.get("results", []))
    if not results:
        return "## Semgrep — Detalhes\n\n✅ Nenhum finding encontrado.\n"

    if max_findings is None:
        max_findings = int(os.environ.get("SEMGREP_MAX_FINDINGS", "40"))

    results.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(_severity(item), 99),
            item.get("path", ""),
            item.get("start", {}).get("line", 0),
        )
    )

    counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for result in results:
        counts[_severity(result)] = counts.get(_severity(result), 0) + 1

    shown = results[:max_findings]
    hidden = len(results) - len(shown)

    lines = [
        "## Semgrep — Detalhes",
        "",
        (
            f"**Total:** {len(results)} findings "
            f"(🔴 {counts.get('ERROR', 0)} | "
            f"🟡 {counts.get('WARNING', 0)} | "
            f"🔵 {counts.get('INFO', 0)})"
        ),
        "",
    ]

    if hidden > 0:
        lines.append(
            f"_Mostrando os {len(shown)} primeiros. "
            f"Baixe `semgrep.json` no artifact para ver todos._"
        )
        lines.append("")

    for result in shown:
        lines.append(_format_finding(result, pr_number=pr_number))

    return "\n".join(lines).rstrip() + "\n"


def write_github_annotations(data: dict[str, Any] | None, *, max_annotations: int = 20) -> None:
    if not data:
        return

    results = sorted(
        data.get("results", []),
        key=lambda item: (
            SEVERITY_ORDER.get(_severity(item), 99),
            item.get("path", ""),
            item.get("start", {}).get("line", 0),
        ),
    )[:max_annotations]

    level_map = {"ERROR": "error", "WARNING": "warning", "INFO": "notice"}

    for result in results:
        path = result.get("path")
        line = result.get("start", {}).get("line")
        if not path or not line:
            continue

        severity = _severity(result)
        level = level_map.get(severity, "notice")
        title = result.get("check_id", "semgrep")
        message = result.get("extra", {}).get("message", "Semgrep finding")
        message = " ".join(str(message).split())
        message = textwrap.shorten(message, width=240, placeholder="...")

        print(f"::{level} file={path},line={line},title={title}::{message}")


def main() -> int:
    report_path = Path(os.environ.get("SEMGREP_REPORT", "reports/semgrep.json"))
    data = load_semgrep_report(report_path)
    pr_number = os.environ.get("GITHUB_EVENT_PULL_REQUEST_NUMBER")
    markdown = format_semgrep_markdown(data, pr_number=pr_number)

    details_path = Path(os.environ.get("SEMGREP_DETAILS_OUT", "reports/semgrep-details.md"))
    details_path.parent.mkdir(parents=True, exist_ok=True)
    details_path.write_text(markdown, encoding="utf-8")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write("\n" + markdown)

    write_github_annotations(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
