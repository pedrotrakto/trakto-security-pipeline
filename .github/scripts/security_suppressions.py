#!/usr/bin/env python3
"""Load security suppressions and evaluate whether scans should fail."""

from __future__ import annotations

import json
import os
import sys
from datetime import date
from pathlib import Path
from typing import Any

import yaml

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "reports"))
SUPPRESSIONS_PATH = Path(
    os.environ.get("SECURITY_SUPPRESSIONS", ".github/security-suppressions.yml"),
)
MIN_REASON_LENGTH = int(os.environ.get("SECURITY_MIN_REASON_LENGTH", "15"))
BLOCKED_SCANNERS = frozenset({"gitleaks"})
SCANNER_ALIASES = {
    "eslint-security": "eslint",
    "npm-audit": "npm",
}
VALID_SCANNERS = frozenset(
    {"semgrep", "bandit", "eslint", "hadolint", "gitleaks", "trivy", "npm"}
)


def load_json(path: Path) -> Any | None:
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (json.JSONDecodeError, OSError):
        return None


def _canonical_scanner(scanner: str) -> str:
    scanner = str(scanner or "").strip().lower()
    return SCANNER_ALIASES.get(scanner, scanner)


def _normalize_path(path: str) -> str:
    path = str(path or "").replace("\\", "/").strip()
    if not path:
        return ""

    workspace = os.environ.get("GITHUB_WORKSPACE", "").replace("\\", "/").rstrip("/")
    if workspace and path.startswith(workspace):
        path = path[len(workspace) :].lstrip("/")

    if "/editor/" in path:
        return "editor/" + path.split("/editor/", 1)[1]

    if path.endswith("/Dockerfile") or path == "Dockerfile":
        if "editor" in path:
            return "editor/Dockerfile"

    return path.lstrip("./")


def _entry_active(entry: dict[str, Any]) -> bool:
    expires_at = entry.get("expires_at")
    if not expires_at:
        return True
    try:
        return date.today() <= date.fromisoformat(str(expires_at))
    except ValueError:
        return True


def load_suppressions() -> list[dict[str, Any]]:
    if not SUPPRESSIONS_PATH.exists():
        return []
    try:
        with SUPPRESSIONS_PATH.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return []
    entries = data.get("suppress", [])
    return [
        entry
        for entry in entries
        if isinstance(entry, dict) and _entry_active(entry)
    ]


def can_waive_scanner(scanner: str) -> bool:
    return _canonical_scanner(scanner) not in BLOCKED_SCANNERS


def validate_waiver_request(
    *,
    scanner: str,
    rule_id: str,
    path: str,
    reason: str,
) -> None:
    scanner = _canonical_scanner(scanner)
    if scanner not in VALID_SCANNERS:
        raise ValueError(
            f"Scanner inválido: {scanner}. "
            f"Use um de: {', '.join(sorted(VALID_SCANNERS))}"
        )
    if not can_waive_scanner(scanner):
        raise ValueError(
            f"O scanner `{scanner}` não pode ser ignorado. "
            "Segredos precisam ser removidos do código — não há bypass."
        )
    if not str(rule_id or "").strip():
        raise ValueError("rule_id é obrigatório (use * para ignorar qualquer regra no arquivo).")
    if not _normalize_path(path):
        raise ValueError("path é obrigatório.")
    reason = str(reason or "").strip()
    if len(reason) < MIN_REASON_LENGTH:
        raise ValueError(
            f"Motivo muito curto ({len(reason)} chars). "
            f"Mínimo: {MIN_REASON_LENGTH} caracteres explicando o falso positivo."
        )


def _rule_matches(candidate: str, pattern: str) -> bool:
    candidate = str(candidate or "")
    pattern = str(pattern or "")
    if not pattern:
        return False
    if pattern == "*":
        return True
    return (
        candidate == pattern
        or candidate.endswith(f".{pattern}")
        or candidate.endswith(pattern)
    )


def _path_matches(candidate: str, pattern: str) -> bool:
    candidate = _normalize_path(candidate)
    pattern = _normalize_path(pattern)
    if not pattern:
        return False
    if pattern == "*":
        return True
    return candidate == pattern or candidate.endswith(f"/{pattern}")


def _line_matches(candidate: int | None, expected: Any) -> bool:
    if expected in (None, "", 0):
        return True
    try:
        return int(candidate) == int(expected)
    except (TypeError, ValueError):
        return False


def is_suppressed(
    scanner: str,
    rule_id: str,
    path: str,
    *,
    line: int | None = None,
    suppressions: list[dict[str, Any]] | None = None,
) -> bool:
    entries = suppressions if suppressions is not None else load_suppressions()
    scanner = _canonical_scanner(scanner)
    candidate_path = _normalize_path(path)
    for entry in entries:
        if _canonical_scanner(entry.get("scanner", "")) != scanner:
            continue
        if not _rule_matches(rule_id, entry.get("rule_id", "")):
            continue
        if not _path_matches(candidate_path, entry.get("path", "")):
            continue
        if not _line_matches(line, entry.get("line")):
            continue
        return True
    return False


def _semgrep_findings(data: dict[str, Any] | None, suppressions: list[dict[str, Any]]) -> tuple[int, int]:
    if not data:
        return 0, 0
    total = 0
    suppressed = 0
    for result in data.get("results", []):
        total += 1
        if is_suppressed(
            "semgrep",
            result.get("check_id", ""),
            result.get("path", ""),
            line=result.get("start", {}).get("line"),
            suppressions=suppressions,
        ):
            suppressed += 1
    return total, suppressed


def _bandit_findings(data: dict[str, Any] | None, suppressions: list[dict[str, Any]]) -> tuple[int, int]:
    if not data:
        return 0, 0
    total = 0
    suppressed = 0
    for result in data.get("results", []):
        total += 1
        if is_suppressed(
            "bandit",
            result.get("test_id", ""),
            result.get("filename", ""),
            line=result.get("line_number"),
            suppressions=suppressions,
        ):
            suppressed += 1
    return total, suppressed


def _eslint_findings(data: list[Any] | None, suppressions: list[dict[str, Any]]) -> tuple[int, int]:
    if not isinstance(data, list):
        return 0, 0
    total = 0
    suppressed = 0
    for file_result in data:
        path = file_result.get("filePath", "")
        for message in file_result.get("messages", []):
            total += 1
            if is_suppressed(
                "eslint",
                message.get("ruleId", ""),
                path,
                line=message.get("line"),
                suppressions=suppressions,
            ):
                suppressed += 1
    return total, suppressed


def _hadolint_findings(data: list[Any] | None, suppressions: list[dict[str, Any]]) -> tuple[int, int]:
    if not isinstance(data, list):
        return 0, 0
    total = 0
    suppressed = 0
    for result in data:
        total += 1
        if is_suppressed(
            "hadolint",
            result.get("code", ""),
            result.get("file", "editor/Dockerfile"),
            line=result.get("line"),
            suppressions=suppressions,
        ):
            suppressed += 1
    return total, suppressed


def _gitleaks_findings(data: Any | None, suppressions: list[dict[str, Any]]) -> tuple[int, int]:
    findings = data if isinstance(data, list) else (data or {}).get("findings", [])
    total = 0
    suppressed = 0
    for result in findings:
        total += 1
        rule_id = result.get("RuleID") or result.get("ruleID") or result.get("Description", "secret")
        path = result.get("File") or result.get("file", "")
        line = result.get("StartLine") or result.get("startLine")
        if is_suppressed("gitleaks", rule_id, path, line=line, suppressions=suppressions):
            suppressed += 1
    return total, suppressed


def _trivy_findings(data: dict[str, Any] | None, suppressions: list[dict[str, Any]]) -> tuple[int, int]:
    if not data:
        return 0, 0
    total = 0
    suppressed = 0
    for result in data.get("Results", []):
        target = result.get("Target", "")
        for group, key in (
            ("Vulnerabilities", "VulnerabilityID"),
            ("Misconfigurations", "ID"),
            ("Secrets", "RuleID"),
        ):
            for item in result.get(group, []) or []:
                total += 1
                rule_id = item.get(key, group.lower())
                if is_suppressed("trivy", rule_id, target, suppressions=suppressions):
                    suppressed += 1
    return total, suppressed


def _npm_findings(data: dict[str, Any] | None, suppressions: list[dict[str, Any]]) -> tuple[int, int]:
    if not data:
        return 0, 0
    metadata = data.get("metadata", {}).get("vulnerabilities", {})
    if metadata:
        total = sum(metadata.get(key, 0) for key in ("info", "low", "moderate", "high", "critical"))
        return total, 0
    vulnerabilities = data.get("vulnerabilities", {})
    total = len(vulnerabilities)
    suppressed = 0
    for name, item in vulnerabilities.items():
        rule_id = name
        path = "editor/package.json"
        via = item.get("via", [])
        if via and isinstance(via[0], dict):
            rule_id = via[0].get("name", name)
        if is_suppressed("npm", rule_id, path, suppressions=suppressions):
            suppressed += 1
    return total, suppressed


SCANNERS = {
    "semgrep": ("semgrep.json", _semgrep_findings),
    "bandit": ("bandit.json", _bandit_findings),
    "eslint-security": ("eslint-security.json", _eslint_findings),
    "hadolint": ("hadolint.json", _hadolint_findings),
    "gitleaks": ("gitleaks.json", _gitleaks_findings),
    "trivy": ("trivy-fs.json", _trivy_findings),
    "npm-audit": ("npm-audit.json", _npm_findings),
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


def evaluate_policy() -> tuple[bool, list[str]]:
    suppressions = load_suppressions()
    job_results = parse_job_results()
    lines: list[str] = []
    should_fail = False

    for job_key, (filename, counter) in SCANNERS.items():
        result = job_results.get(job_key, "unknown")
        if result != "failure":
            continue

        data = load_json(REPORTS_DIR / filename)
        total, suppressed = counter(data, suppressions)
        active = max(total - suppressed, 0)

        if total == 0:
            lines.append(f"- **{job_key}**: falhou sem relatório (erro técnico)")
            should_fail = True
            continue

        if active > 0:
            if job_key == "gitleaks":
                lines.append(
                    f"- **{job_key}**: {active} segredo(s) detectado(s) — "
                    "**não pode ser ignorado**. Remova do código."
                )
            else:
                lines.append(
                    f"- **{job_key}**: {active} achado(s) ativo(s) "
                    f"({suppressed} suprimido(s) de {total})"
                )
            should_fail = True
        else:
            lines.append(
                f"- **{job_key}**: {total} achado(s), todos suprimidos — ignorado"
            )

    return should_fail, lines


def add_suppression(
    *,
    scanner: str,
    rule_id: str,
    path: str,
    line: int | None = None,
    reason: str,
    created_by: str,
    expires_at: str | None = None,
    pr_number: str | None = None,
) -> dict[str, Any]:
    scanner = _canonical_scanner(scanner)
    path = _normalize_path(path)
    validate_waiver_request(
        scanner=scanner,
        rule_id=rule_id,
        path=path,
        reason=reason,
    )

    entries = load_suppressions()
    for entry in entries:
        if (
            _canonical_scanner(entry.get("scanner", "")) == scanner
            and entry.get("rule_id") == rule_id
            and _normalize_path(entry.get("path", "")) == path
            and _line_matches(line, entry.get("line"))
        ):
            raise ValueError("Esta exceção já existe em security-suppressions.yml.")

    entry: dict[str, Any] = {
        "scanner": scanner,
        "rule_id": rule_id,
        "path": path,
        "reason": reason.strip(),
        "created_by": created_by,
        "created_at": date.today().isoformat(),
    }
    if line is not None:
        entry["line"] = line
    if expires_at:
        entry["expires_at"] = expires_at
    if pr_number:
        entry["pr_number"] = str(pr_number)
    entries.append(entry)

    payload = {
        "suppress": entries,
    }
    header = (
        "# Exceções aprovadas para o Security Pipeline.\n"
        "# Falso positivo: adicione via botão Ignorar no PR ou edição manual.\n"
        "# Gitleaks não pode ser ignorado.\n\n"
    )
    SUPPRESSIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SUPPRESSIONS_PATH.write_text(
        header + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return entry


def format_actions_markdown(*, pr_number: str | None = None) -> str:
    try:
        from action_links import linear_issue_url, pr_comment_url, security_action_page_url, workflow_actions_url
    except ImportError:
        return _format_actions_markdown_fallback(pr_number=pr_number)

    repository = os.environ.get("GITHUB_REPOSITORY", "owner/repo")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_id = os.environ.get("GITHUB_RUN_ID")
    run_url = (
        f"{server_url}/{repository}/actions/runs/{run_id}" if run_id else None
    )

    links: list[tuple[str, str]] = []
    if pr_number:
        links.append((f"{server_url}/{repository}/pull/{pr_number}", f"PR #{pr_number}"))
    if run_url:
        links.append((run_url, "Security scan"))

    linear_url = linear_issue_url(
        title=f"[Security] achados no PR #{pr_number}" if pr_number else "[Security] achados no repositório",
        description=(
            "Revise os achados do Security Pipeline e corrija ou suprima com `/security-ignore`."
        ),
        links=links,
    )

    ignore_page = security_action_page_url(action="ignore", pr_number=pr_number)
    actions_url = workflow_actions_url()

    lines = [
        "## Política de segurança",
        "",
        "| | Regra |",
        "|---|-------|",
        "| 🚫 | **Ninguém passa** com vulnerabilidade ativa no PR |",
        "| ✅ | **Falso positivo** → botão **Ignorar** (motivo + autor + data no YAML) |",
        "| 👀 | Exceções aparecem no **diff do PR** — CODEOWNER precisa aprovar |",
        "| 🔒 | **Gitleaks** (segredos) **não pode** ser ignorado — remova do código |",
        "",
        "## Ações rápidas",
        "",
        "| | |",
        "|---|---|",
        f"| [📋 **Abrir no Linear**]({linear_url}) | Abre o Linear no navegador com título e links preenchidos |",
    ]

    if pr_number:
        lines.append(
            f"| [🔕 **Central de ignore**]({ignore_page}) | Página com botão para ignorar achados nos próximos scans |"
        )
        lines.append(
            f"| [⚙️ **Security Actions**]({actions_url}) | Formulário manual no GitHub Actions |"
        )
    else:
        lines.append(
            f"| [🔕 **Central de ignore**]({ignore_page}) | Página com botões de ação |"
        )
        lines.append(
            f"| [⚙️ **Security Actions**]({actions_url}) | Formulário manual no GitHub Actions |"
        )

    lines.extend(
        [
            "",
            "Em cada finding: **🔕 Ignorar** grava exceção auditável em "
            "`.github/security-suppressions.yml` (vale nos próximos scans).",
            "",
            "**Scanners com waive:** `semgrep`, `bandit`, `eslint`, `hadolint`, `trivy`, `npm`",
            "",
        ]
    )
    return "\n".join(lines)


def _format_actions_markdown_fallback(*, pr_number: str | None = None) -> str:
    repository = os.environ.get("GITHUB_REPOSITORY", "owner/repo")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    actions_url = f"{server_url}/{repository}/actions/workflows/security-actions.yml"

    return "\n".join(
        [
            "## Ações rápidas",
            "",
            f"- [📋 Linear](https://linear.new)",
            f"- [⚙️ Security Actions]({actions_url})",
            "",
            "Comente `/security-ignore ...` ou `/security-linear` no PR.",
            "",
        ]
    )


def cmd_enforce() -> int:
    should_fail, lines = evaluate_policy()
    print("## Security policy evaluation\n")
    if lines:
        print("\n".join(lines))
    else:
        print("Nenhum job falhou.")

    suppressions = load_suppressions()
    if suppressions:
        print(f"\n**Exceções ativas:** {len(suppressions)}")

    if should_fail:
        print(
            "\n::error title=Onde clicar em Ignorar::"
            "Abra a aba **Summary** deste workflow run → "
            "role até **Semgrep — Detalhes** → link **🔕 Ignorar** em cada achado. "
            "Em PRs, o mesmo texto está no comentário do bot."
        )
        print(
            "\n**Merge bloqueado.** Corrija o código ou registre falso positivo "
            "com **Ignorar** (exceto segredos Gitleaks)."
        )
        print("\nSecurity scan failed. Check the summary above.")
        return 1
    print("\nSecurity policy passed (considerando exceções aprovadas).")
    return 0


def parse_ignore_command(body: str) -> tuple[str, str, str, int | None, str]:
    body = body.strip()
    if not body.startswith("/security-ignore"):
        raise ValueError("Comando inválido")

    parts = body.split()
    if len(parts) < 5:
        raise ValueError(
            "Uso: /security-ignore <scanner> <regra> <arquivo> <linha|-> <motivo>"
        )

    scanner = parts[1]
    rule_id = parts[2]
    path = parts[3]
    line_raw = parts[4]
    reason = " ".join(parts[5:]).strip() or "Sem motivo informado"
    line = None if line_raw in ("-", "none") else int(line_raw)
    return scanner, rule_id, path, line, reason


def cmd_add_from_comment() -> int:
    body = os.environ.get("COMMENT_BODY", "")
    created_by = os.environ.get("SECURITY_SUPPRESSION_AUTHOR", "unknown")
    pr_number = os.environ.get("SECURITY_PR_NUMBER")
    try:
        scanner, rule_id, path, line, reason = parse_ignore_command(body)
        validate_waiver_request(
            scanner=scanner,
            rule_id=rule_id,
            path=path,
            reason=reason,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        entry = add_suppression(
            scanner=scanner,
            rule_id=rule_id,
            path=path,
            line=line,
            reason=reason,
            created_by=created_by,
            pr_number=pr_number,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(yaml.safe_dump({"added": entry}, sort_keys=False, allow_unicode=True))
    return 0


def cmd_add_from_argv() -> int:
    if len(sys.argv) < 7:
        print(
            "Uso: security_suppressions.py add "
            "<scanner> <rule_id> <path> <line|-> <reason...>",
            file=sys.stderr,
        )
        return 2

    scanner = sys.argv[2]
    rule_id = sys.argv[3]
    path = sys.argv[4]
    line_raw = sys.argv[5]
    reason = " ".join(sys.argv[6:]).strip() or "Sem motivo informado"
    created_by = os.environ.get("SECURITY_SUPPRESSION_AUTHOR", "unknown")
    line = None if line_raw in ("-", "none", "") else int(line_raw)

    try:
        validate_waiver_request(
            scanner=scanner,
            rule_id=rule_id,
            path=path,
            reason=reason,
        )
        entry = add_suppression(
            scanner=scanner,
            rule_id=rule_id,
            path=path,
            line=line,
            reason=reason,
            created_by=created_by,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(yaml.safe_dump({"added": entry}, sort_keys=False, allow_unicode=True))
    return 0


def main() -> int:
    command = sys.argv[1] if len(sys.argv) > 1 else "enforce"
    if command == "enforce":
        return cmd_enforce()
    if command == "add":
        return cmd_add_from_argv()
    if command == "add-from-comment":
        return cmd_add_from_comment()
    if command == "actions-markdown":
        print(format_actions_markdown())
        return 0
    print(f"Comando desconhecido: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
