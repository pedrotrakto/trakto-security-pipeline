#!/usr/bin/env python3
"""Build browser-friendly action URLs for security findings."""

from __future__ import annotations

import base64
import json
import os
from urllib.parse import quote, urlencode


def _repository() -> str:
    return os.environ.get("GITHUB_REPOSITORY", "owner/repo")


def _server_url() -> str:
    return os.environ.get("GITHUB_SERVER_URL", "https://github.com")


def _pages_base() -> str:
    custom = os.environ.get("SECURITY_PAGES_URL", "").rstrip("/")
    if custom:
        return custom
    owner, repo = _repository().split("/", 1)
    return f"https://{owner}.github.io/{repo}"


def linear_issue_url(
    *,
    title: str,
    description: str,
    links: list[tuple[str, str]] | None = None,
    team_id: str | None = None,
) -> str:
    """Open Linear in the browser with fields pre-filled (linear.new)."""
    params: dict[str, str] = {
        "title": title[:240],
        "description": description[:8000],
    }
    if links:
        params["links"] = ",".join(f"{url}|{label}" for url, label in links)

    team = team_id or os.environ.get("LINEAR_TEAM_ID", "")
    if team and not team.startswith("http"):
        base = f"https://linear.app/team/{quote(team, safe='')}/new"
    else:
        base = "https://linear.new"

    return f"{base}?{urlencode(params, quote_via=quote)}"


def pr_comment_url(*, pr_number: int | str, body: str) -> str:
    """Try to open the PR issue page with a pre-filled comment body."""
    repo = _repository()
    return f"{_server_url()}/{repo}/issues/{pr_number}?{urlencode({'body': body})}"


def workflow_actions_url() -> str:
    repo = _repository()
    return f"{_server_url()}/{repo}/actions/workflows/security-actions.yml"


def ignore_payload_token(
    *,
    scanner: str,
    rule_id: str,
    path: str,
    line: int | str | None,
    reason: str,
    pr_number: int | str | None = None,
) -> str:
    payload = {
        "scanner": scanner,
        "rule_id": rule_id,
        "path": path,
        "line": None if line in (None, "", "-") else int(line),
        "reason": reason,
        "pr_number": str(pr_number) if pr_number else "",
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def security_action_page_url(
    *,
    action: str,
    scanner: str = "",
    rule_id: str = "",
    path: str = "",
    line: int | str | None = None,
    pr_number: int | str | None = None,
    reason: str = "aceito pelo time",
    message: str = "",
    check_id: str = "",
) -> str:
    params: dict[str, str] = {"action": action}
    if scanner:
        params["scanner"] = scanner
    if rule_id or check_id:
        params["rule_id"] = rule_id or check_id
    if path:
        params["path"] = path
    if line not in (None, ""):
        params["line"] = str(line)
    if pr_number:
        params["pr"] = str(pr_number)
    if reason:
        params["reason"] = reason
    if message:
        params["message"] = message[:500]
    params["repo"] = _repository()
    return f"{_pages_base()}/security-action.html?{urlencode(params, quote_via=quote)}"


def ignore_buttons_markdown(
    *,
    scanner: str,
    rule_id: str,
    path: str,
    line: int | str | None,
    message: str,
    pr_number: int | str | None = None,
    run_url: str | None = None,
    waiveable: bool = True,
) -> str:
    reason = "falso positivo aprovado pelo time"
    repo = _repository()

    links: list[tuple[str, str]] = []
    if run_url:
        links.append((run_url, "Security scan"))
    if pr_number:
        links.append(
            (
                f"{_server_url()}/{repo}/pull/{pr_number}",
                f"PR #{pr_number}",
            )
        )
    links.append((f"{_server_url()}/{repo}/blob/staging/{path}", path))

    linear_title = f"[Security] {scanner}: {rule_id} — {path}:{line}"
    linear_body = "\n".join(
        [
            f"**Scanner:** `{scanner}`",
            f"**Regra:** `{rule_id}`",
            f"**Arquivo:** `{path}:{line}`",
            "",
            message,
        ]
    )
    if waiveable:
        ignore_cmd = f"/security-ignore {scanner} {rule_id} {path} {line} {reason}"
        linear_body += f"\n\nWaive: `{ignore_cmd}`"

    linear_url = linear_issue_url(title=linear_title, description=linear_body, links=links)

    if not waiveable:
        return (
            f"| 🔒 **Não ignorável** (corrija no código) "
            f"| [📋 Linear]({linear_url}) |"
        )

    ignore_cmd = f"/security-ignore {scanner} {rule_id} {path} {line} {reason}"

    if pr_number:
        comment_url = pr_comment_url(pr_number=pr_number, body=ignore_cmd)
        action_url = security_action_page_url(
            action="ignore",
            scanner=scanner,
            rule_id=rule_id,
            path=path,
            line=line,
            pr_number=pr_number,
            reason=reason,
            message=message,
        )
        ignore_href = comment_url
        ignore_label = "🔕 Ignorar"
        ignore_hint = f" | [página]({action_url})"
    else:
        ignore_href = security_action_page_url(
            action="ignore",
            scanner=scanner,
            rule_id=rule_id,
            path=path,
            line=line,
            reason=reason,
            message=message,
        )
        ignore_label = "🔕 Ignorar"
        ignore_hint = ""

    return (
        f"| [{ignore_label}]({ignore_href})"
        f"{ignore_hint}"
        f" | [📋 Linear]({linear_url}) |"
    )
