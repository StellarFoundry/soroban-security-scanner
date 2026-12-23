#!/usr/bin/env python3
"""Create or update the single sticky scanner comment on a pull request.

GitHub does not provide "sticky" comments, so the workflow maintains one by
looking for a hidden HTML marker in existing comments. Only comments authored
by the configured bot or token user are eligible, so a marked comment posted by
an external user is never edited or deleted. The first eligible marked comment
is updated in place; any duplicate eligible marked comments left by older runs
are deleted. Only when no eligible marked comment exists is a new one created.

This script is intentionally CI-only: it calls ``gh api`` and therefore needs
network access and a token with ``pull-requests: write`` permission.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from github_api import (
    create_comment,
    delete_comment,
    list_comments,
    run_gh,
    update_comment,
)

MARKER = "<!-- soroban-scan:sticky-comment -->"

# ``GITHUB_TOKEN`` comments are authored by the GitHub Actions bot. For a PAT or
# a GitHub App, point SOROBAN_SCAN_BOT_LOGIN (or --author) at the token user or
# ``<app-slug>[bot]`` respectively. SOROBAN_SCAN_BOT_LOGINS accepts a
# comma-separated list, and SOROBAN_SCAN_APP_SLUG is expanded to ``<slug>[bot]``.
DEFAULT_AUTHOR = "github-actions[bot]"
AUTHOR_ENV = "SOROBAN_SCAN_BOT_LOGIN"
AUTHORS_ENV = "SOROBAN_SCAN_BOT_LOGINS"
APP_SLUG_ENV = "SOROBAN_SCAN_APP_SLUG"
DEFAULT_MAX_RULES = 5
DEFAULT_MAX_FINDINGS = 50


def _one_line(value: object, limit: int = 200) -> str:
    text = " ".join(str(value).split())
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def _safe_report_url(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    url = value.strip()
    if not url.startswith(("https://", "http://")):
        return None
    if any(ch.isspace() or ch in "()[]<>" for ch in url):
        return None
    return url


def build_summary(
    report: Mapping[str, Any],
    *,
    changed_files: int | None = None,
    report_url: str | None = None,
    max_rules: int = DEFAULT_MAX_RULES,
    max_findings: int = DEFAULT_MAX_FINDINGS,
) -> str:
    """Renders a bounded Markdown summary from a scanner JSON report."""

    raw_findings = report.get("findings")
    findings = (
        [finding for finding in raw_findings if isinstance(finding, Mapping)]
        if isinstance(raw_findings, list)
        else []
    )
    lines = ["### Soroban Security Scan", ""]
    if changed_files is not None:
        lines.extend([f"Changed Rust files scanned: {changed_files}", ""])
    lines.append(f"Findings: {len(findings)}")

    rule_counts: dict[str, int] = {}
    for finding in findings:
        rule_id = _one_line(finding.get("rule_id", "unknown"), 64)
        rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
    top_rules = sorted(rule_counts.items(), key=lambda item: (-item[1], item[0]))[
        : max(0, max_rules)
    ]
    if top_rules:
        lines.extend(["", "Top rules:", ""])
        for rule_id, count in top_rules:
            lines.append(f"- `{rule_id}`: {count}")

    if findings:
        lines.extend(["", "Findings:", ""])
        for finding in findings[: max(0, max_findings)]:
            location = finding.get("location")
            location = location if isinstance(location, Mapping) else {}
            file_name = _one_line(location.get("file", "?"), 120)
            line_number = location.get("line", "?")
            rule_id = _one_line(finding.get("rule_id", "unknown"), 64)
            severity = _one_line(finding.get("severity", "unknown"), 32)
            title = _one_line(finding.get("title", ""), 160)
            lines.append(
                f"- `{rule_id}` **{severity}** `{file_name}:{line_number}` — {title}"
            )
        hidden = len(findings) - max(0, max_findings)
        if hidden > 0:
            lines.append(f"- … and {hidden} more finding(s)")

    url = _safe_report_url(report_url)
    lines.append("")
    if url is not None:
        lines.append(f"[Full JSON report]({url})")
        lines.append("")
    lines.append("_Updated automatically on every push._")
    return "\n".join(lines)


def normalize_body(body: str, marker: str = MARKER) -> str:
    """Returns ``body`` with exactly one marker at the start."""

    cleaned = "\n".join(line for line in body.splitlines() if line.strip() != marker)
    return f"{marker}\n{cleaned.rstrip()}\n"


def _split_authors(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = [part.strip() for part in value.split(",")]
        return [part for part in values if part]
    if isinstance(value, Mapping):
        return []
    try:
        items = list(value)  # type: ignore[arg-type]
    except TypeError:
        return []
    result: list[str] = []
    for item in items:
        result.extend(_split_authors(item))
    return result


def configured_authors(environ: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Returns the configured author logins, defaulting to the Actions bot."""

    source = os.environ if environ is None else environ
    authors: list[str] = []
    for name in (AUTHORS_ENV, AUTHOR_ENV):
        raw = source.get(name, "")
        if raw and raw.strip():
            authors.extend(_split_authors(raw))
    slug = source.get(APP_SLUG_ENV, "").strip()
    if slug:
        authors.append(slug if slug.lower().endswith("[bot]") else f"{slug}[bot]")
    if not authors:
        authors = [DEFAULT_AUTHOR]
    return tuple(authors)


def _author_login(comment: Mapping[str, Any]) -> str | None:
    user = comment.get("user")
    if not isinstance(user, Mapping):
        return None
    login = user.get("login")
    if not isinstance(login, str) or not login.strip():
        return None
    return login.strip().casefold()


def _allowed_authors(
    values: Sequence[object | None],
) -> set[str]:
    provided = False
    allowed: set[str] = set()
    for value in values:
        if value is None:
            continue
        provided = True
        allowed.update(author.casefold() for author in _split_authors(value))
    if not provided:
        allowed.update(author.casefold() for author in configured_authors())
    return allowed


def find_marked_comments(
    comments: Sequence[dict[str, Any]],
    marker: str = MARKER,
    authors: object | None = None,
    *,
    author: object | None = None,
    allowed_authors: object | None = None,
    bot_login: object | None = None,
    author_login: object | None = None,
    author_logins: object | None = None,
) -> list[dict[str, Any]]:
    """Returns eligible comments containing the marker, oldest first.

    Only comments whose ``user.login`` matches a configured bot or token user
    are returned. Marked comments by other users are ignored and left untouched.
    """

    allowed = _allowed_authors(
        (
            authors,
            author,
            allowed_authors,
            bot_login,
            author_login,
            author_logins,
        )
    )
    if not allowed:
        return []
    return [
        comment
        for comment in comments
        if marker in (comment.get("body") or "")
        and _author_login(comment) in allowed
    ]


def upsert_sticky_comment(
    repo: str,
    number: int,
    body: str,
    *,
    marker: str = MARKER,
    dry_run: bool = False,
    runner: Callable[..., str] = run_gh,
    authors: object | None = None,
    author: object | None = None,
    allowed_authors: object | None = None,
    bot_login: object | None = None,
    author_login: object | None = None,
    author_logins: object | None = None,
) -> dict[str, Any]:
    """Creates or updates the sticky comment and removes duplicates.

    Returns a small, JSON-serializable summary suitable for workflow logs.
    """

    body = normalize_body(body, marker)
    comments = list_comments(repo, number, runner=runner)
    marked = find_marked_comments(
        comments,
        marker,
        authors,
        author=author,
        allowed_authors=allowed_authors,
        bot_login=bot_login,
        author_login=author_login,
        author_logins=author_logins,
    )

    if not marked:
        if dry_run:
            return {"action": "create", "comment_id": None, "duplicates_deleted": 0}
        created = create_comment(repo, number, body, runner=runner)
        return {
            "action": "created",
            "comment_id": created.get("id"),
            "duplicates_deleted": 0,
        }

    primary, *duplicates = marked
    primary_id = primary.get("id")
    if primary_id is None:
        raise RuntimeError("the marked pull request comment has no id")

    if dry_run:
        return {
            "action": "update",
            "comment_id": primary_id,
            "duplicates_deleted": len(duplicates),
        }

    if primary.get("body") != body:
        update_comment(repo, primary_id, body, runner=runner)

    for duplicate in duplicates:
        duplicate_id = duplicate.get("id")
        if duplicate_id is not None:
            delete_comment(repo, duplicate_id, runner=runner)

    return {
        "action": "updated",
        "comment_id": primary_id,
        "duplicates_deleted": len(duplicates),
    }


def default_pr_number(event_path: str | None = None) -> int | None:
    """Reads the pull request number from the workflow event payload."""

    event_path = event_path or os.environ.get("GITHUB_EVENT_PATH")
    if not event_path:
        return None
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    number = (event.get("pull_request") or {}).get("number") or event.get("number")
    return int(number) if number is not None else None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY"),
        help="repository in owner/name form (default: GITHUB_REPOSITORY)",
    )
    parser.add_argument(
        "--pr",
        type=int,
        default=default_pr_number(),
        help="pull request number (default: read from GITHUB_EVENT_PATH)",
    )
    parser.add_argument(
        "--body-file",
        type=Path,
        default=None,
        help="Markdown file containing the comment body; the marker is added",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="scanner JSON report used to render counts, top rules, and findings",
    )
    parser.add_argument(
        "--changed-files",
        type=int,
        default=None,
        help="number of changed Rust files scanned (used with --report)",
    )
    parser.add_argument(
        "--report-url",
        default=None,
        help="https(s) link to the full report artifact (used with --report)",
    )
    parser.add_argument(
        "--max-rules",
        type=int,
        default=DEFAULT_MAX_RULES,
        help=f"maximum top rules to list (default: {DEFAULT_MAX_RULES})",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=DEFAULT_MAX_FINDINGS,
        help=f"maximum findings to list (default: {DEFAULT_MAX_FINDINGS})",
    )
    parser.add_argument(
        "--marker",
        default=MARKER,
        help="hidden HTML marker that identifies the sticky comment",
    )
    parser.add_argument(
        "--author",
        dest="authors",
        action="append",
        default=None,
        help=(
            "login allowed to own the sticky comment (repeatable; default: "
            "SOROBAN_SCAN_BOT_LOGIN or github-actions[bot])"
        ),
    )
    parser.add_argument(
        "--bot-login",
        default=None,
        help="alias for --author, useful for a GitHub App <slug>[bot] login",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="list comments and report the intended action without writing",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.repo:
        parser.error("--repo is required (or set GITHUB_REPOSITORY)")
    if args.pr is None:
        parser.error("--pr is required (or provide GITHUB_EVENT_PATH)")
    if args.body_file is not None:
        try:
            body = args.body_file.read_text(encoding="utf-8")
        except OSError as error:
            parser.error(f"cannot read {args.body_file}: {error}")
    elif args.report is not None:
        try:
            report = json.loads(args.report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            parser.error(f"cannot read {args.report}: {error}")
        if not isinstance(report, Mapping):
            parser.error(f"{args.report} must contain a JSON object")
        body = build_summary(
            report,
            changed_files=args.changed_files,
            report_url=args.report_url,
            max_rules=args.max_rules,
            max_findings=args.max_findings,
        )
    else:
        parser.error("either --body-file or --report is required")

    try:
        summary = upsert_sticky_comment(
            args.repo,
            args.pr,
            body,
            marker=args.marker,
            dry_run=args.dry_run,
            authors=args.authors,
            bot_login=args.bot_login,
        )
    except Exception as error:  # noqa: BLE001 - report the API error to the workflow
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
