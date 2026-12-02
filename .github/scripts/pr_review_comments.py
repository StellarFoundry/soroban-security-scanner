#!/usr/bin/env python3
"""Create bounded inline pull-request review comments for mapped findings.

Only findings on added diff lines are eligible. Findings on unchanged lines stay
in the sticky summary comment, which avoids stale or misleading review notes.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from github_api import (
    create_pull_request_review_comment,
    list_pull_request_files,
)

DEFAULT_MAX_COMMENTS = 50
MAX_COMMENT_BODY = 65_000


def added_lines(patch: object) -> set[int]:
    """Returns new-file line numbers represented by added lines in a patch."""

    if not isinstance(patch, str):
        return set()
    lines: set[int] = set()
    new_line: int | None = None
    for text in patch.splitlines():
        if text.startswith("@@ "):
            match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", text)
            new_line = int(match.group(1)) if match else None
        elif new_line is not None:
            if text.startswith("+") and not text.startswith("+++"):
                lines.add(new_line)
                new_line += 1
            elif text.startswith("-") and not text.startswith("---"):
                continue
            elif not text.startswith("\\"):
                new_line += 1
    return lines


def diff_positions(files: Iterable[Mapping[str, Any]]) -> set[tuple[str, int]]:
    """Builds the set of eligible ``(path, line)`` positions from PR patches."""

    positions: set[tuple[str, int]] = set()
    for changed_file in files:
        filename = changed_file.get("filename")
        if not isinstance(filename, str):
            continue
        for line in added_lines(changed_file.get("patch")):
            positions.add((filename.replace("\\", "/"), line))
    return positions


def finding_position(finding: Mapping[str, Any]) -> tuple[str, int] | None:
    location = finding.get("location")
    if not isinstance(location, Mapping):
        return None
    path, line = location.get("file"), location.get("line")
    if (
        not isinstance(path, str)
        or isinstance(line, bool)
        or not isinstance(line, int)
    ):
        return None
    if line < 1:
        return None
    return path.replace("\\", "/"), line


def grouped_mapped_findings(
    findings: Iterable[Mapping[str, Any]], positions: set[tuple[str, int]]
) -> dict[tuple[str, int], list[Mapping[str, Any]]]:
    """Groups only findings whose source line is an added PR diff line."""

    groups: dict[tuple[str, int], list[Mapping[str, Any]]] = defaultdict(list)
    for finding in findings:
        position = finding_position(finding)
        if position in positions:
            groups[position].append(finding)
    return dict(groups)


def comment_body(findings: Sequence[Mapping[str, Any]]) -> str:
    """Renders one concise, bounded review comment for all findings on a line."""

    lines = ["**Soroban Security Scan**"]
    for finding in findings:
        rule_id = str(finding.get("rule_id", "soroban-scan"))
        severity = str(finding.get("severity", "info"))
        title = str(finding.get("title", "Security finding"))
        lines.append(f"- `{rule_id}` **{severity}**: {title}")
    body = "\n".join(lines)
    return body[:MAX_COMMENT_BODY]


def build_comments(
    report: Mapping[str, Any], files: Iterable[Mapping[str, Any]], *, max_comments: int
) -> list[dict[str, Any]]:
    """Creates API payloads for eligible groups, in deterministic report order."""

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("report is missing a findings array")
    if not 1 <= max_comments <= DEFAULT_MAX_COMMENTS:
        raise ValueError(f"max_comments must be between 1 and {DEFAULT_MAX_COMMENTS}")
    groups = grouped_mapped_findings(
        (finding for finding in findings if isinstance(finding, Mapping)),
        diff_positions(files),
    )
    comments: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        position = finding_position(finding)
        if position not in groups:
            continue
        grouped = groups.pop(position)
        path, line = position
        comments.append(
            {
                "path": path,
                "line": line,
                "side": "RIGHT",
                "body": comment_body(grouped),
            }
        )
        if len(comments) == max_comments:
            break
    return comments


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report", type=Path, required=True, help="scanner JSON report"
    )
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--pr", type=int, required=True, help="pull request number")
    parser.add_argument("--head-sha", required=True, help="pull request head commit SHA")
    parser.add_argument("--max-comments", type=int, default=DEFAULT_MAX_COMMENTS)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.repo:
        print("error: --repo is required (or set GITHUB_REPOSITORY)", file=sys.stderr)
        return 2
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        comments = build_comments(
            report,
            list_pull_request_files(args.repo, args.pr),
            max_comments=args.max_comments,
        )
        for comment in comments:
            comment["commit_id"] = args.head_sha
        if not args.dry_run:
            for comment in comments:
                create_pull_request_review_comment(args.repo, args.pr, comment)
    except Exception as error:  # noqa: BLE001 - report the API error to the workflow
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"comments_created": len(comments)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
