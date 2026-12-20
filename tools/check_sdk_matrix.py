#!/usr/bin/env python3
"""Validate a scanner JSON report from a pinned Soroban SDK fixture.

Used by the CI ``sdk-matrix`` job. The check is deliberately narrow: it proves
that the scanner classified the fixture as a Soroban contract, detected the
version pinned in its manifest, reports the expected detectors, and emits
``SDK-001`` only for versions outside the supported range.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_RULES = ("SS-001", "SS-008")
UNSUPPORTED_RULES = ("SS-001",)
MIN_SUPPORTED = (20, 5, 0)
MAX_SUPPORTED_EXCLUSIVE = (30, 0, 0)
SDK_WARNING = "SDK-001"


def parse_version(version: str) -> tuple[int, int, int] | None:
    """Parses a strict three-part numeric version, or returns None."""

    parts = version.strip().split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def is_supported(version: str) -> bool:
    parsed = parse_version(version)
    if parsed is None:
        return False
    return MIN_SUPPORTED <= parsed < MAX_SUPPORTED_EXCLUSIVE


def required_rules_for(sdk_version: str) -> tuple[str, ...]:
    """Default detector expectations for the fixture's SDK version."""

    return DEFAULT_RULES if is_supported(sdk_version) else UNSUPPORTED_RULES


def validate(
    report: dict,
    sdk_version: str,
    required_rules: tuple[str, ...] | None = None,
) -> list[str]:
    """Returns a list of human-readable problems; empty means success."""

    problems: list[str] = []
    if required_rules is None:
        required_rules = required_rules_for(sdk_version)
    project = report.get("project") or {}
    if project.get("kind") != "confirmed_soroban":
        problems.append(
            f"expected project.kind 'confirmed_soroban', got {project.get('kind')!r}"
        )

    versions = project.get("soroban_sdk_versions") or []
    if sdk_version not in versions:
        problems.append(
            f"expected soroban-sdk {sdk_version} in {versions!r}"
        )

    findings = report.get("findings") or []
    found_rules = {finding.get("rule_id") for finding in findings}
    for rule in required_rules:
        if rule not in found_rules:
            problems.append(f"expected a finding for {rule}")

    diagnostics = report.get("diagnostics") or []
    diagnostic_codes = {
        diagnostic.get("code")
        for diagnostic in diagnostics
        if isinstance(diagnostic, dict)
    }
    has_sdk_warning = SDK_WARNING in diagnostic_codes
    if parse_version(sdk_version) is None:
        problems.append(f"cannot parse soroban-sdk version {sdk_version!r}")
    elif is_supported(sdk_version):
        if has_sdk_warning:
            problems.append(
                f"unexpected {SDK_WARNING} warning for supported soroban-sdk {sdk_version}"
            )
    elif not has_sdk_warning:
        problems.append(
            f"expected a {SDK_WARNING} warning for unsupported soroban-sdk {sdk_version}"
        )
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="scanner JSON report")
    parser.add_argument(
        "--sdk",
        required=True,
        help="expected soroban-sdk version from the fixture manifest",
    )
    parser.add_argument(
        "--require-rule",
        action="append",
        dest="required_rules",
        default=None,
        help=(
            "rule id that must be reported (repeatable; default: SS-001 and "
            "SS-008 for supported versions, SS-001 for unsupported versions)"
        ),
    )
    args = parser.parse_args()

    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"error: cannot read {args.report}: {error}", file=sys.stderr)
        return 1

    required_rules = (
        tuple(args.required_rules)
        if args.required_rules is not None
        else required_rules_for(args.sdk)
    )
    problems = validate(report, args.sdk, required_rules)
    if problems:
        print(f"sdk-matrix check failed for soroban-sdk {args.sdk}:")
        for problem in problems:
            print(f"  - {problem}")
        return 1

    print(
        f"OK: soroban-sdk {args.sdk} fixture classified as confirmed_soroban "
        f"with {', '.join(required_rules)} findings."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())