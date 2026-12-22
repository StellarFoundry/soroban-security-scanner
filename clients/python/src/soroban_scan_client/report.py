"""Structural validation for scan reports."""

from __future__ import annotations

from typing import Any, cast

from .errors import InvalidResponseError
from .types import Report

SUPPORTED_REPORT_SCHEMA_VERSION = "1"

_REQUIRED_OBJECTS = ("tool", "project", "stats", "effective_config")


def parse_report(value: Any) -> Report:
    """Check that a value has the shape of a report (``schema_version`` "1").

    This is a structural sanity check of the required top-level fields, not a
    full JSON Schema validation. Unknown extra fields are preserved.
    """
    if not isinstance(value, dict):
        raise InvalidResponseError("report must be a JSON object")
    if value.get("schema_version") != SUPPORTED_REPORT_SCHEMA_VERSION:
        raise InvalidResponseError("unsupported report schema_version")
    for key in _REQUIRED_OBJECTS:
        if not isinstance(value.get(key), dict):
            raise InvalidResponseError(f'report is missing the "{key}" object')
    findings = value.get("findings")
    if not isinstance(findings, list):
        raise InvalidResponseError('report is missing the "findings" array')
    if "diagnostics" not in value:
        raise InvalidResponseError('report is missing "diagnostics"')
    for finding in findings:
        if (
            not isinstance(finding, dict)
            or not isinstance(finding.get("rule_id"), str)
            or not isinstance(finding.get("severity"), str)
        ):
            raise InvalidResponseError("report contains a malformed finding")
    return cast(Report, value)
