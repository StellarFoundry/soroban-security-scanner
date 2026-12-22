"""Typed request and response shapes for the soroban-scan service API."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

try:
    from typing import Literal, TypedDict
except ImportError:  # pragma: no cover - Python < 3.8
    raise

Severity = str
JobStatus = Literal["queued", "running", "completed", "failed"]


class ReportTool(TypedDict, total=False):
    name: str
    version: str
    information_uri: str


class ReportProject(TypedDict, total=False):
    root: str
    kind: str
    source_files: int
    soroban_sdk_versions: List[str]


class ReportStats(TypedDict, total=False):
    files_analyzed: int
    rules_run: int
    rules_skipped: int
    findings_raw: int
    findings_rejected: int
    mode: str
    suppressions_detected: int
    findings_suppressed: int


class FindingLocation(TypedDict, total=False):
    file: str
    line: int


class Finding(TypedDict, total=False):
    rule_id: str
    severity: Severity
    title: str
    confidence: str
    description: str
    evidence: str
    remediation: str
    location: FindingLocation


class Report(TypedDict, total=False):
    """The JSON report described by docs/integration/report.schema.json (v1)."""

    schema_version: str
    tool: ReportTool
    project: ReportProject
    stats: ReportStats
    effective_config: Dict[str, Any]
    findings: List[Finding]
    diagnostics: List[Any]


class ApiErrorBody(TypedDict, total=False):
    code: str
    message: str
    details: Any


class SubmitScanRequest(TypedDict, total=False):
    """Body of ``POST /v1/scans``. ``file`` defaults to ``input.rs`` server-side."""

    source: str
    file: str


class ScanSubmission(TypedDict, total=False):
    job_id: str
    status: JobStatus


class Job(TypedDict, total=False):
    job_id: str
    status: JobStatus
    report: Report
    error: ApiErrorBody


class CompletedJob(TypedDict, total=False):
    job_id: str
    status: JobStatus
    report: Report


TokenProvider = Callable[[], str]
