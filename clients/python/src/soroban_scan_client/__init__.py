"""Dependency-free Python client for the soroban-scan service API."""

from .client import SorobanScanClient
from .errors import (
    ApiError,
    ClientTimeoutError,
    InvalidBaseUrlError,
    InvalidResponseError,
    PollTimeoutError,
    ResponseTooLargeError,
    ScanFailedError,
    SorobanScanError,
    TransportError,
)
from .report import SUPPORTED_REPORT_SCHEMA_VERSION, parse_report
from .types import (
    ApiErrorBody,
    CompletedJob,
    Finding,
    FindingLocation,
    Job,
    JobStatus,
    Report,
    ReportProject,
    ReportStats,
    ReportTool,
    ScanSubmission,
    Severity,
    SubmitScanRequest,
    TokenProvider,
)
from .validate import validate_base_url

__all__ = [
    "ApiError",
    "ApiErrorBody",
    "ClientTimeoutError",
    "CompletedJob",
    "Finding",
    "FindingLocation",
    "InvalidBaseUrlError",
    "InvalidResponseError",
    "Job",
    "JobStatus",
    "PollTimeoutError",
    "Report",
    "ReportProject",
    "ReportStats",
    "ReportTool",
    "ResponseTooLargeError",
    "SUPPORTED_REPORT_SCHEMA_VERSION",
    "ScanFailedError",
    "ScanSubmission",
    "Severity",
    "SorobanScanClient",
    "SorobanScanError",
    "SubmitScanRequest",
    "TokenProvider",
    "TransportError",
    "parse_report",
    "validate_base_url",
]
