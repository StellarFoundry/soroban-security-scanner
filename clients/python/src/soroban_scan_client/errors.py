"""Typed errors raised by the soroban-scan Python API client."""

from __future__ import annotations

from typing import Any, Dict, Optional

from .types import ApiErrorBody


class SorobanScanError(Exception):
    """Base class for every error raised by this package."""


class InvalidBaseUrlError(SorobanScanError):
    """The configured API base URL is missing, malformed, or unsafe."""


class InvalidResponseError(SorobanScanError):
    """The server returned a body that does not match the documented schema."""


class ClientTimeoutError(SorobanScanError):
    """A single HTTP request exceeded the configured timeout."""


class ResponseTooLargeError(SorobanScanError):
    """A response body exceeded the configured size limit."""


class PollTimeoutError(SorobanScanError):
    """A job did not reach a terminal state within the polling timeout."""


class TransportError(SorobanScanError):
    """The request failed at the network or transport layer."""


class ApiError(SorobanScanError):
    """The server answered with a non-2xx status code."""

    def __init__(
        self,
        status: int,
        body: ApiErrorBody,
        retry_after: Optional[float] = None,
    ) -> None:
        code = body.get("code", f"http_{status}")
        message = body.get("message", f"HTTP {status}")
        super().__init__(f"{code}: {message} (HTTP {status})")
        self.status = status
        self.code = code
        self.details: Any = body.get("details")
        self.retry_after = retry_after


class ScanFailedError(SorobanScanError):
    """The scan job reached the ``failed`` state."""

    def __init__(self, job: Dict[str, Any]) -> None:
        error = job.get("error")
        if isinstance(error, dict):
            code = error.get("code", "scan_failed")
            message = error.get("message", "scan failed")
            text = f"scan job {job.get('job_id')} failed: {code}: {message}"
        else:
            text = f"scan job {job.get('job_id')} failed"
        super().__init__(text)
        self.job = job
