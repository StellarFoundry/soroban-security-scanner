"""Typed Python client for the soroban-scan service API."""

from __future__ import annotations

import http.client
import json
import math
import re
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple, cast

from .errors import (
    ApiError,
    ClientTimeoutError,
    InvalidResponseError,
    PollTimeoutError,
    ResponseTooLargeError,
    ScanFailedError,
    SorobanScanError,
    TransportError,
)
from .report import parse_report
from .types import (
    ApiErrorBody,
    CompletedJob,
    Job,
    JobStatus,
    Report,
    ScanSubmission,
    SubmitScanRequest,
    TokenProvider,
)
from .validate import validate_base_url

DEFAULT_TIMEOUT_MS = 30_000
MAX_TIMEOUT_MS = 300_000
DEFAULT_MAX_REQUEST_BYTES = 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_BYTES_LIMIT = 100 * 1024 * 1024
DEFAULT_POLL_INTERVAL_MS = 1_000
MAX_POLL_INTERVAL_MS = 60_000
DEFAULT_POLL_TIMEOUT_MS = 600_000
MAX_POLL_TIMEOUT_MS = 3_600_000
DEFAULT_MAX_RETRIES = 2
MAX_RETRIES = 5
DEFAULT_RETRY_BACKOFF_MS = 250
MAX_RETRY_BACKOFF_MS = 10_000
MAX_RETRY_DELAY_MS = 30_000
MAX_TOKEN_LENGTH = 4096
JOB_STATES = ("queued", "running", "completed", "failed")
RETRYABLE_STATUSES = frozenset((429, 500, 502, 503, 504))
ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
FILE_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,126}\.rs$")
TOKEN_UNSAFE = re.compile(r"[\s\x00-\x1f\x7f]")
_READ_CHUNK = 65_536


def _bounded_integer(
    name: str,
    value: object,
    fallback: int,
    minimum: int,
    maximum: int,
) -> int:
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, int) or not (
        minimum <= value <= maximum
    ):
        raise SorobanScanError(
            f"{name} must be an integer between {minimum} and {maximum}"
        )
    return value


def _assert_token(token: object) -> str:
    if (
        not isinstance(token, str)
        or len(token) == 0
        or len(token) > MAX_TOKEN_LENGTH
        or TOKEN_UNSAFE.search(token) is not None
    ):
        raise SorobanScanError(
            "token must be a non-empty string without whitespace or control "
            "characters (max 4096 characters)"
        )
    return token


def _assert_job_id(job_id: object) -> str:
    if not isinstance(job_id, str) or ID_PATTERN.fullmatch(job_id) is None:
        raise SorobanScanError(
            "job id must be 1-128 characters of A-Z, a-z, 0-9, '.', '_' or '-'"
        )
    return job_id


def _truncate(text: str, maximum: int) -> str:
    return text[:maximum] if len(text) > maximum else text


def _parse_job_status(value: object) -> Optional[JobStatus]:
    if isinstance(value, str) and value in JOB_STATES:
        return cast(JobStatus, value)
    return None


def _parse_error_body(value: object) -> Optional[ApiErrorBody]:
    if (
        isinstance(value, dict)
        and isinstance(value.get("code"), str)
        and isinstance(value.get("message"), str)
    ):
        body: ApiErrorBody = {
            "code": _truncate(value["code"], 100),
            "message": _truncate(value["message"], 500),
        }
        if "details" in value:
            body["details"] = value["details"]
        return body
    return None


def _validate_submit_request(request: object) -> SubmitScanRequest:
    if not isinstance(request, dict):
        raise SorobanScanError("scan request must be an object")
    source = request.get("source")
    if not isinstance(source, str) or len(source) == 0:
        raise SorobanScanError("source must be a non-empty string")
    file = request.get("file")
    if file is not None:
        if (
            not isinstance(file, str)
            or FILE_PATTERN.fullmatch(file) is None
            or ".." in file
        ):
            raise SorobanScanError(
                "file must be a plain .rs file name such as lib.rs (no directories)"
            )
    return cast(SubmitScanRequest, request)


def _parse_submission(data: object) -> ScanSubmission:
    if not isinstance(data, dict):
        raise InvalidResponseError("submission response must be a JSON object")
    job_id = data.get("job_id")
    if not isinstance(job_id, str) or ID_PATTERN.fullmatch(job_id) is None:
        raise InvalidResponseError("submission response has an invalid job id")
    return {
        "job_id": job_id,
        "status": _parse_job_status(data.get("status")) or "queued",
    }


def _parse_job(data: object, expected_id: str, http_status: int) -> Job:
    if not isinstance(data, dict):
        raise InvalidResponseError("job response must be a JSON object")
    if data.get("job_id") != expected_id:
        raise InvalidResponseError("job response id does not match the request")
    status = _parse_job_status(data.get("status"))
    if status is None:
        if http_status == 202:
            status = "running"
        else:
            raise InvalidResponseError("job response has an unknown status")
    job: Job = {"job_id": expected_id, "status": status}
    if status == "completed":
        raw: Any = data.get("report")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                raise InvalidResponseError("job report is not valid JSON") from None
        if raw is None:
            raise InvalidResponseError("completed job has no report")
        job["report"] = parse_report(raw)
    elif status == "failed":
        job["error"] = _parse_error_body(data.get("error")) or {
            "code": "scan_failed",
            "message": "scan failed",
        }
    return job


def _header(headers: object, name: str) -> Optional[str]:
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if getter is None:
        return None
    value = getter(name)
    return value if isinstance(value, str) else None


def _parse_retry_after(headers: object) -> Optional[float]:
    raw = _header(headers, "Retry-After")
    if raw is None:
        return None
    try:
        seconds = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return seconds


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the bearer token cannot be forwarded elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None

    def http_error_301(self, req, fp, code, msg, headers):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


class SorobanScanClient:
    """Client for the scan API described in docs/service-api.md.

    Submits Rust source, polls the job, and reads its report. Only idempotent
    ``GET`` requests are retried; ``POST /v1/scans`` submissions are never
    retried automatically so duplicate work cannot be queued blindly.
    """

    def __init__(
        self,
        base_url: str,
        token: object,
        *,
        timeout_ms: Optional[int] = None,
        max_response_bytes: Optional[int] = None,
        max_request_bytes: Optional[int] = None,
        max_retries: Optional[int] = None,
        retry_backoff_ms: Optional[int] = None,
    ) -> None:
        self._base_url = validate_base_url(base_url)

        if isinstance(token, str):
            _assert_token(token)
            self._token_provider: TokenProvider = lambda: token
        elif callable(token):
            self._token_provider = cast(TokenProvider, token)
        else:
            raise SorobanScanError(
                "token must be a string or a function returning one"
            )

        self._timeout_ms = _bounded_integer(
            "timeout_ms", timeout_ms, DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS
        )
        self._max_response_bytes = _bounded_integer(
            "max_response_bytes",
            max_response_bytes,
            DEFAULT_MAX_RESPONSE_BYTES,
            1,
            MAX_BYTES_LIMIT,
        )
        self._max_request_bytes = _bounded_integer(
            "max_request_bytes",
            max_request_bytes,
            DEFAULT_MAX_REQUEST_BYTES,
            1,
            MAX_BYTES_LIMIT,
        )
        self._max_retries = _bounded_integer(
            "max_retries", max_retries, DEFAULT_MAX_RETRIES, 0, MAX_RETRIES
        )
        self._retry_backoff_ms = _bounded_integer(
            "retry_backoff_ms",
            retry_backoff_ms,
            DEFAULT_RETRY_BACKOFF_MS,
            0,
            MAX_RETRY_BACKOFF_MS,
        )

    def submit_scan(self, request: SubmitScanRequest) -> ScanSubmission:
        """``POST /v1/scans``: queue a scan job. Never retried automatically."""
        validated = _validate_submit_request(request)
        body: Dict[str, str] = {"source": validated["source"]}
        if validated.get("file") is not None:
            body["file"] = cast(str, validated["file"])
        _, data, _ = self._request("POST", "/v1/scans", body)
        return _parse_submission(data)

    def get_job(self, job_id: str) -> Job:
        """``GET /v1/jobs/{id}``: fetch the current state of a job."""
        valid_id = _assert_job_id(job_id)
        status, data, _ = self._request("GET", f"/v1/jobs/{valid_id}")
        return _parse_job(data, valid_id, status)

    def wait_for_job(
        self,
        job_id: str,
        *,
        interval_ms: Optional[int] = None,
        timeout_ms: Optional[int] = None,
    ) -> CompletedJob:
        """Poll until the job completes, with a growing delay between polls.

        Raises ``ScanFailedError`` if the job fails and ``PollTimeoutError`` if
        it does not finish within ``timeout_ms``.
        """
        valid_id = _assert_job_id(job_id)
        interval = _bounded_integer(
            "interval_ms",
            interval_ms,
            DEFAULT_POLL_INTERVAL_MS,
            1,
            MAX_POLL_INTERVAL_MS,
        )
        timeout = _bounded_integer(
            "timeout_ms",
            timeout_ms,
            DEFAULT_POLL_TIMEOUT_MS,
            1,
            MAX_POLL_TIMEOUT_MS,
        )
        deadline = time.monotonic() + timeout / 1000.0
        delay = interval

        while True:
            job = self.get_job(valid_id)
            if job.get("status") == "completed" and job.get("report") is not None:
                return cast(CompletedJob, job)
            if job.get("status") == "failed":
                raise ScanFailedError(cast(Dict[str, Any], job))
            if time.monotonic() + delay / 1000.0 > deadline:
                raise PollTimeoutError(
                    f"job {valid_id} did not finish within {timeout} ms"
                )
            time.sleep(delay / 1000.0)
            delay = min(math.ceil(delay * 1.5), MAX_POLL_INTERVAL_MS)

    def get_report(self, job_id: str) -> Report:
        """Return the report of a completed job, or raise if not finished."""
        valid_id = _assert_job_id(job_id)
        job = self.get_job(valid_id)
        if job.get("status") == "completed" and job.get("report") is not None:
            return cast(Report, job["report"])
        if job.get("status") == "failed":
            raise ScanFailedError(cast(Dict[str, Any], job))
        raise SorobanScanError(
            f"job {valid_id} is not finished (status: {job.get('status')})"
        )

    def scan(
        self,
        request: SubmitScanRequest,
        *,
        interval_ms: Optional[int] = None,
        timeout_ms: Optional[int] = None,
    ) -> Report:
        """Convenience: submit, wait for completion, and return the report."""
        submission = self.submit_scan(request)
        job_id = cast(str, submission["job_id"])
        job = self.wait_for_job(
            job_id, interval_ms=interval_ms, timeout_ms=timeout_ms
        )
        return cast(Report, job["report"])

    def _retry_delay_ms(
        self, attempt: int, retry_after: Optional[float]
    ) -> int:
        if retry_after is not None:
            return min(
                max(0, int(math.ceil(retry_after * 1000))), MAX_RETRY_DELAY_MS
            )
        return min(
            self._retry_backoff_ms * (2 ** attempt), MAX_RETRY_BACKOFF_MS
        )

    def _request(
        self, method: str, path: str, body: Optional[object] = None
    ) -> Tuple[int, Any, object]:
        retryable = method == "GET"
        attempt = 0
        while True:
            try:
                return self._attempt(method, path, body)
            except ApiError as err:
                if (
                    retryable
                    and attempt < self._max_retries
                    and err.status in RETRYABLE_STATUSES
                ):
                    delay = self._retry_delay_ms(attempt, err.retry_after)
                    if delay > 0:
                        time.sleep(delay / 1000.0)
                    attempt += 1
                    continue
                raise
            except (TransportError, ClientTimeoutError) as err:
                if retryable and attempt < self._max_retries:
                    delay = self._retry_delay_ms(attempt, None)
                    if delay > 0:
                        time.sleep(delay / 1000.0)
                    attempt += 1
                    continue
                raise err

    def _attempt(
        self, method: str, path: str, body: Optional[object]
    ) -> Tuple[int, Any, object]:
        token = _assert_token(self._token_provider())

        payload: Optional[bytes] = None
        if body is not None:
            payload = json.dumps(
                body, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            if len(payload) > self._max_request_bytes:
                raise SorobanScanError(
                    "request body exceeds the configured size limit"
                )

        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            f"{self._base_url}{path}",
            data=payload,
            headers=headers,
            method=method,
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        timeout_seconds = self._timeout_ms / 1000.0

        try:
            response = opener.open(request, timeout=timeout_seconds)
        except urllib.error.HTTPError as err:
            try:
                try:
                    text = self._read_body(err)
                except ResponseTooLargeError:
                    raise
                except (TimeoutError, socket.timeout) as read_err:
                    raise ClientTimeoutError(
                        f"request timed out after {self._timeout_ms} ms"
                    ) from read_err
                except (OSError, http.client.HTTPException) as read_err:
                    raise TransportError("request failed") from read_err
                retry_after = _parse_retry_after(err.headers)
                raise self._api_error(err.code, text, retry_after) from None
            finally:
                err.close()
        except urllib.error.URLError as err:
            if isinstance(err.reason, (TimeoutError, socket.timeout)):
                raise ClientTimeoutError(
                    f"request timed out after {self._timeout_ms} ms"
                ) from err
            raise TransportError("request failed") from err
        except (TimeoutError, socket.timeout) as err:
            raise ClientTimeoutError(
                f"request timed out after {self._timeout_ms} ms"
            ) from err
        except (OSError, http.client.HTTPException) as err:
            raise TransportError("request failed") from err

        try:
            status = response.status
            response_headers = response.headers
            try:
                text = self._read_body(response)
            except ResponseTooLargeError:
                raise
            except (TimeoutError, socket.timeout) as read_err:
                raise ClientTimeoutError(
                    f"request timed out after {self._timeout_ms} ms"
                ) from read_err
            except (OSError, http.client.HTTPException) as read_err:
                raise TransportError("request failed") from read_err
        finally:
            response.close()

        if not (200 <= status < 300):
            retry_after = _parse_retry_after(response_headers)
            raise self._api_error(status, text, retry_after)
        if len(text) == 0:
            raise InvalidResponseError("response body is empty")
        try:
            data: Any = json.loads(text)
        except ValueError:
            raise InvalidResponseError("response body is not valid JSON") from None
        return status, data, response_headers

    def _read_body(self, response: object) -> str:
        headers = getattr(response, "headers", None)
        declared_raw = _header(headers, "Content-Length")
        if declared_raw is not None:
            try:
                declared = int(declared_raw.strip())
            except ValueError:
                declared = None
            if declared is not None and declared > self._max_response_bytes:
                raise ResponseTooLargeError(
                    "response body exceeds the configured size limit"
                )

        read = getattr(response, "read")
        chunks: List[bytes] = []
        total = 0
        limit = self._max_response_bytes
        while True:
            remaining = limit + 1 - total
            if remaining <= 0:
                raise ResponseTooLargeError(
                    "response body exceeds the configured size limit"
                )
            chunk = read(min(_READ_CHUNK, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ResponseTooLargeError(
                    "response body exceeds the configured size limit"
                )
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")

    @staticmethod
    def _api_error(
        status: int, text: str, retry_after: Optional[float]
    ) -> ApiError:
        body: ApiErrorBody = {
            "code": f"http_{status}",
            "message": f"HTTP {status}",
        }
        try:
            parsed: Any = json.loads(text)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            candidate = parsed.get("error")
            if not isinstance(candidate, dict):
                candidate = parsed
            error = _parse_error_body(candidate)
            if error is not None:
                body = error
        return ApiError(status, body, retry_after)
