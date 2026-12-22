"""Tests for the Python scan API client against a local mock HTTP server."""

from __future__ import annotations

import json
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
CLIENT_SRC = ROOT / "clients" / "python" / "src"
if str(CLIENT_SRC) not in sys.path:
    sys.path.insert(0, str(CLIENT_SRC))

from soroban_scan_client import (  # noqa: E402
    ApiError,
    ClientTimeoutError,
    InvalidBaseUrlError,
    InvalidResponseError,
    PollTimeoutError,
    ResponseTooLargeError,
    ScanFailedError,
    SorobanScanClient,
    SorobanScanError,
    parse_report,
    validate_base_url,
)

TOKEN = "test-token-123"
REQUEST = {"source": "pub fn f() {}", "file": "lib.rs"}


def sample_report() -> Dict[str, Any]:
    return {
        "schema_version": "1",
        "tool": {
            "name": "soroban-scan",
            "version": "0.1.0",
            "information_uri": "https://example.com",
        },
        "project": {
            "root": ".",
            "kind": "confirmed_soroban",
            "source_files": 1,
            "soroban_sdk_versions": ["21.7.7"],
        },
        "stats": {
            "files_analyzed": 1,
            "rules_run": 1,
            "rules_skipped": 0,
            "findings_raw": 1,
            "findings_rejected": 0,
        },
        "effective_config": {},
        "findings": [
            {
                "rule_id": "SS-001",
                "severity": "high",
                "title": "Missing authorization",
                "location": {"file": "lib.rs", "line": 3},
            }
        ],
        "diagnostics": [],
    }


def json_response(
    status: int, payload: Any, headers: Optional[Dict[str, str]] = None
) -> Tuple[int, Any, Dict[str, str]]:
    return status, payload, dict(headers or {})


class MockServer:
    """Loopback HTTP server that records requests and delegates responses."""

    def __init__(
        self,
        handler: Callable[[Dict[str, Any]], Optional[Tuple[int, Any, Dict[str, str]]]],
    ) -> None:
        self.requests: List[Dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self._handle()

            def do_POST(self) -> None:  # noqa: N802
                self._handle()

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                body: Any = None
                if raw:
                    try:
                        body = json.loads(raw.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        body = raw
                record = {
                    "method": self.command,
                    "url": self.path,
                    "headers": {
                        key.lower(): value for key, value in self.headers.items()
                    },
                    "body": body,
                }
                outer.requests.append(record)
                result = handler(record)
                if result is None:
                    return
                status, payload, extra_headers = result
                headers = dict(extra_headers)
                if isinstance(payload, (dict, list)):
                    data = json.dumps(payload).encode("utf-8")
                    content_type = "application/json"
                elif isinstance(payload, bytes):
                    data = payload
                    content_type = headers.pop(
                        "Content-Type", "application/octet-stream"
                    )
                else:
                    data = str(payload).encode("utf-8")
                    content_type = headers.pop(
                        "Content-Type", "text/plain; charset=utf-8"
                    )
                if "Content-Type" not in headers:
                    headers["Content-Type"] = content_type
                headers["Content-Length"] = str(len(data))
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                if data:
                    self.wfile.write(data)
                    self.wfile.flush()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        host, port = self._server.server_address[:2]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class ClientTestCase(unittest.TestCase):
    def with_server(
        self,
        handler: Callable[
            [Dict[str, Any]], Optional[Tuple[int, Any, Dict[str, str]]]
        ],
    ) -> MockServer:
        server = MockServer(handler)
        self.addCleanup(server.close)
        return server

    def new_client(
        self, server: MockServer, token: Any = TOKEN, **extra: Any
    ) -> SorobanScanClient:
        options: Dict[str, Any] = {"timeout_ms": 2000}
        options.update(extra)
        return SorobanScanClient(server.base_url, token, **options)


class ValidationTests(ClientTestCase):
    def test_validate_base_url_accepts_https_and_loopback_http(self) -> None:
        self.assertEqual(
            validate_base_url("https://scan.example.com"),
            "https://scan.example.com",
        )
        self.assertEqual(
            validate_base_url("https://scan.example.com/"),
            "https://scan.example.com",
        )
        self.assertEqual(
            validate_base_url("https://scan.example.com/api/"),
            "https://scan.example.com/api",
        )
        self.assertEqual(
            validate_base_url("  https://Scan.Example.com:8443  "),
            "https://scan.example.com:8443",
        )
        self.assertEqual(
            validate_base_url("http://localhost:8080"), "http://localhost:8080"
        )
        self.assertEqual(
            validate_base_url("http://127.0.0.1:9000"), "http://127.0.0.1:9000"
        )
        self.assertEqual(
            validate_base_url("http://[::1]:9000"), "http://[::1]:9000"
        )

    def test_validate_base_url_rejects_unsafe_or_malformed_urls(self) -> None:
        bad = [
            "",
            "   ",
            None,
            42,
            "scan.example.com",
            "ftp://scan.example.com",
            "javascript:alert(1)",
            "http://scan.example.com",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "https://user:pass@scan.example.com",
            "https://scan.example.com?x=1",
            "https://scan.example.com/#frag",
            "https://scan example.com",
            "https://scan.example.com\\evil",
            "https://" + "a" * 3000 + ".com",
        ]
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(InvalidBaseUrlError):
                    validate_base_url(value)

    def test_validate_base_url_errors_never_include_the_url(self) -> None:
        with self.assertRaises(InvalidBaseUrlError) as context:
            validate_base_url("https://user:s3cr3t@scan.example.com")
        self.assertNotIn("s3cr3t", str(context.exception))

    def test_constructor_validates_options(self) -> None:
        with self.assertRaises(SorobanScanError):
            SorobanScanClient("https://scan.example.com", "")
        with self.assertRaises(SorobanScanError):
            SorobanScanClient("https://scan.example.com", "has space")
        with self.assertRaises(SorobanScanError):
            SorobanScanClient("https://scan.example.com", "line\nbreak")
        with self.assertRaises(SorobanScanError):
            SorobanScanClient("https://scan.example.com", 5)  # type: ignore[arg-type]
        with self.assertRaises(SorobanScanError):
            SorobanScanClient("https://scan.example.com", TOKEN, timeout_ms=0)
        with self.assertRaises(SorobanScanError):
            SorobanScanClient(
                "https://scan.example.com", TOKEN, max_response_bytes=-1
            )
        with self.assertRaises(SorobanScanError):
            SorobanScanClient(
                "https://scan.example.com", TOKEN, max_retries=99
            )
        with self.assertRaises(SorobanScanError):
            SorobanScanClient(
                "https://scan.example.com", TOKEN, retry_backoff_ms=-1
            )
        with self.assertRaises(InvalidBaseUrlError):
            SorobanScanClient("http://scan.example.com", TOKEN)


class RequestTests(ClientTestCase):
    def test_submit_scan_posts_source_and_file_with_bearer_auth(self) -> None:
        def handler(record):
            return json_response(
                202, {"job_id": "job-1", "status": "queued"}
            )

        server = self.with_server(handler)
        submission = self.new_client(server).submit_scan(REQUEST)
        self.assertEqual(
            submission, {"job_id": "job-1", "status": "queued"}
        )
        request = server.requests[0]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], "/v1/scans")
        self.assertEqual(
            request["headers"]["authorization"], f"Bearer {TOKEN}"
        )
        self.assertIn("application/json", request["headers"]["content-type"])
        self.assertEqual(
            request["body"],
            {"source": "pub fn f() {}", "file": "lib.rs"},
        )

    def test_submit_scan_omits_file_when_not_given(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                202, {"job_id": "job-1", "status": "queued"}
            )
        )
        self.new_client(server).submit_scan({"source": "pub fn f() {}"})
        self.assertEqual(
            server.requests[0]["body"], {"source": "pub fn f() {}"}
        )

    def test_submit_scan_rejects_bad_requests_without_sending_anything(
        self,
    ) -> None:
        server = self.with_server(
            lambda record: json_response(
                202, {"job_id": "job-1", "status": "queued"}
            )
        )
        client = self.new_client(server, max_request_bytes=64)
        bad = [
            None,
            {},
            {"source": ""},
            {"source": 5},
            {"source": "x", "file": "../a.rs"},
            {"source": "x", "file": "a/b.rs"},
            {"source": "x", "file": "a\\b.rs"},
            {"source": "x", "file": "notes.txt"},
            {"source": "x", "file": "a..b.rs"},
            {"source": "x", "file": 5},
            {"source": "x" * 500},
        ]
        for request in bad:
            with self.subTest(request=request):
                with self.assertRaises(SorobanScanError):
                    client.submit_scan(request)  # type: ignore[arg-type]
        self.assertEqual(len(server.requests), 0)

    def test_get_job_rejects_unsafe_ids_locally(self) -> None:
        server = self.with_server(lambda record: json_response(200, {}))
        client = self.new_client(server)
        for job_id in ["../etc", "a/b", "", "x" * 200, "a b"]:
            with self.subTest(job_id=job_id):
                with self.assertRaises(SorobanScanError):
                    client.get_job(job_id)
        self.assertEqual(len(server.requests), 0)

    def test_api_errors_become_api_error_and_never_leak_token(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                401,
                {
                    "error": {
                        "code": "unauthorized",
                        "message": "missing or invalid bearer token",
                    }
                },
            )
        )
        with self.assertRaises(ApiError) as context:
            self.new_client(server).get_job("job-1")
        error = context.exception
        self.assertEqual(error.status, 401)
        self.assertEqual(error.code, "unauthorized")
        self.assertNotIn(TOKEN, str(error))

    def test_documented_error_codes_map_to_api_error(self) -> None:
        cases = [
            (400, "invalid_request"),
            (413, "payload_too_large"),
            (503, "store_full"),
            (503, "authentication_not_configured"),
            (404, "not_found"),
        ]
        for status, code in cases:
            with self.subTest(code=code):
                server = self.with_server(
                    lambda record, s=status, c=code: json_response(
                        s, {"error": {"code": c, "message": "x"}}
                    )
                )
                with self.assertRaises(ApiError) as context:
                    self.new_client(server).submit_scan(REQUEST)
                self.assertEqual(context.exception.status, status)
                self.assertEqual(context.exception.code, code)

    def test_non_json_error_bodies_fall_back_to_status_based_error(self) -> None:
        server = self.with_server(
            lambda record: (
                502,
                b"<html>bad gateway</html>",
                {"Content-Type": "text/html"},
            )
        )
        with self.assertRaises(ApiError) as context:
            self.new_client(server).get_job("job-1")
        self.assertEqual(context.exception.code, "http_502")
        self.assertNotIn("<html>", str(context.exception))

    def test_get_job_reads_queued_running_and_completed_jobs(self) -> None:
        polls = {"count": 0}

        def handler(record):
            polls["count"] += 1
            if polls["count"] == 1:
                return json_response(202, {"job_id": "job-1", "status": "queued"})
            if polls["count"] == 2:
                return json_response(202, {"job_id": "job-1", "status": "running"})
            return json_response(
                200,
                {"job_id": "job-1", "status": "completed", "report": sample_report()},
            )

        server = self.with_server(handler)
        client = self.new_client(server)
        self.assertEqual(client.get_job("job-1")["status"], "queued")
        self.assertEqual(client.get_job("job-1")["status"], "running")
        done = client.get_job("job-1")
        self.assertEqual(done["status"], "completed")
        self.assertEqual(done["report"]["findings"][0]["rule_id"], "SS-001")
        self.assertEqual(server.requests[0]["url"], "/v1/jobs/job-1")

    def test_202_response_without_status_is_treated_as_running(self) -> None:
        server = self.with_server(
            lambda record: json_response(202, {"job_id": "job-1"})
        )
        self.assertEqual(
            self.new_client(server).get_job("job-1")["status"], "running"
        )

    def test_report_delivered_as_json_string_is_parsed(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                200,
                {
                    "job_id": "job-1",
                    "status": "completed",
                    "report": json.dumps(sample_report()),
                },
            )
        )
        job = self.new_client(server).get_job("job-1")
        self.assertEqual(job["report"]["schema_version"], "1")

    def test_job_responses_with_bad_id_missing_report_or_status_are_rejected(
        self,
    ) -> None:
        bad_bodies = [
            {"job_id": "other", "status": "running"},
            {"job_id": "job-1", "status": "completed"},
            {"job_id": "job-1", "status": "weird"},
        ]
        for body in bad_bodies:
            with self.subTest(body=body):
                server = self.with_server(
                    lambda record, b=body: json_response(200, b)
                )
                with self.assertRaises(InvalidResponseError):
                    self.new_client(server).get_job("job-1")

    def test_wait_for_job_polls_until_completion(self) -> None:
        polls = {"count": 0}

        def handler(record):
            polls["count"] += 1
            if polls["count"] == 1:
                return json_response(202, {"job_id": "job-1", "status": "queued"})
            if polls["count"] == 2:
                return json_response(202, {"job_id": "job-1", "status": "running"})
            return json_response(
                200,
                {"job_id": "job-1", "status": "completed", "report": sample_report()},
            )

        server = self.with_server(handler)
        job = self.new_client(server).wait_for_job(
            "job-1", interval_ms=10, timeout_ms=5000
        )
        self.assertEqual(job["status"], "completed")
        self.assertEqual(len(job["report"]["findings"]), 1)
        self.assertEqual(polls["count"], 3)

    def test_wait_for_job_raises_scan_failed_error(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                200,
                {
                    "job_id": "job-1",
                    "status": "failed",
                    "error": {"code": "analysis_failed", "message": "boom"},
                },
            )
        )
        with self.assertRaises(ScanFailedError) as context:
            self.new_client(server).wait_for_job("job-1", interval_ms=10)
        self.assertEqual(context.exception.job["error"]["code"], "analysis_failed")

    def test_wait_for_job_times_out_with_poll_timeout_error(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                202, {"job_id": "job-1", "status": "running"}
            )
        )
        with self.assertRaises(PollTimeoutError):
            self.new_client(server).wait_for_job(
                "job-1", interval_ms=10, timeout_ms=80
            )

    def test_get_report_returns_report_or_rejects_unfinished_job(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                200,
                {"job_id": "job-1", "status": "completed", "report": sample_report()},
            )
        )
        report = self.new_client(server).get_report("job-1")
        self.assertEqual(report["schema_version"], "1")

        running = self.with_server(
            lambda record: json_response(
                202, {"job_id": "job-1", "status": "running"}
            )
        )
        with self.assertRaises(SorobanScanError):
            self.new_client(running).get_report("job-1")

    def test_parse_report_rejects_malformed_reports(self) -> None:
        broken = [
            {**sample_report(), "schema_version": "2"},
            {**sample_report(), "findings": "nope"},
            {**sample_report(), "findings": [{"title": "no rule id"}]},
            {"schema_version": "1"},
            "text",
        ]
        for report in broken:
            with self.subTest(report=report):
                with self.assertRaises(InvalidResponseError):
                    parse_report(report)

    def test_scan_submits_waits_and_returns_report(self) -> None:
        polls = {"count": 0}

        def handler(record):
            if record["method"] == "POST" and record["url"] == "/v1/scans":
                return json_response(
                    202, {"job_id": "job-9", "status": "queued"}
                )
            if record["url"] == "/v1/jobs/job-9":
                polls["count"] += 1
                if polls["count"] < 2:
                    return json_response(
                        202, {"job_id": "job-9", "status": "running"}
                    )
                return json_response(
                    200,
                    {
                        "job_id": "job-9",
                        "status": "completed",
                        "report": sample_report(),
                    },
                )
            return json_response(
                404, {"error": {"code": "not_found", "message": "no such route"}}
            )

        server = self.with_server(handler)
        report = self.new_client(server).scan(REQUEST, interval_ms=10)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(
            [f"{r['method']} {r['url']}" for r in server.requests],
            [
                "POST /v1/scans",
                "GET /v1/jobs/job-9",
                "GET /v1/jobs/job-9",
            ],
        )
        self.assertTrue(
            all(
                r["headers"]["authorization"] == f"Bearer {TOKEN}"
                for r in server.requests
            )
        )

    def test_token_provider_is_called_for_every_request(self) -> None:
        calls = {"count": 0}

        def provider():
            calls["count"] += 1
            return f"token-{calls['count']}"

        server = self.with_server(
            lambda record: json_response(
                202, {"job_id": "job-1", "status": "running"}
            )
        )
        client = self.new_client(server, token=provider)
        client.get_job("job-1")
        client.get_job("job-1")
        self.assertEqual(calls["count"], 2)
        self.assertEqual(
            server.requests[0]["headers"]["authorization"], "Bearer token-1"
        )
        self.assertEqual(
            server.requests[1]["headers"]["authorization"], "Bearer token-2"
        )

    def test_oversized_responses_are_rejected(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                202,
                {
                    "job_id": "job-1",
                    "status": "running",
                    "pad": "x" * 1000,
                },
            )
        )
        with self.assertRaises(ResponseTooLargeError):
            self.new_client(server, max_response_bytes=100).get_job("job-1")

    def test_requests_time_out_with_client_timeout_error(self) -> None:
        def handler(record):
            time.sleep(0.3)
            return None

        server = self.with_server(handler)
        with self.assertRaises(ClientTimeoutError):
            self.new_client(server, timeout_ms=50, max_retries=0).get_job(
                "job-1"
            )

    def test_redirects_are_refused_so_token_cannot_leak(self) -> None:
        server = self.with_server(
            lambda record: (
                302,
                b"",
                {"Location": "http://127.0.0.1:1/elsewhere"},
            )
        )
        with self.assertRaises(SorobanScanError):
            self.new_client(server).get_job("job-1")
        self.assertEqual(len(server.requests), 1)

    def test_invalid_json_success_body_is_invalid_response_error(self) -> None:
        server = self.with_server(
            lambda record: (
                200,
                b"not json",
                {"Content-Type": "application/json"},
            )
        )
        with self.assertRaises(InvalidResponseError):
            self.new_client(server).get_job("job-1")


class RetryTests(ClientTestCase):
    def test_get_job_retries_transient_api_errors(self) -> None:
        calls = {"count": 0}

        def handler(record):
            calls["count"] += 1
            if calls["count"] < 3:
                return json_response(
                    503, {"error": {"code": "store_full", "message": "busy"}}
                )
            return json_response(
                200,
                {"job_id": "job-1", "status": "completed", "report": sample_report()},
            )

        server = self.with_server(handler)
        job = self.new_client(
            server, max_retries=2, retry_backoff_ms=1
        ).get_job("job-1")
        self.assertEqual(job["status"], "completed")
        self.assertEqual(len(server.requests), 3)

    def test_get_job_retries_rate_limited_response(self) -> None:
        calls = {"count": 0}

        def handler(record):
            calls["count"] += 1
            if calls["count"] == 1:
                return json_response(
                    429,
                    {
                        "error": {
                            "code": "rate_limited",
                            "message": "retry later",
                        }
                    },
                    {"Retry-After": "0"},
                )
            return json_response(
                200, {"job_id": "job-1", "status": "running"}
            )

        server = self.with_server(handler)
        job = self.new_client(
            server, max_retries=1, retry_backoff_ms=1
        ).get_job("job-1")
        self.assertEqual(job["status"], "running")
        self.assertEqual(len(server.requests), 2)

    def test_get_job_retries_transport_failure(self) -> None:
        calls = {"count": 0}

        def handler(record):
            calls["count"] += 1
            if calls["count"] == 1:
                return None
            return json_response(
                200, {"job_id": "job-1", "status": "running"}
            )

        server = self.with_server(handler)
        job = self.new_client(
            server, max_retries=1, retry_backoff_ms=1
        ).get_job("job-1")
        self.assertEqual(job["status"], "running")
        self.assertEqual(len(server.requests), 2)

    def test_get_job_gives_up_after_configured_retries(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                503, {"error": {"code": "store_full", "message": "busy"}}
            )
        )
        with self.assertRaises(ApiError) as context:
            self.new_client(
                server, max_retries=2, retry_backoff_ms=1
            ).get_job("job-1")
        self.assertEqual(context.exception.status, 503)
        self.assertEqual(len(server.requests), 3)

    def test_get_job_does_not_retry_client_errors(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                400, {"error": {"code": "invalid_request", "message": "bad"}}
            )
        )
        with self.assertRaises(ApiError):
            self.new_client(
                server, max_retries=3, retry_backoff_ms=1
            ).get_job("job-1")
        self.assertEqual(len(server.requests), 1)

    def test_submission_is_never_retried_automatically(self) -> None:
        server = self.with_server(
            lambda record: json_response(
                503, {"error": {"code": "store_full", "message": "busy"}}
            )
        )
        with self.assertRaises(ApiError) as context:
            self.new_client(
                server, max_retries=3, retry_backoff_ms=1
            ).submit_scan(REQUEST)
        self.assertEqual(context.exception.code, "store_full")
        self.assertEqual(len(server.requests), 1)
        self.assertEqual(server.requests[0]["method"], "POST")

    def test_submission_transport_failure_is_never_retried(self) -> None:
        server = self.with_server(lambda record: None)
        with self.assertRaises(SorobanScanError):
            self.new_client(
                server, max_retries=3, retry_backoff_ms=1
            ).submit_scan(REQUEST)
        self.assertEqual(len(server.requests), 1)


if __name__ == "__main__":
    unittest.main()
