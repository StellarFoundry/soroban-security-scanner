# soroban-scan-client (Python)

A small, dependency-free, typed Python client for the soroban-scan scan API
documented in [docs/service-api.md](../../docs/service-api.md): authenticate
with a bearer token, submit Rust source, poll the job, and read its report.
Uses only the Python standard library (Python 3.9+).

The repository provides the scan service as an in-process, transport-agnostic
module (`soroban_scan_core::service`); it is not an HTTP server. This client
talks to a deployment that exposes that module's `ScanApi` over HTTP.

```python
import os

from soroban_scan_client import SorobanScanClient

client = SorobanScanClient(
    base_url="https://scan.example.com",
    token=os.environ["SCAN_TOKEN"],  # or a callable returning a token
)

report = client.scan(
    {"source": contract_source, "file": "lib.rs"},
    interval_ms=1000,
    timeout_ms=120_000,
)

for finding in report["findings"]:
    print(finding["rule_id"], finding["severity"], finding.get("location", {}).get("file"))
```

From a source checkout, add `clients/python/src` to `PYTHONPATH`, or install the
package with `pip install ./clients/python`.

## Endpoints covered

| Method | API call | Client method |
| ------ | -------- | ------------- |
| `POST /v1/scans` | Queue a job (`source`, optional `file`). | `submit_scan` |
| `GET /v1/jobs/{id}` | Job state; `report` once `completed`, `error` once `failed`. | `get_job` |
| (polling) | Wait for `completed`. | `wait_for_job` |
| (convenience) | Report of a finished job. | `get_report`, `scan` |

Job states are `queued`, `running`, `completed`, `failed`. Errors are all
`SorobanScanError` subclasses: `ApiError` (HTTP status, the API's error code,
and optional `retry_after`; for example `unauthorized`, `invalid_request`,
`payload_too_large`, `store_full`, `authentication_not_configured`),
`ScanFailedError`, `PollTimeoutError`, `ClientTimeoutError`, `TransportError`,
`ResponseTooLargeError`, `InvalidResponseError`, `InvalidBaseUrlError`.

## Retries

Only idempotent `GET` requests are retried: `get_job`, `wait_for_job`,
`get_report`, and the polling phase of `scan`. Retries are bounded by
`max_retries` (default 2, max 5) and use exponential backoff starting at
`retry_backoff_ms` (default 250 ms, max 10 s), honoring `Retry-After` on `429`
(capped at 30 s). Transient transport failures and statuses `429`, `500`,
`502`, `503`, and `504` are retried; other `4xx` responses are not.

`POST /v1/scans` (`submit_scan`) is **never** retried automatically: a retried
submission could queue duplicate work. If a submission fails ambiguously,
inspect the error before deciding whether to submit again.

## Safety defaults

- The base URL must be HTTPS (plain HTTP only for loopback) and must not contain
  credentials, a query string, a fragment, or backslashes.
- The token is sent only as a bearer header, is validated (no whitespace or
  control characters), and is never included in error messages. A callable
  token provider is called before every request and retry attempt.
- Redirects are refused, so the token cannot be forwarded to another host.
- Bounded: 30 s request timeout, 1 MiB request cap (the service default payload
  limit), 10 MiB response cap, bounded retries, bounded polling interval and
  total polling time. Job ids and `file` names are validated before any request
  is sent.
- No runtime dependencies; the standard library only.

## Tests

The client tests run against a local loopback mock HTTP server:

```bash
python -m unittest tests.test_python_client -v
```

They are also picked up by the repository-wide `python -m unittest discover -s
tests -v` run in CI.
