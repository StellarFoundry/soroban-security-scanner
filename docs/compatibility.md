# Compatibility

## Rust toolchain

- **Policy:** a recent stable Rust toolchain. CI builds and tests on stable for
  Linux (x86_64 and aarch64), Windows, and macOS.
- **Verified with:** Rust 1.99.0.
- **MSRV:** Rust **1.91.0**. Every crate declares `rust-version = "1.91"`, and
  the CI `msrv` job builds and tests the workspace with `--locked` on that exact
  toolchain, so this is the minimum downstream users can rely on.

## Operating systems

| OS | Status |
| -- | ------ |
| Linux x86_64 | Supported (CI tested) |
| Linux aarch64 | Supported (CI tested on `ubuntu-24.04-arm`) |
| macOS | Supported (CI tested) |
| Windows | Supported (CI tested; MSVC and GNU toolchains) |

## Soroban SDK

- **Detection:** version-agnostic. Any `soroban-sdk` (or `soroban-*` /
  `stellar-*`) dependency is recognized, and `#[contract]` / `#[contractimpl]`
  are used to confirm contract projects. Only a `soroban-sdk` dependency labels
  a project as likely Soroban and contributes to reported SDK versions.
- **Detector targeting:** the built-in detectors model the modern Soroban SDK
  storage and authorization APIs (`env.storage().persistent()/instance()/temporary()`,
  `Address::require_auth`, generated `*Client` constructors).
- **Supported range:** `soroban-sdk >= 20.5.0, < 30.0.0`. This is the only
  range the rule suite claims to support. A declared version outside it still
  scans, but emits an `SDK-001` warning because rule coverage may be inaccurate.
  The scanner never downloads, builds, or executes an SDK.

### SDK compatibility matrix

The CI `sdk-matrix` job runs the rule suite once per matrix version (setting
`SOROBAN_SDK_MATRIX` for the `sdk_matrix` test target) and scans the pinned
fixture. It asserts that:

- the fixture is classified as `confirmed_soroban`;
- the pinned version is detected in `project.soroban_sdk_versions`;
- the supported fixtures still report SS-001 (missing authorization) and SS-008
  (unchecked arithmetic), while the minimal unsupported fixtures still report
  SS-001;
- no `SDK-001` warning is emitted for a supported version; and
- `SDK-001` is emitted for every unsupported version in the matrix.

| SDK version | Fixture | Status |
| ----------- | ------- | ------ |
| 20.5.0 (oldest supported line) | `fixtures/sdk-matrix/soroban-sdk-20` | Verified |
| 21.7.7 (last v21 release) | `fixtures/sdk-matrix/soroban-sdk-21` | Verified |
| 29.0.1 (current release) | `fixtures/sdk-matrix/soroban-sdk-29` | Verified |
| 19.0.0 | `fixtures/sdk-matrix/soroban-sdk-19` | Unsupported; must warn (`SDK-001`) |
| 30.0.0 | `fixtures/sdk-matrix/soroban-sdk-30` | Unsupported; must warn (`SDK-001`) |

Other releases inside the supported range are not individually tested; only the
pinned versions above are verified. The matrix exercises scanner behavior, not
contract compilation. The shared fixture source deliberately sticks to APIs
stable across these releases, so a failure indicates detector or
project-detection drift rather than an SDK build problem. Run the same checks
locally:

```bash
cargo test -p soroban-scan-core --test sdk_matrix
SOROBAN_SDK_MATRIX=21.7.7 cargo test -p soroban-scan-core --test sdk_matrix
soroban-scan scan fixtures/sdk-matrix/soroban-sdk-21 \
  --format json \
  --output sdk-21.json \
  --fail-on none
python tools/check_sdk_matrix.py sdk-21.json --sdk 21.7.7
```

## Machine-readable formats

| Format | Version | Stability |
| ------ | ------- | --------- |
| JSON report | `schema_version: "1"` in current development builds; `0.2.0` and earlier omit the field. | Stable shape; additive changes only within a minor line. |
| SARIF | 2.1.0 | Stable. |
| Baseline file | `version: 1` | Versioned; unsupported versions are rejected. |
| Configuration | schema v0 | Unknown fields are rejected; additive changes are announced. |
| Rule ids | `SS-###` | Permanent and never reused. |

## Exit codes

Stable; see [CLI Reference](cli.md#exit-codes).
