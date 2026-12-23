# Pull Request

## Summary

Records compound assignment operators (`+=`, `-=`, `*=`) as arithmetic facts in SS-008, so idiomatic Rust compound assignments are no longer missed. Previously only `BinOp::Add/Sub/Mul` were recorded, so `balance -= amount` scanned clean while `balance = balance - amount` was flagged.

## Related issue

Closes #562

## Type of change

- [x] Bug fix

## How was this verified?

- `cargo test --all` (not run locally; no toolchain available)

## Rule changes

- SS-008 now maps `+=`, `-=`, `*=` to `checked_add`, `checked_sub`, `checked_mul`.

## Security checklist

- [x] No secrets, credentials, or private keys are included
- [x] No scanned code is executed, built, or deployed
- [x] No new network access is introduced by default
- [x] The scanned repository is still treated as untrusted input

## Notes for reviewers

None.
