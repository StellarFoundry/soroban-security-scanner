//! Rule pack conformance integration tests (Issue #368).
//!
//! Verifies that:
//! - A signed conformance fixture pack loads safely and produces its known findings
//!   against the current scanner.
//! - Broken, tampered, unsigned, incompatible, oversized, or path-escaping packs
//!   fail clearly and safely.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use soroban_scan_core::pack::{
    ConformanceError, ConformanceRunner, KeyRing, KeyStatus, PackCapability, PackLoadError,
    PackLoader, PackSigner, PackVerificationError, TrustedKey, VerificationPolicy,
    MAX_PACK_MANIFEST_SIZE,
};

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/rule-packs")
}

fn deterministic_keypair(seed_byte: u8, key_id: &str) -> (SigningKey, TrustedKey) {
    let seed = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    (sk, TrustedKey::new(key_id, pk_hex))
}

fn setup_test_keyring() -> (KeyRing, SigningKey) {
    let mut keyring = KeyRing::new();

    let (sk_active, key_active) = deterministic_keypair(10, "stellar-foundry-active");
    keyring.add_key(key_active);

    let (_sk_revoked, mut key_revoked) = deterministic_keypair(12, "compromised-key-2026");
    key_revoked.status = KeyStatus::Revoked;
    key_revoked.revocation_reason = Some("Key leaked in public CI log on 2026-05-01".to_string());
    keyring.add_key(key_revoked);

    (keyring, sk_active)
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("soroban-pack-conformance-{label}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn conformance_fixture_pack_passes_against_current_scanner() {
    let (keyring, _) = setup_test_keyring();
    let pack_dir = fixtures_root().join("conformance-valid");

    let report = ConformanceRunner::run(&pack_dir, &keyring, VerificationPolicy::EnforceSigned)
        .expect("conformance-valid fixture pack must pass");

    assert_eq!(report.pack.manifest.pack.name, "soroban-conformance-pack");
    assert_eq!(report.matched_expectations, 2);
    assert!(report.total_findings >= 2);
}

#[test]
fn broken_manifest_pack_fails_clearly() {
    let (keyring, _) = setup_test_keyring();
    let pack_dir = fixtures_root().join("broken-manifest");

    let err = PackLoader::load_dir(&pack_dir, &keyring, VerificationPolicy::AllowUnsigned)
        .expect_err("broken-manifest must fail");

    assert!(
        matches!(err, PackLoadError::InvalidManifest(_)),
        "expected InvalidManifest, got: {err:?}"
    );
}

#[test]
fn incompatible_scanner_version_pack_fails_clearly() {
    let (keyring, _) = setup_test_keyring();
    let pack_dir = fixtures_root().join("incompatible-version");

    let err = PackLoader::load_dir(&pack_dir, &keyring, VerificationPolicy::EnforceSigned)
        .expect_err("incompatible-version must fail");

    match err {
        PackLoadError::IncompatibleScannerVersion { required, current } => {
            assert_eq!(required, "99.0.0");
            assert_eq!(current, soroban_scan_core::VERSION);
        }
        other => panic!("expected IncompatibleScannerVersion, got: {other:?}"),
    }
}

#[test]
fn scanner_newer_than_max_scanner_version_is_rejected() {
    let (keyring, _) = setup_test_keyring();
    let dir = temp_dir("max-version");
    let manifest = include_str!("../../../fixtures/rule-packs/sample/pack.toml").replace(
        "min_scanner_version = \"0.2.0\"",
        "min_scanner_version = \"0.2.0\"\nmax_scanner_version = \"0.3.0\"",
    );
    std::fs::write(dir.join("pack.toml"), manifest).unwrap();

    let err = PackLoader::load_dir_for_version(
        &dir,
        &keyring,
        VerificationPolicy::AllowUnsigned,
        "9.9.9",
    )
    .expect_err("pack with max_scanner_version 0.3.0 must not load on 9.9.9");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        matches!(
            err,
            PackLoadError::IncompatibleScannerVersionTooNew { ref max, ref current }
                if max == "0.3.0" && current == "9.9.9"
        ),
        "expected IncompatibleScannerVersionTooNew, got: {err:?}"
    );
}

#[test]
fn scanner_missing_required_capability_is_rejected() {
    let (keyring, _) = setup_test_keyring();
    let dir = temp_dir("missing-capability");
    let manifest = include_str!("../../../fixtures/rule-packs/sample/pack.toml").replace(
        "capabilities = [\"rust_source_analysis\"]",
        "capabilities = [\"cargo_manifest_analysis\"]",
    );
    std::fs::write(dir.join("pack.toml"), manifest).unwrap();

    let err = PackLoader::load_dir_for_version_with_capabilities(
        &dir,
        &keyring,
        VerificationPolicy::AllowUnsigned,
        soroban_scan_core::VERSION,
        &[PackCapability::RustSourceAnalysis],
    )
    .expect_err("pack requiring an unavailable capability must not load");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        matches!(
            err,
            PackLoadError::MissingCapability { ref capability }
                if capability == "cargo_manifest_analysis"
        ),
        "expected MissingCapability, got: {err:?}"
    );
}

#[test]
fn broken_expectations_pack_fails_clearly() {
    let (keyring, _) = setup_test_keyring();
    let pack_dir = fixtures_root().join("broken-expectations");

    let err = ConformanceRunner::run(&pack_dir, &keyring, VerificationPolicy::EnforceSigned)
        .expect_err("broken-expectations must fail");

    assert!(
        matches!(
            err,
            ConformanceError::MissingExpectedFinding {
                ref rule_id,
                expected_min: 1,
                actual: 0,
                ..
            } if rule_id == "SS-999"
        ),
        "expected MissingExpectedFinding for SS-999, got: {err:?}"
    );
}

#[test]
fn untrusted_tampered_unsigned_and_revoked_packs_fail_clearly() {
    let (keyring, _) = setup_test_keyring();

    let tampered = PackLoader::load_dir(
        &fixtures_root().join("tampered"),
        &keyring,
        VerificationPolicy::EnforceSigned,
    )
    .expect_err("tampered pack must fail");
    assert!(matches!(
        tampered,
        PackLoadError::Verification(PackVerificationError::SignatureMismatch(_))
    ));

    let unsigned = PackLoader::load_dir(
        &fixtures_root().join("unsigned"),
        &keyring,
        VerificationPolicy::EnforceSigned,
    )
    .expect_err("unsigned pack must fail under EnforceSigned");
    assert!(matches!(
        unsigned,
        PackLoadError::Verification(PackVerificationError::UnsignedPack)
    ));

    let revoked = PackLoader::load_dir(
        &fixtures_root().join("revoked-key"),
        &keyring,
        VerificationPolicy::EnforceSigned,
    )
    .expect_err("revoked-key pack must fail");
    assert!(matches!(
        revoked,
        PackLoadError::Verification(PackVerificationError::RevokedKey { .. })
    ));

    let untrusted = PackLoader::load_dir(
        &fixtures_root().join("untrusted-key"),
        &keyring,
        VerificationPolicy::EnforceSigned,
    )
    .expect_err("untrusted-key pack must fail");
    assert!(matches!(
        untrusted,
        PackLoadError::Verification(PackVerificationError::UnknownKey(_))
    ));
}

#[test]
fn oversized_manifest_is_rejected() {
    let (keyring, _) = setup_test_keyring();
    let dir = temp_dir("oversized");
    let big = vec![b'#'; MAX_PACK_MANIFEST_SIZE + 1];
    std::fs::write(dir.join("pack.toml"), big).unwrap();

    let err = PackLoader::load_dir(&dir, &keyring, VerificationPolicy::AllowUnsigned)
        .expect_err("oversized manifest must be rejected");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        matches!(err, PackLoadError::PayloadTooLarge { .. }),
        "expected PayloadTooLarge, got: {err:?}"
    );
}

#[test]
fn manifest_and_signature_limits_are_shared_across_components() {
    assert_eq!(
        soroban_scan_core::pack::MAX_PACK_MANIFEST_SIZE,
        soroban_scan_core::pack::MAX_PACK_MANIFEST_BYTES
    );
    assert_eq!(
        soroban_scan_core::pack::MAX_PACK_SIGNATURE_SIZE,
        soroban_scan_core::pack::MAX_PACK_SIGNATURE_BYTES
    );
    assert_eq!(
        soroban_scan_core::pack::MAX_PACK_MANIFEST_BYTES,
        10 * 1024 * 1024
    );
    assert_eq!(soroban_scan_core::pack::MAX_PACK_SIGNATURE_BYTES, 16 * 1024);
}

#[test]
fn oversized_signature_is_rejected_by_loader_and_verifier() {
    let (keyring, sk_active) = setup_test_keyring();
    let dir = temp_dir("oversized-sig");
    let manifest = include_str!("../../../fixtures/rule-packs/sample/pack.toml");
    std::fs::write(dir.join("pack.toml"), manifest).unwrap();
    std::fs::write(
        dir.join("pack.sig"),
        vec![b'x'; soroban_scan_core::pack::MAX_PACK_SIGNATURE_BYTES + 1],
    )
    .unwrap();

    let loader_err = PackLoader::load_dir(&dir, &keyring, VerificationPolicy::AllowUnsigned)
        .expect_err("oversized signature must be rejected by loader");
    assert!(
        matches!(
            loader_err,
            PackLoadError::PayloadTooLarge { max_bytes, .. }
                if max_bytes == soroban_scan_core::pack::MAX_PACK_SIGNATURE_BYTES
        ),
        "unexpected loader error: {loader_err:?}"
    );

    let verify_err = soroban_scan_core::pack::PackVerifier::verify_pack_dir(
        &dir,
        &keyring,
        VerificationPolicy::AllowUnsigned,
    )
    .expect_err("oversized signature must be rejected by verifier");
    assert!(
        matches!(verify_err, PackVerificationError::MalformedSignature(_)),
        "unexpected verifier error: {verify_err:?}"
    );
    assert!(
        verify_err.to_string().contains("exceeds"),
        "unexpected verifier message: {verify_err}"
    );

    let oversized_manifest = vec![b'#'; soroban_scan_core::pack::MAX_PACK_MANIFEST_BYTES + 1];
    let verify_manifest_err = soroban_scan_core::pack::PackVerifier::verify(
        &oversized_manifest,
        None,
        &keyring,
        VerificationPolicy::AllowUnsigned,
    )
    .expect_err("oversized manifest must be rejected by verifier");
    assert!(
        verify_manifest_err.to_string().contains("exceeds"),
        "unexpected verifier error: {verify_manifest_err}"
    );

    // Keep key used so setup is realistic (signed packs still verify elsewhere).
    let _ = sk_active;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_rule_ids_are_rejected() {
    let (keyring, sk_active) = setup_test_keyring();
    let dir = temp_dir("dup-rules");
    let manifest = r#"schema_version = 1

[pack]
name = "dup-rules-pack"
version = "0.1.0"
min_scanner_version = "0.2.0"
capabilities = ["rust_source_analysis"]

[[rules]]
id = "DUP-001"
title = "First"
category = "testing"
default_severity = "low"
default_confidence = "low"
description = "First rule"
checksum = "sha256:3d08ad53d32bdebae9ec14a94a5261ee26f7bfda75e8a35dde73a5eb6cc674d3"

[[rules]]
id = "DUP-001"
title = "Duplicate"
category = "testing"
default_severity = "low"
default_confidence = "low"
description = "Duplicate rule"
checksum = "sha256:39143b33ecbaefbf4f5a11e266013b7b3dc64bd655d14a2428492c7b9d1ba2ed"
"#;
    let sig = PackSigner::sign("stellar-foundry-active", &sk_active, manifest.as_bytes());
    std::fs::write(dir.join("pack.toml"), manifest).unwrap();
    std::fs::write(dir.join("pack.sig"), sig.to_toml().unwrap()).unwrap();

    let err = PackLoader::load_dir(&dir, &keyring, VerificationPolicy::EnforceSigned)
        .expect_err("duplicate rule IDs must be rejected");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        matches!(err, PackLoadError::InvalidManifest(ref msg) if msg.contains("duplicate rule id")),
        "expected InvalidManifest for duplicate rule id, got: {err:?}"
    );
}

fn write_signed_pack(dir: &Path, sk_active: &SigningKey, target: &str) {
    let manifest = r#"schema_version = 1

[pack]
name = "traversal-pack"
version = "0.1.0"
min_scanner_version = "0.2.0"
capabilities = ["rust_source_analysis"]

[[rules]]
id = "TRAV-001"
title = "Traversal test"
category = "testing"
default_severity = "low"
default_confidence = "low"
description = "Tests path traversal rejection."
checksum = "sha256:cd3b8df86678b7b8e03c3e5d59f969f782f0be78e03d8cbdf52bff2c3bc1cdca"
"#;
    let sig = PackSigner::sign("stellar-foundry-active", sk_active, manifest.as_bytes());
    std::fs::write(dir.join("pack.toml"), manifest).unwrap();
    std::fs::write(dir.join("pack.sig"), sig.to_toml().unwrap()).unwrap();
    std::fs::write(
        dir.join("conformance.toml"),
        format!("target = \"{target}\"\n\n[[expected_findings]]\nrule_id = \"SS-001\"\n"),
    )
    .unwrap();
}

#[test]
fn path_traversal_in_conformance_target_is_rejected() {
    let (keyring, sk_active) = setup_test_keyring();
    let dir = temp_dir("path-traversal");
    write_signed_pack(&dir, &sk_active, "../outside");

    let err = ConformanceRunner::run(&dir, &keyring, VerificationPolicy::EnforceSigned)
        .expect_err("path traversal target must be rejected");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        matches!(err, ConformanceError::UnsafeTarget(_)),
        "expected UnsafeTarget, got: {err:?}"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn symlinked_intermediate_directory_in_conformance_target_is_rejected() {
    let (keyring, sk_active) = setup_test_keyring();
    let root = temp_dir("symlinked-intermediate");
    let dir = root.join("pack");
    let outside = root.join("outside");
    std::fs::create_dir_all(dir.join("fixtures")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("lib.rs"), "#![no_std]\n").unwrap();
    let link = dir.join("fixtures").join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
    }
    write_signed_pack(&dir, &sk_active, "fixtures/link/lib.rs");

    let result = ConformanceRunner::run(&dir, &keyring, VerificationPolicy::EnforceSigned);
    #[cfg(unix)]
    let _ = std::fs::remove_file(&link);
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&link);
    let _ = std::fs::remove_dir_all(&root);

    let err = result.expect_err("symlinked intermediate target must be rejected");
    assert!(
        matches!(err, ConformanceError::UnsafeTarget(_)),
        "expected UnsafeTarget, got: {err:?}"
    );
}
