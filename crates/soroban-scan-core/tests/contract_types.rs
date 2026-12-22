use std::fs;
use std::path::{Path, PathBuf};

use soroban_scan_core::analysis::types::unsupported_contract_type_diagnostics;
use soroban_scan_core::config::{AnalysisMode, ScanConfig};
use soroban_scan_core::engine;
use soroban_scan_core::model::DiagnosticCode;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::source::{parse_source, ContractTypeKind};
use tempfile::tempdir;

#[test]
fn annotated_contract_types_expose_fields_variants_generics_and_spans() {
    let source = parse_source(
        Path::new("src/lib.rs"),
        Path::new("."),
        r#"
        #[contracttype]
        pub struct Envelope<T> {
            pub payload: Option<Vec<T>>,
        }

        #[contracterror]
        pub enum ContractError {
            Unauthorized { actor: Address },
            InvalidAmount(u32),
            Failed = 3,
        }
        "#,
    );

    let envelope = source
        .contract_types
        .iter()
        .find(|ty| ty.name == "Envelope")
        .expect("generic contract struct");
    assert_eq!(envelope.kind, ContractTypeKind::Struct);
    assert_eq!(envelope.type_parameters, vec!["T"]);
    assert_eq!(envelope.fields.len(), 1);
    assert_eq!(envelope.fields[0].name.as_deref(), Some("payload"));
    assert!(envelope.fields[0].ty.contains("Option"));
    assert!(envelope.fields[0].ty.contains("Vec"));
    assert!(envelope.fields[0].ty.contains("T"));
    assert!(envelope.fields[0].line >= envelope.line);
    assert!(envelope.fields[0].end_column > envelope.fields[0].column);
    assert!(envelope.end_column > envelope.column);

    let error = source
        .contract_types
        .iter()
        .find(|ty| ty.name == "ContractError")
        .expect("contract error enum");
    assert_eq!(
        error.variants,
        vec!["Unauthorized", "InvalidAmount", "Failed"]
    );
    let unauthorized = &error.variant_details[0];
    assert_eq!(unauthorized.name, "Unauthorized");
    assert_eq!(unauthorized.fields[0].name.as_deref(), Some("actor"));
    assert_eq!(unauthorized.fields[0].ty, "Address");
    let invalid_amount = &error.variant_details[1];
    assert_eq!(invalid_amount.fields[0].name, None);
    assert_eq!(invalid_amount.fields[0].ty, "u32");
    assert_eq!(error.variant_details[2].discriminant.as_deref(), Some("3"));
    assert!(unauthorized.line >= error.line);
    assert!(unauthorized.end_column > unauthorized.column);
}

#[test]
fn unsupported_annotated_shapes_are_reported_by_scans() {
    let directory = tempdir().expect("temporary project");
    let root = directory.path();
    fs::create_dir(root.join("src")).expect("create src");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"unsupported-contract-types\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write manifest");
    fs::write(
        root.join("src/lib.rs"),
        r#"
        #[contracttype]
        pub union UnsupportedUnion {
            integer: u32,
        }

        #[contracttype]
        pub type UnsupportedAlias = u32;

        #[contracttype]
        pub struct Generic<T> {
            pub value: T,
        }
        "#,
    )
    .expect("write source");

    let config = ScanConfig {
        mode: AnalysisMode::Soroban,
        ..ScanConfig::default()
    };
    let outcome = engine::run_scan(root, &config, &RuleRegistry::with_default_rules())
        .expect("scan temporary project");
    let type_diagnostics: Vec<_> = outcome
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == DiagnosticCode::UnsupportedContractTypeShape)
        .collect();
    assert!(type_diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("union shapes")));
    assert!(type_diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("type aliases")));
    assert!(type_diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("generic parameters")));
    assert!(type_diagnostics
        .iter()
        .all(|diagnostic| diagnostic.path == Some(PathBuf::from("src/lib.rs"))));

    let parsed = parse_source(
        Path::new("src/lib.rs"),
        root,
        r#"
        #[contracttype]
        pub struct ReferenceField {
            pub value: &'static str,
        }
        "#,
    );
    let diagnostics = unsupported_contract_type_diagnostics(&parsed, Path::new("src/lib.rs"));
    assert!(diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("reference fields")));
}
