use soroban_scan_core::{
    config::ScanConfig, engine, model::DiagnosticCode, registry::RuleRegistry,
};

#[test]
fn scanner_reports_unresolved_calls_at_the_actual_span_without_source_text() {
    let source = "#[contractimpl]\nimpl Contract {\n    pub fn run(&self) { self.missing(); }\n}\n";
    let outcome = engine::scan_source_str(
        source,
        "src/lib.rs",
        &ScanConfig::default(),
        &RuleRegistry::with_default_rules(),
    );
    let diagnostics: Vec<_> = outcome
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::CallGraphUnresolved)
        .collect();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].line, Some(3));
    assert_eq!(
        diagnostics[0].column,
        Some(source.lines().nth(2).unwrap().find("self.missing").unwrap() + 1)
    );
    assert!(diagnostics[0].path.as_ref().unwrap().ends_with("lib.rs"));
    assert!(diagnostics[0].message.contains("unresolved"));
    assert!(!diagnostics[0].message.contains("missing"));
}

#[test]
fn scanner_reports_ambiguity_instead_of_selecting_an_impl() {
    let source = r#"
        trait Check { fn check(&self); }
        impl Check for Contract { fn check(&self) {} }
        #[contractimpl] impl Contract {
            pub fn run(&self) { self.check(); }
            fn check(&self) {}
        }
    "#;
    let outcome = engine::scan_source_str(
        source,
        "src/lib.rs",
        &ScanConfig::default(),
        &RuleRegistry::with_default_rules(),
    );
    assert!(outcome
        .diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::CallGraphUnresolved && d.message.contains("ambiguous")));
}
