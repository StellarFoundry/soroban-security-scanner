//! Local binding type inference from initializers (#270).

use std::path::{Path, PathBuf};

use soroban_scan_core::analysis::type_env::{TypeEnvironment, TypeInfo, TypeSource};
use soroban_scan_core::source::parse_source;

fn environment_for(fixture: &str) -> TypeEnvironment {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/type-inference")
        .join(fixture);
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let parsed = parse_source(Path::new(fixture), Path::new("."), &source);
    assert!(parsed.syntax.is_some(), "{fixture} must parse");
    TypeEnvironment::from_source(&parsed)
}

fn entry<'a>(
    environment: &'a TypeEnvironment,
    item: &str,
) -> &'a soroban_scan_core::analysis::type_env::TypeEntry {
    let entries: Vec<_> = environment
        .entries()
        .filter(|entry| entry.item == item)
        .collect();
    assert_eq!(entries.len(), 1, "expected one entry for {item}");
    entries[0]
}

fn assert_known(environment: &TypeEnvironment, item: &str, ty: &str, source: TypeSource) {
    let entry = entry(environment, item);
    assert_eq!(entry.info, TypeInfo::known(ty), "wrong type for {item}");
    assert_eq!(entry.source, source, "wrong source for {item}");
}

fn assert_unknown(environment: &TypeEnvironment, item: &str) {
    let entry = entry(environment, item);
    assert_eq!(entry.info, TypeInfo::Unknown, "{item} must stay unknown");
    assert_eq!(entry.source, TypeSource::Unknown, "wrong source for {item}");
}

#[test]
fn infers_literal_bindings_and_leaves_ambiguous_literals_unknown() {
    let env = environment_for("literals.rs");
    assert_known(&env, "flag", "bool", TypeSource::Literal);
    assert_known(&env, "letter", "char", TypeSource::Literal);
    assert_known(&env, "text", "&str", TypeSource::Literal);
    assert_known(&env, "byte", "u8", TypeSource::Literal);
    assert_known(&env, "small", "u32", TypeSource::Literal);
    assert_known(&env, "wide", "i128", TypeSource::Literal);
    assert_known(&env, "ratio", "f64", TypeSource::Literal);
    assert_unknown(&env, "ambiguous_int");
    assert_unknown(&env, "unsuffixed_float");
    assert_known(&env, "no_initializer", "u32", TypeSource::Annotation);
}

#[test]
fn infers_call_returns_and_binding_aliases_without_guessing_conflicts() {
    let env = environment_for("calls.rs");
    assert_known(&env, "receipt", "Receipt", TypeSource::FunctionReturn);
    assert_known(&env, "amount", "u64", TypeSource::FunctionReturn);
    assert_known(&env, "derived", "u64", TypeSource::Binding);
    assert_unknown(&env, "conflict");
    assert_unknown(&env, "unknown");
}

#[test]
fn infers_struct_tuple_and_associated_constructors() {
    let env = environment_for("structs.rs");
    assert_known(&env, "token", "Token", TypeSource::Constructor);
    assert_known(&env, "pair", "Pair", TypeSource::Constructor);
    assert_known(&env, "marker", "Marker", TypeSource::Constructor);
    assert_known(&env, "built", "Token", TypeSource::Constructor);
    assert_known(&env, "address", "Address", TypeSource::Constructor);
    assert_unknown(&env, "unknown");
}

#[test]
fn infers_local_enum_variants_and_leaves_external_ones_unknown() {
    let env = environment_for("enums.rs");
    assert_known(&env, "read", "Mode", TypeSource::Constructor);
    assert_known(&env, "write", "Mode", TypeSource::Constructor);
    assert_unknown(&env, "nested");
    assert_unknown(&env, "external");
}

#[test]
fn lookup_keeps_the_source_of_the_visible_binding() {
    let env = environment_for("literals.rs");
    let small = entry(&env, "small");
    let visible = env
        .lookup_entry("small", small.span)
        .expect("visible entry");
    assert_eq!(visible.info, TypeInfo::known("u32"));
    assert_eq!(visible.source, TypeSource::Literal);
    let ambiguous = entry(&env, "ambiguous_int");
    let visible = env
        .lookup_entry("ambiguous_int", ambiguous.span)
        .expect("visible unknown entry");
    assert_eq!(visible.info, TypeInfo::Unknown);
    assert_eq!(visible.source, TypeSource::Unknown);
}
