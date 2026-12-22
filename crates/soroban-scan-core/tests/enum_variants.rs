//! Enum variants and match arm resolution (#273).
//!
//! Enum variants and the types carried by match arm patterns are recorded
//! syntactically. Patterns that cannot be tied to a known enum variant stay
//! unknown instead of being guessed.

use std::path::PathBuf;

use soroban_scan_core::analysis::type_env::{
    ArmPattern, MatchArm, TypeEnvironment, TypeInfo, VariantKind,
};

fn environment(name: &str) -> TypeEnvironment {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/enums")
        .join(name);
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let file = syn::parse_file(&source).expect("enum fixture must parse");
    TypeEnvironment::from_file(&file)
}

fn environment_from_source(source: &str) -> TypeEnvironment {
    let file = syn::parse_file(source).expect("source must parse");
    TypeEnvironment::from_file(&file)
}

fn arm_variant<'a>(environment: &'a TypeEnvironment, variant: &str) -> &'a MatchArm {
    environment
        .match_arms()
        .find(|arm| arm.variant() == Some(variant))
        .unwrap_or_else(|| panic!("missing arm for {variant}"))
}

#[test]
fn unit_variants_are_recorded_and_linked() {
    let environment = environment("unit.rs");
    let info = environment.enum_info("Action").expect("Action enum");
    assert_eq!(info.variants.len(), 2);
    assert_eq!(info.variant("Ping").unwrap().kind, VariantKind::Unit);
    assert!(info.variants.iter().all(|variant| variant.kind.is_unit()));

    let arms: Vec<_> = environment.match_arms().collect();
    assert_eq!(arms.len(), 2);
    for arm in arms {
        assert_eq!(arm.enum_name(), Some("Action"));
        assert!(matches!(&arm.pattern, ArmPattern::Variant { .. }));
        assert!(arm.bindings.is_empty());
        assert_eq!(arm.scrutinee, TypeInfo::known("Action"));
    }
    assert_eq!(
        arm_variant(&environment, "Ping").enum_name(),
        Some("Action")
    );
}

#[test]
fn tuple_variant_payloads_are_resolved_on_match_arms() {
    let environment = environment("tuple.rs");
    let info = environment.enum_info("Action").expect("Action enum");
    let transfer = info.variant("Transfer").expect("Transfer variant");
    match &transfer.kind {
        VariantKind::Tuple(fields) => {
            assert_eq!(
                fields,
                &vec![TypeInfo::known("Address"), TypeInfo::known("i128")]
            );
        }
        other => panic!("expected tuple variant, got {other:?}"),
    }

    let arm = arm_variant(&environment, "Transfer");
    assert_eq!(arm.enum_name(), Some("Action"));
    assert_eq!(arm.binding("to").unwrap().ty, TypeInfo::known("Address"));
    assert_eq!(arm.binding("amount").unwrap().ty, TypeInfo::known("i128"));
    let to = arm.binding("to").unwrap();
    assert_eq!(
        environment.get("to", to.span),
        Some(&TypeInfo::known("Address"))
    );

    let amount = arm_variant(&environment, "Amount");
    assert_eq!(amount.binding("value").unwrap().ty, TypeInfo::known("u64"));
}

#[test]
fn struct_variant_fields_are_resolved_on_match_arms() {
    let environment = environment("struct.rs");
    let info = environment.enum_info("Action").expect("Action enum");
    let set_limit = info.variant("SetLimit").expect("SetLimit variant");
    match &set_limit.kind {
        VariantKind::Struct(fields) => {
            assert_eq!(fields.len(), 2);
            assert_eq!(fields[0].name, "admin");
            assert_eq!(fields[0].ty, TypeInfo::known("Address"));
            assert_eq!(fields[1].name, "limit");
            assert_eq!(fields[1].ty, TypeInfo::known("i128"));
        }
        other => panic!("expected struct variant, got {other:?}"),
    }

    let arm = arm_variant(&environment, "SetLimit");
    assert_eq!(arm.enum_name(), Some("Action"));
    assert_eq!(arm.binding("admin").unwrap().ty, TypeInfo::known("Address"));
    assert_eq!(arm.binding("limit").unwrap().ty, TypeInfo::known("i128"));

    let rename = arm_variant(&environment, "Rename");
    assert_eq!(
        rename.binding("name").unwrap().ty,
        TypeInfo::known("Symbol")
    );
}

#[test]
fn unknown_patterns_and_scrutinees_stay_unknown() {
    let environment = environment_from_source(
        r#"
        enum Action {
            Unit,
            Tuple(u64),
            Struct { value: i128 },
        }

        fn known_non_enum(flag: bool) {
            match flag {
                Action::Unit => {}
                _ => {}
            }
        }

        fn missing_variant(action: Action) {
            match action {
                Action::Missing(value) => { let _ = value; }
                _ => {}
            }
        }

        fn untyped(raw: UnknownType) {
            let value = raw;
            match value {
                Action::Tuple(inner) => { let _ = inner; }
                _ => {}
            }
        }
        "#,
    );

    let arms: Vec<_> = environment.match_arms().collect();
    assert_eq!(arms.len(), 6);

    let unit_arm = arms
        .iter()
        .find(|arm| {
            arm.scrutinee == TypeInfo::known("bool")
                && !matches!(&arm.pattern, ArmPattern::Wildcard)
        })
        .expect("known non-enum arm");
    assert_eq!(unit_arm.pattern, ArmPattern::Unknown);
    assert_eq!(unit_arm.enum_name(), None);
    assert!(unit_arm.bindings.is_empty());

    let missing = arms
        .iter()
        .find(|arm| {
            arm.scrutinee == TypeInfo::known("Action")
                && !matches!(&arm.pattern, ArmPattern::Wildcard)
        })
        .expect("missing variant arm");
    assert_eq!(missing.pattern, ArmPattern::Unknown);
    assert_eq!(missing.enum_name(), None);
    assert_eq!(missing.binding("value").unwrap().ty, TypeInfo::Unknown);

    let tuple = arms
        .iter()
        .find(|arm| arm.variant() == Some("Tuple"))
        .expect("qualified tuple arm");
    assert_eq!(tuple.enum_name(), Some("Action"));
    assert_eq!(tuple.binding("inner").unwrap().ty, TypeInfo::known("u64"));

    let wildcard_count = arms
        .iter()
        .filter(|arm| arm.pattern == ArmPattern::Wildcard)
        .count();
    assert_eq!(wildcard_count, 3);
}
