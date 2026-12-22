//! A representative contract fixture exercises visible type facts without
//! compiling or executing the contract.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use soroban_scan_core::analysis::storage::map_storage_accesses;
use soroban_scan_core::analysis::type_env::{ArmPattern, TypeEnvironment, TypeInfo, VariantKind};
use soroban_scan_core::analysis::types::unresolved_type_diagnostics;
use soroban_scan_core::rules::util::{cast_facts, contract_entry_functions};
use soroban_scan_core::source::parse_source;

fn fixture() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/type-aware/representative_contract.rs");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn snapshot(source: &str) -> Value {
    let file = syn::parse_file(source).expect("fixture must parse as Rust");
    let environment = TypeEnvironment::from_file(&file);
    let entry = contract_entry_functions(&file)
        .into_iter()
        .find(|function| function.is_public)
        .expect("fixture needs a public contract entry point");
    let parameter_types: std::collections::BTreeMap<_, _> =
        entry.param_types.iter().cloned().collect();

    let maps = map_storage_accesses(entry.block);
    let casts = cast_facts(entry.block, &parameter_types);
    let transfer = environment
        .match_arms()
        .find(|arm| {
            arm.variant() == Some("Transfer") && arm.scrutinee == TypeInfo::known("TokenAction")
        })
        .expect("typed transfer arm");
    let unknown_scrutinee = environment
        .match_arms()
        .find(|arm| arm.variant() == Some("Transfer") && arm.scrutinee == TypeInfo::Unknown)
        .expect("unknown-scrutinee transfer arm");
    let transfer_binding_types: std::collections::BTreeMap<_, _> = transfer
        .bindings
        .iter()
        .map(|binding| {
            (
                binding.name.clone(),
                binding.ty.name().unwrap_or("unknown").to_string(),
            )
        })
        .collect();
    let transfer_variant = environment
        .enum_info("TokenAction")
        .and_then(|info| info.variant("Transfer"))
        .expect("Transfer variant");
    let VariantKind::Struct(transfer_fields) = &transfer_variant.kind else {
        panic!("Transfer must have named fields");
    };
    let pending_amount = environment
        .entries()
        .find(|entry| entry.item == "pending_amount")
        .expect("unannotated amount local");
    let parsed = parse_source(
        Path::new("representative_contract.rs"),
        Path::new("."),
        source,
    );
    let unknown_type_diagnostic = unresolved_type_diagnostics(
        &parsed,
        Path::new("fixtures/type-aware/representative_contract.rs"),
    )
    .iter()
    .any(|diagnostic| diagnostic.message.contains("unresolved type `UnknownKey`"));

    json!({
        "casts": casts.iter().map(|cast| json!({
            "origin": format!("{:?}", cast.origin),
            "source": cast.source_type,
            "target": cast.target_type
        })).collect::<Vec<_>>(),
        "enum": {
            "fields": transfer_fields.iter().map(|field| json!({
                "name": field.name,
                "type": field.ty.name().unwrap_or("unknown")
            })).collect::<Vec<_>>(),
            "matched_bindings": transfer_binding_types,
            "scrutinee": transfer.scrutinee.name().unwrap_or("unknown")
        },
        "maps": maps.iter().map(|access| json!({
            "key": access.key_type.label(),
            "method": access.method,
            "value": access.value_type
        })).collect::<Vec<_>>(),
        "parameters": {
            "amount": parameter_types.get("amount"),
            "from": parameter_types.get("from"),
            "to": parameter_types.get("to")
        },
        "unknown": {
            "helper_local": pending_amount.info == TypeInfo::Unknown,
            "map_key": maps.iter().any(|access| access.key_type.is_unknown()),
            "scrutinee": unknown_scrutinee.pattern == ArmPattern::Variant {
                enum_name: "TokenAction".to_string(),
                variant: "Transfer".to_string()
            } && unknown_scrutinee.scrutinee == TypeInfo::Unknown,
            "type_diagnostic": unknown_type_diagnostic,
            "cast_source": casts.iter().any(|cast| cast.source_type.is_empty())
        }
    })
}

#[test]
fn representative_contract_type_facts_match_deterministic_snapshot() {
    let actual = format!(
        "{}\n",
        serde_json::to_string_pretty(&snapshot(&fixture())).expect("serialize type snapshot")
    );
    assert_eq!(
        actual,
        include_str!("snapshots/type-aware-fixture.json"),
        "type facts changed; review and update the snapshot intentionally"
    );
}
