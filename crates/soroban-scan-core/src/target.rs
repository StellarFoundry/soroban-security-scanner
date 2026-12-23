//! Static Cargo target analysis.
//!
//! This module reads declared targets from `Cargo.toml` manifests and
//! `.cargo/config[.toml]`. It never invokes Cargo, builds, or executes the
//! project. Only wasm32 targets are understood; any other explicit target is
//! reported as unsupported instead of being guessed at.
//!
//! Target-specific dependencies are tagged during manifest parsing. When an
//! explicit target is configured, dependencies scoped to a different target are
//! removed before rule evaluation, so host-only dependencies cannot produce
//! false Soroban dependency findings in a wasm build.

use std::collections::BTreeSet;
use std::path::Path;

use crate::discovery::MAX_CARGO_CONFIG_BYTES;
use crate::model::{Diagnostic, DiagnosticCode, Manifest, TargetInfo};

/// Reads target configuration and returns the result plus diagnostics.
pub fn analyze(root: &Path, manifests: &[Manifest]) -> (TargetInfo, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let mut evidence = Vec::new();
    let mut targets = BTreeSet::new();
    let mut requested: Option<String> = None;
    let mut crate_types = BTreeSet::new();

    for name in [".cargo/config.toml", ".cargo/config"] {
        let path = root.join(name);
        if !path.is_file() {
            continue;
        }
        let label = relative_label(root, &path);
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                diagnostics.push(Diagnostic::warning(
                    DiagnosticCode::TargetConfigUnreadable,
                    format!("cannot read {label}: {error}; target analysis skipped for it"),
                    Some(path),
                ));
                continue;
            }
        };
        if metadata.len() > MAX_CARGO_CONFIG_BYTES {
            diagnostics.push(Diagnostic::warning(
                DiagnosticCode::TargetConfigUnreadable,
                format!("{label} exceeds the size limit; target analysis skipped for it"),
                Some(path),
            ));
            continue;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                diagnostics.push(Diagnostic::warning(
                    DiagnosticCode::TargetConfigUnreadable,
                    format!("cannot read {label}: {error}; target analysis skipped for it"),
                    Some(path),
                ));
                continue;
            }
        };
        let value: toml::Value = match toml::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                diagnostics.push(Diagnostic::warning(
                    DiagnosticCode::TargetConfigUnreadable,
                    format!("invalid {label}: {error}; target analysis skipped for it"),
                    Some(path),
                ));
                continue;
            }
        };

        if requested.is_none() {
            if let Some(target) = value
                .get("build")
                .and_then(toml::Value::as_table)
                .and_then(|build| build.get("target"))
                .and_then(toml::Value::as_str)
            {
                requested = Some(target.to_string());
                evidence.push(format!("{label} sets build.target = `{target}`"));
            }
        }
        if let Some(table) = value.get("target").and_then(toml::Value::as_table) {
            for key in table.keys() {
                targets.insert(key.clone());
                evidence.push(format!("{label} configures target `{key}`"));
            }
        }
    }

    for manifest in manifests {
        let label = relative_label(root, &manifest.path);
        for target in manifest
            .dependencies
            .iter()
            .filter_map(|dependency| dependency.target.as_deref())
        {
            if targets.insert(target.to_string()) {
                evidence.push(format!("{label} declares target `{target}`"));
            }
        }
        for crate_type in &manifest.crate_types {
            if crate_types.insert(crate_type.clone()) {
                evidence.push(format!("{label} declares crate-type `{crate_type}`"));
            }
        }
    }

    // An explicit target wins; target tables alone only imply wasm when no
    // explicit target was configured.
    let wasm32 = match requested.as_deref() {
        Some(target) => target.starts_with("wasm32"),
        None => targets.iter().any(|target| target_table_is_wasm32(target)),
    };
    let supported = requested
        .as_deref()
        .is_none_or(|target| target.starts_with("wasm32"));

    evidence.sort();
    evidence.dedup();

    let info = TargetInfo {
        requested: requested.clone(),
        wasm32,
        supported,
        crate_types: crate_types.into_iter().collect(),
        targets: targets.into_iter().collect(),
        evidence,
    };

    match requested.as_deref() {
        Some(target) if !supported => diagnostics.push(Diagnostic::warning(
            DiagnosticCode::TargetUnsupported,
            format!(
                "unsupported target analysis for `{target}`; only wasm32 targets are \
                 analyzed. Target-specific dependencies were filtered from static analysis \
                 and the scanner did not build the project"
            ),
            None,
        )),
        Some(target) => diagnostics.push(Diagnostic::info(
            DiagnosticCode::TargetDetected,
            format!(
                "wasm32 target `{target}` detected; target-specific dependencies were \
                 filtered and the scanner did not build or execute the project"
            ),
            None,
        )),
        None if wasm32 => diagnostics.push(Diagnostic::info(
            DiagnosticCode::TargetDetected,
            "wasm32 target table detected; target-specific dependencies were not filtered \
             because no explicit build target is configured, and the scanner did not build \
             or execute the project"
                .to_string(),
            None,
        )),
        None => {}
    }

    (info, diagnostics)
}

fn target_table_is_wasm32(target: &str) -> bool {
    let compact: String = target.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(cfg) = compact
        .strip_prefix("cfg(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return eval_cfg(cfg, "wasm32-unknown-unknown") == Some(true);
    }
    compact.starts_with("wasm32")
}

/// Removes dependencies scoped to a different explicit target.
///
/// A dependency declared under `[target.<key>.dependencies]` is removed when
/// the configured target clearly does not match `key`. Unknown cfg expressions
/// are kept, because guessing could hide a real dependency.
pub fn filter_dependencies(manifests: &mut [Manifest], info: &TargetInfo) {
    let Some(requested) = info.requested.as_deref() else {
        return;
    };
    for manifest in manifests {
        manifest
            .dependencies
            .retain(|dependency| match dependency.target.as_deref() {
                None => true,
                Some(scope) => target_matches(scope, requested),
            });
    }
}

/// Returns true when a target table key clearly matches the configured target.
fn target_matches(scope: &str, target: &str) -> bool {
    let scope = scope.trim();
    if scope == target {
        return true;
    }
    let compact: String = scope.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(cfg) = compact
        .strip_prefix("cfg(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        // Unknown or malformed expressions are kept rather than guessed away.
        return eval_cfg(cfg, target).unwrap_or(true);
    }
    let target_is_wasm = target.starts_with("wasm32");
    if !compact.contains("wasm32") {
        return if compact.contains('(') {
            true
        } else {
            compact == target
        };
    }
    target_is_wasm
}

fn eval_cfg(expr: &str, target: &str) -> Option<bool> {
    let mut parser = CfgParser {
        input: expr,
        pos: 0,
        target,
    };
    let value = parser.parse_expr().ok()?;
    if parser.pos == parser.input.len() {
        value
    } else {
        None
    }
}

fn combine_cfg(left: Option<bool>, right: Option<bool>, any: bool) -> Option<bool> {
    match (left, right) {
        (Some(true), _) | (_, Some(true)) if any => Some(true),
        (Some(false), _) | (_, Some(false)) if !any => Some(false),
        (Some(left), Some(right)) => Some(if any { left || right } else { left && right }),
        _ => None,
    }
}

fn eval_cfg_predicate(ident: &str, value: &str, target: &str) -> Option<bool> {
    let parts: Vec<&str> = target.split('-').collect();
    match ident {
        "target_arch" => parts.first().map(|arch| *arch == value),
        "target_vendor" => parts.get(1).map(|vendor| *vendor == value),
        "target_os" => parts.get(2).map(|os| *os == value),
        "target_env" => parts.get(3).map(|env| *env == value),
        _ => None,
    }
}

struct CfgParser<'a> {
    input: &'a str,
    pos: usize,
    target: &'a str,
}

impl<'a> CfgParser<'a> {
    fn remaining(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn consume(&mut self, prefix: &str) -> bool {
        if self.remaining().starts_with(prefix) {
            self.pos += prefix.len();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, ch: char) -> Result<(), ()> {
        if self.consume(&ch.to_string()) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_expr(&mut self) -> Result<Option<bool>, ()> {
        if self.consume("any(") {
            return self.parse_list(true);
        }
        if self.consume("all(") {
            return self.parse_list(false);
        }
        if self.consume("not(") {
            let value = self.parse_expr()?;
            self.expect(')')?;
            return Ok(value.map(|b| !b));
        }
        let ident = self.parse_ident()?;
        if !self.consume("=") {
            // Bare cfg such as `unix` or `test` is not a target property.
            return Ok(None);
        }
        self.expect('"')?;
        let start = self.pos;
        while let Some(ch) = self.remaining().chars().next() {
            if ch == '"' {
                break;
            }
            self.pos += ch.len_utf8();
        }
        let value = &self.input[start..self.pos];
        self.expect('"')?;
        Ok(eval_cfg_predicate(&ident, value, self.target))
    }

    fn parse_ident(&mut self) -> Result<String, ()> {
        let start = self.pos;
        while let Some(ch) = self.remaining().chars().next() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(());
        }
        Ok(self.input[start..self.pos].to_string())
    }

    fn parse_list(&mut self, any: bool) -> Result<Option<bool>, ()> {
        let mut result = Some(!any);
        if self.consume(")") {
            return Ok(result);
        }
        loop {
            let value = self.parse_expr()?;
            result = combine_cfg(result, value, any);
            if self.consume(",") {
                if self.consume(")") {
                    return Ok(result);
                }
                continue;
            }
            self.expect(')')?;
            return Ok(result);
        }
    }
}

fn relative_label(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_matching_is_conservative() {
        assert!(target_matches(
            "wasm32-unknown-unknown",
            "wasm32-unknown-unknown"
        ));
        assert!(target_matches(
            "cfg(target_arch = \"wasm32\")",
            "wasm32-unknown-unknown"
        ));
        assert!(!target_matches(
            "cfg(not(target_arch = \"wasm32\"))",
            "wasm32-unknown-unknown"
        ));
        assert!(target_matches(
            "cfg(not(target_arch = \"wasm32\"))",
            "x86_64-unknown-linux-gnu"
        ));
        assert!(!target_matches(
            "x86_64-unknown-linux-gnu",
            "wasm32-unknown-unknown"
        ));
        // Unknown feature cfg is kept rather than guessed away.
        assert!(target_matches(
            "cfg(feature = \"extra\")",
            "wasm32-unknown-unknown"
        ));
    }

    #[test]
    fn composite_cfg_expressions_are_evaluated() {
        assert!(target_matches(
            "cfg(any(target_arch = \"wasm32\", target_os = \"linux\"))",
            "x86_64-unknown-linux-gnu"
        ));
        assert!(target_matches(
            "cfg(not(any(target_arch = \"wasm32\", target_os = \"macos\")))",
            "x86_64-unknown-linux-gnu"
        ));
        assert!(!target_matches(
            "cfg(not(any(target_arch = \"wasm32\", target_os = \"linux\")))",
            "x86_64-unknown-linux-gnu"
        ));
        assert!(target_matches(
            "cfg(any(target_arch = \"wasm32\", target_os = \"linux\"))",
            "wasm32-unknown-unknown"
        ));
        assert!(target_matches(
            "cfg(all(target_arch = \"wasm32\", not(target_os = \"linux\")))",
            "wasm32-unknown-unknown"
        ));
        assert!(!target_matches(
            "cfg(all(target_arch = \"wasm32\", target_os = \"linux\"))",
            "x86_64-unknown-linux-gnu"
        ));
        // Unknown predicates remain conservative.
        assert!(target_matches(
            "cfg(any(target_arch = \"wasm32\", feature = \"extra\"))",
            "x86_64-unknown-linux-gnu"
        ));
    }
}
