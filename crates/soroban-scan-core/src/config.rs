//! Scan and rule configuration.
//!
//! Repository-provided configuration is treated as untrusted data. No option
//! here can enable code execution or network access.

use std::collections::BTreeMap;
use std::path::Path;

use globset::Glob;
use serde::{Deserialize, Deserializer, Serialize};

use crate::ai::AiConfig;
use crate::category::Category;
use crate::confidence::Confidence;
use crate::fingerprint::FingerprintStrategy;
use crate::severity::Severity;

/// Deserializes category names, accepting both kebab-case and snake_case.
///
/// Categories are validated here so an unknown name is a configuration error
/// rather than a silently ignored filter.
fn deserialize_categories<'de, D>(deserializer: D) -> Result<Vec<Category>, D::Error>
where
    D: Deserializer<'de>,
{
    let names = Vec::<String>::deserialize(deserializer)?;
    names
        .into_iter()
        .map(|name| name.parse::<Category>().map_err(serde::de::Error::custom))
        .collect()
}

/// A named set of per-rule severity and confidence overrides.
///
/// Profiles exist so a project can switch policies without forking rules.
/// Structural validation happens when the configuration loads; a profile that
/// references an unknown rule id is ignored with a `CONFIG-005` diagnostic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuleProfile {
    /// Per-rule severity overrides in this profile.
    pub severity_overrides: BTreeMap<String, Severity>,
    /// Per-rule confidence overrides in this profile.
    pub confidence_overrides: BTreeMap<String, Confidence>,
}

/// Rule selection and overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// Rule ids to disable.
    pub disabled: Vec<String>,
    /// If non-empty, only these rule ids are enabled.
    pub enabled: Vec<String>,
    /// Categories to disable.
    #[serde(deserialize_with = "deserialize_categories")]
    pub disabled_categories: Vec<Category>,
    /// If non-empty, only rules in these categories are enabled.
    #[serde(deserialize_with = "deserialize_categories")]
    pub enabled_categories: Vec<Category>,
    /// Per-rule severity overrides.
    pub severity_overrides: BTreeMap<String, Severity>,
    /// Per-rule confidence overrides.
    pub confidence_overrides: BTreeMap<String, Confidence>,
    /// Named profiles with per-rule overrides, keyed by profile name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, RuleProfile>,
    /// Active profile name. Unset means only the `rules` overrides apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional per-rule wall-clock budget in milliseconds.
    ///
    /// Disabled by default. When set, each rule runs on a worker thread and is
    /// abandoned if it exceeds the budget; the engine emits a diagnostic and
    /// continues with the remaining rules. The budget is best-effort: a rule
    /// that has already started may keep running in the background until it
    /// returns, but its findings are discarded.
    #[serde(rename = "time_budget_ms", alias = "rule_time_budget_ms")]
    pub rule_time_budget_ms: Option<u64>,
}

impl RulesConfig {
    /// Returns true if the rule id is enabled under this configuration.
    pub fn is_enabled(&self, id: &str) -> bool {
        if self.disabled.iter().any(|r| r == id) {
            return false;
        }
        if !self.enabled.is_empty() {
            return self.enabled.iter().any(|r| r == id);
        }
        true
    }

    /// Returns true if the category is enabled under this configuration.
    ///
    /// Disabled categories always win. When `enabled_categories` is non-empty,
    /// a rule must also belong to one of the listed categories.
    pub fn is_category_enabled(&self, category: Category) -> bool {
        if self.disabled_categories.contains(&category) {
            return false;
        }
        if !self.enabled_categories.is_empty() {
            return self.enabled_categories.contains(&category);
        }
        true
    }

    /// Returns true if a rule is enabled by id and category.
    pub fn is_rule_enabled(&self, id: &str, category: Category) -> bool {
        self.is_enabled(id) && self.is_category_enabled(category)
    }

    /// The selected profile, when one is configured and defined.
    pub fn active_profile(&self) -> Option<&RuleProfile> {
        self.profile
            .as_deref()
            .and_then(|name| self.profiles.get(name))
    }

    /// Validates profile names and the selected profile.
    pub fn validate_profiles(&self) -> Result<(), String> {
        for name in self.profiles.keys() {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("rules.profiles contains an empty profile name".to_string());
            }
            if trimmed.len() > 64
                || !trimmed.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
                })
            {
                return Err(format!(
                    "rules.profiles name '{name}' must use only letters, digits, '-' or '_'"
                ));
            }
            if trimmed != name {
                return Err(format!(
                    "rules.profiles name '{name}' must not have surrounding whitespace"
                ));
            }
        }
        if let Some(selected) = &self.profile {
            if !self.profiles.contains_key(selected) {
                return Err(format!(
                    "rules.profile '{selected}' is not defined under rules.profiles"
                ));
            }
        }
        for (name, profile) in &self.profiles {
            for id in profile
                .severity_overrides
                .keys()
                .chain(profile.confidence_overrides.keys())
            {
                if !is_valid_rule_id(id) {
                    return Err(format!(
                        "rules.profiles.{name} has an invalid rule id '{id}' (expected SS-###)"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Project analysis mode.
///
/// The default preserves the Soroban rule set. `Generic` is opt-in and skips
/// rules that only make sense for Soroban contracts; `Auto` selects `Generic`
/// only when the project is classified as plain Rust. The effective mode is
/// always reported, so switching modes never silently changes behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisMode {
    /// Run the Soroban rule set (default).
    #[default]
    Soroban,
    /// Skip Soroban-only rules for a generic Rust project.
    Generic,
    /// Use `Generic` for plain Rust projects and `Soroban` otherwise.
    Auto,
}

impl AnalysisMode {
    /// Stable lowercase name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            AnalysisMode::Soroban => "soroban",
            AnalysisMode::Generic => "generic",
            AnalysisMode::Auto => "auto",
        }
    }
}

/// Literal that matches every rule in a configured suppression.
pub const ALL_SUPPRESSION_RULES: &str = "all";

/// Normalizes a repository-relative suppression or waiver glob to the path
/// form used by finding locations.
pub(crate) fn normalize_suppression_glob(path: &str) -> String {
    let mut normalized = path.trim().replace('\\', "/");
    while normalized.starts_with("./") {
        normalized.drain(..2);
    }

    let had_trailing_slash = normalized.ends_with('/');
    while normalized.ends_with('/') {
        normalized.pop();
    }
    if had_trailing_slash && !normalized.ends_with("/**") {
        if normalized.is_empty() {
            normalized.push_str("**");
        } else {
            normalized.push_str("/**");
        }
    }

    normalized
}

/// Returns true when `token` is a valid `SS-###` rule id.
pub fn is_valid_rule_id(token: &str) -> bool {
    let token = token.trim();
    token.len() == 6
        && token
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("SS-"))
        && token[3..].chars().all(|c| c.is_ascii_digit())
}

/// A path- and rule-scoped suppression from configuration.
///
/// Suppressions are auditable: every entry is reported, including entries that
/// match no finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionRule {
    /// Relative glob matched against root-relative finding paths.
    pub path: String,
    /// Rule id to suppress, or `all`.
    pub rule: String,
    /// Optional audit reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl SuppressionRule {
    /// Validates the path and rule.
    pub fn validate(&self) -> Result<(), String> {
        let normalized_path = normalize_suppression_glob(&self.path);
        let path = normalized_path.as_str();
        if path.is_empty() {
            return Err("path must not be empty".to_string());
        }
        if path.starts_with('/') || path.starts_with('\\') || Path::new(path).is_absolute() {
            return Err("path must be relative".to_string());
        }
        if path.split(['/', '\\']).any(|component| component == "..") {
            return Err("path must not contain '..'".to_string());
        }
        Glob::new(path).map_err(|error| format!("path is not a valid glob: {error}"))?;

        let rule = self.rule.trim();
        if rule.is_empty() {
            return Err("rule must not be empty".to_string());
        }
        if !rule.eq_ignore_ascii_case(ALL_SUPPRESSION_RULES) && !is_valid_rule_id(rule) {
            return Err(format!(
                "rule must be 'all' or a rule id such as 'SS-001', got '{rule}'"
            ));
        }
        Ok(())
    }

    /// Returns true when this entry's rule covers `rule_id`.
    pub fn matches_rule(&self, rule_id: &str) -> bool {
        self.rule.eq_ignore_ascii_case(ALL_SUPPRESSION_RULES)
            || self.rule.trim().eq_ignore_ascii_case(rule_id)
    }

    /// Stable rule label used in reports.
    pub fn rule_label(&self) -> String {
        if self.rule.eq_ignore_ascii_case(ALL_SUPPRESSION_RULES) {
            ALL_SUPPRESSION_RULES.to_string()
        } else {
            self.rule.trim().to_ascii_uppercase()
        }
    }
}

/// A time-limited suppression from configuration.
///
/// Unlike a plain suppression, a waiver must name an owner, a reason, and an
/// expiry date (`YYYY-MM-DD`, UTC). Once the expiry date is in the past the
/// waiver stops suppressing findings and is reported as an error, so an
/// accepted risk cannot be hidden forever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaiverRule {
    /// Relative glob matched against root-relative finding paths.
    pub path: String,
    /// Rule id to waive, or `all`.
    pub rule: String,
    /// Accountable owner of the accepted risk.
    pub owner: String,
    /// Audit reason. Required and must not be empty.
    pub reason: String,
    /// Last day the waiver applies, as a UTC `YYYY-MM-DD` date.
    pub expires: String,
}

impl WaiverRule {
    /// Validates the path, rule, owner, reason, and expiry date.
    pub fn validate(&self) -> Result<(), String> {
        SuppressionRule {
            path: self.path.clone(),
            rule: self.rule.clone(),
            reason: Some(self.reason.clone()),
        }
        .validate()?;
        if self.owner.trim().is_empty() {
            return Err("owner must not be empty".to_string());
        }
        if self.reason.trim().is_empty() {
            return Err("reason must not be empty".to_string());
        }
        validate_iso_date(&self.expires)
    }

    /// Returns true when this waiver's rule covers `rule_id`.
    pub fn matches_rule(&self, rule_id: &str) -> bool {
        self.rule.eq_ignore_ascii_case(ALL_SUPPRESSION_RULES)
            || self.rule.trim().eq_ignore_ascii_case(rule_id)
    }

    /// Stable rule label used in reports.
    pub fn rule_label(&self) -> String {
        if self.rule.eq_ignore_ascii_case(ALL_SUPPRESSION_RULES) {
            ALL_SUPPRESSION_RULES.to_string()
        } else {
            self.rule.trim().to_ascii_uppercase()
        }
    }

    /// Returns true when the waiver has expired on `today` (`YYYY-MM-DD`).
    ///
    /// ISO dates in this format compare lexicographically, so no clock or
    /// calendar computation is needed at the comparison site. `today` is
    /// supplied by the caller so expiry is testable with fixed dates.
    pub fn is_expired_on(&self, today: &str) -> bool {
        self.expires.trim() < today.trim()
    }
}

/// Validates a UTC `YYYY-MM-DD` date.
pub(crate) fn validate_iso_date(value: &str) -> Result<(), String> {
    let value = value.trim();
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(format!("expires must be a YYYY-MM-DD date, got '{value}'"));
    }
    let year = value[0..4]
        .parse::<u32>()
        .map_err(|_| format!("expires must be a YYYY-MM-DD date, got '{value}'"))?;
    let month = value[5..7]
        .parse::<u32>()
        .map_err(|_| format!("expires must be a YYYY-MM-DD date, got '{value}'"))?;
    let day = value[8..10]
        .parse::<u32>()
        .map_err(|_| format!("expires must be a YYYY-MM-DD date, got '{value}'"))?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(format!("expires has an invalid month: '{value}'")),
    };
    if day == 0 || day > days {
        return Err(format!("expires has an invalid day: '{value}'"));
    }
    Ok(())
}

/// Returns the current UTC date as `YYYY-MM-DD`.
///
/// The system clock is read once per scan; waiver decisions use the UTC date,
/// never a local timezone.
pub fn today_utc() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    utc_date_from_unix(seconds)
}

/// Converts Unix seconds to a UTC `YYYY-MM-DD` date (Howard Hinnant's algorithm).
pub(crate) fn utc_date_from_unix(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

/// Rule pack signing and verification configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PacksConfig {
    /// Allow unsigned packs. Disabled by default (fail closed).
    pub allow_unsigned: bool,
    /// Trusted public keys for pack signature verification.
    pub trusted_keys: Vec<TrustedKeyConfig>,
}

impl PacksConfig {
    /// Returns the verification policy based on `allow_unsigned`.
    pub fn policy(&self) -> crate::pack::VerificationPolicy {
        if self.allow_unsigned {
            crate::pack::VerificationPolicy::AllowUnsigned
        } else {
            crate::pack::VerificationPolicy::EnforceSigned
        }
    }

    /// Builds a `KeyRing` from the configured trusted keys.
    pub fn build_keyring(&self) -> Result<crate::pack::KeyRing, String> {
        let mut keyring = crate::pack::KeyRing::new();
        for k in &self.trusted_keys {
            let status = match k.status.as_deref().map(str::to_ascii_lowercase).as_deref() {
                Some("active") | None => crate::pack::KeyStatus::Active,
                Some("retired") => crate::pack::KeyStatus::Retired,
                Some("revoked") => crate::pack::KeyStatus::Revoked,
                Some(other) => {
                    return Err(format!(
                        "unknown key status '{other}' for key '{}'",
                        k.key_id
                    ))
                }
            };
            let mut key = crate::pack::TrustedKey::new(&k.key_id, &k.public_key);
            key.status = status;
            key.revocation_reason = k.revocation_reason.clone();
            keyring.add_key(key);
        }
        Ok(keyring)
    }
}

/// A trusted key declared in configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKeyConfig {
    /// Key identifier.
    pub key_id: String,
    /// Hex-encoded 32-byte Ed25519 public key.
    pub public_key: String,
    /// Status: "active", "retired", or "revoked".
    #[serde(default)]
    pub status: Option<String>,
    /// Optional revocation reason if revoked.
    #[serde(default)]
    pub revocation_reason: Option<String>,
}

fn default_fail_on() -> Option<Severity> {
    Some(Severity::High)
}

mod fail_on_serde {
    use super::*;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<Severity>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(severity) => serializer.serialize_str(severity.as_str()),
            None => serializer.serialize_str("none"),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Severity>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Option::<String>::deserialize(deserializer)?;
        match value {
            None => Ok(None),
            Some(value) => {
                let value = value.trim();
                if value.eq_ignore_ascii_case("none") {
                    Ok(None)
                } else {
                    value
                        .parse::<Severity>()
                        .map(Some)
                        .map_err(serde::de::Error::custom)
                }
            }
        }
    }
}

/// Complete scan configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    /// Minimum severity to report.
    pub min_severity: Severity,
    /// Minimum confidence to report.
    pub min_confidence: Confidence,
    /// Fail threshold for the exit and status gate. Findings at or above this
    /// severity fail the run; `None` disables the gate (`fail_on = "none"`).
    #[serde(default = "default_fail_on", with = "fail_on_serde")]
    pub fail_on: Option<Severity>,
    /// Project analysis mode. Defaults to the Soroban rule set.
    pub mode: AnalysisMode,
    /// Read Cargo target configuration and adjust and filter target-scoped
    /// dependencies. Disabled by default; never builds or executes the project.
    pub target_analysis: bool,
    /// Report bounded `SYNTAX-001` diagnostics for source files in other
    /// languages. Disabled by default; source text is never read or reported.
    pub unsupported_syntax: bool,
    /// Glob patterns (relative to the scan root) to exclude from discovery.
    pub exclude: Vec<String>,
    /// Skip items gated behind `#[cfg(test)]` and test directories.
    pub exclude_tests: bool,
    /// Keep items gated behind `#[cfg(test)]` (they are skipped by default).
    /// Has no effect when `exclude_tests` is set.
    pub include_cfg_test: bool,
    /// Exclude files carrying generated-code markers instead of marking them.
    pub exclude_generated: bool,
    /// Whether to follow symbolic links during discovery.
    pub follow_symlinks: bool,
    /// Optional overall scan deadline in milliseconds. When it expires the scan
    /// stops cooperatively and the report is marked partial.
    pub deadline_ms: Option<u64>,
    /// Minimum supported `soroban-sdk` version for the SS-015 policy check.
    pub minimum_soroban_sdk: String,
    /// Maximum call-graph summary propagation depth. Clamped to the hard bound
    /// in `analysis::call_graph`.
    pub call_graph_max_depth: usize,
    /// Path- and rule-scoped suppressions.
    pub suppressions: Vec<SuppressionRule>,
    /// Time-limited, owned suppressions. Expired waivers stop applying and are
    /// reported as errors.
    pub waivers: Vec<WaiverRule>,
    /// Report fields to replace with a stable hash at render time.
    pub redact: Vec<String>,
    /// Fingerprint strategy used for baselines. Defaults to the historical
    /// `rule-file-evidence` hash so existing baselines remain valid.
    pub fingerprint: FingerprintStrategy,
    /// Rule selection and overrides.
    pub rules: RulesConfig,
    /// Optional assistance layer configuration (disabled by default).
    pub ai: AiConfig,
    /// Rule pack verification configuration.
    pub packs: PacksConfig,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            min_severity: Severity::Info,
            min_confidence: Confidence::Low,
            fail_on: default_fail_on(),
            mode: AnalysisMode::Soroban,
            target_analysis: false,
            unsupported_syntax: false,
            exclude: Vec::new(),
            exclude_tests: false,
            include_cfg_test: false,
            exclude_generated: false,
            follow_symlinks: false,
            deadline_ms: None,
            minimum_soroban_sdk: "21.0.0".to_string(),
            call_graph_max_depth: crate::analysis::call_graph_cycles::DEFAULT_CALL_GRAPH_DEPTH,
            suppressions: Vec::new(),
            waivers: Vec::new(),
            redact: Vec::new(),
            fingerprint: FingerprintStrategy::default(),
            rules: RulesConfig::default(),
            ai: AiConfig::default(),
            packs: PacksConfig::default(),
        }
    }
}

impl ScanConfig {
    /// Builds [`crate::discovery::DiscoveryOptions`] from this configuration.
    pub fn discovery_options(&self) -> crate::discovery::DiscoveryOptions {
        crate::discovery::DiscoveryOptions {
            follow_symlinks: self.follow_symlinks,
            exclude: self.exclude.clone(),
            exclude_tests: self.exclude_tests,
            include_cfg_test: self.include_cfg_test,
            exclude_generated: self.exclude_generated,
            target_analysis: self.target_analysis,
            unsupported_syntax: self.unsupported_syntax,
        }
    }

    /// Validates configured suppressions and assistance parameters.
    pub fn validate(&self) -> Result<(), crate::error::ScanError> {
        self.rules
            .validate_profiles()
            .map_err(crate::error::ScanError::Config)?;
        for (index, suppression) in self.suppressions.iter().enumerate() {
            suppression.validate().map_err(|error| {
                crate::error::ScanError::Config(format!("invalid suppressions[{index}]: {error}"))
            })?;
        }
        for (index, waiver) in self.waivers.iter().enumerate() {
            waiver.validate().map_err(|error| {
                crate::error::ScanError::Config(format!("invalid waivers[{index}]: {error}"))
            })?;
        }
        crate::redaction::validate_fields(&self.redact)
            .map_err(|error| crate::error::ScanError::Config(format!("invalid redact: {error}")))?;
        self.ai
            .validate()
            .map_err(|error| crate::error::ScanError::Config(format!("invalid config: {error}")))?;
        Ok(())
    }

    /// Effective severity override for a rule.
    ///
    /// Precedence is `rules.severity_overrides`, then the active profile, then
    /// the rule's built-in default (handled by the caller).
    pub fn severity_override_for(&self, id: &str) -> Option<Severity> {
        self.rules.severity_overrides.get(id).copied().or_else(|| {
            self.rules
                .active_profile()
                .and_then(|profile| profile.severity_overrides.get(id).copied())
        })
    }

    /// Effective confidence override for a rule.
    ///
    /// Precedence is `rules.confidence_overrides`, then the active profile.
    pub fn confidence_override_for(&self, id: &str) -> Option<Confidence> {
        self.rules
            .confidence_overrides
            .get(id)
            .copied()
            .or_else(|| {
                self.rules
                    .active_profile()
                    .and_then(|profile| profile.confidence_overrides.get(id).copied())
            })
    }

    /// Parses and validates a configuration from TOML text.
    pub fn from_toml(text: &str) -> Result<Self, crate::error::ScanError> {
        // toml 1.x's `Value::from_str` parses one value, not a document.
        let value = toml::from_str::<toml::Value>(text)
            .map_err(|e| crate::error::ScanError::Config(format!("invalid config TOML: {e}")))?;
        let config: Self = value
            .try_into()
            .map_err(|e| crate::error::ScanError::Config(format!("invalid config: {e}")))?;
        config.validate()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_permissive_and_safe() {
        let config = ScanConfig::default();
        assert_eq!(config.min_severity, Severity::Info);
        assert_eq!(config.min_confidence, Confidence::Low);
        assert!(!config.follow_symlinks);
    }

    #[test]
    fn fail_on_defaults_to_high_and_accepts_none() {
        assert_eq!(ScanConfig::default().fail_on, Some(Severity::High));
        let none = ScanConfig::from_toml("fail_on = \"none\"\n").unwrap();
        assert_eq!(none.fail_on, None);
        let critical = ScanConfig::from_toml("fail_on = \"critical\"\n").unwrap();
        assert_eq!(critical.fail_on, Some(Severity::Critical));
        assert!(ScanConfig::from_toml("fail_on = \"sometimes\"\n").is_err());
    }

    #[test]
    fn fingerprint_strategy_defaults_and_parses() {
        assert_eq!(
            ScanConfig::default().fingerprint,
            crate::fingerprint::FingerprintStrategy::RuleFileEvidence
        );
        let config = ScanConfig::from_toml("fingerprint = \"path-independent\"\n").unwrap();
        assert_eq!(
            config.fingerprint,
            crate::fingerprint::FingerprintStrategy::PathIndependent
        );
        assert!(ScanConfig::from_toml("fingerprint = \"nope\"\n").is_err());
    }

    #[test]
    fn rule_enable_disable_logic() {
        let rules = RulesConfig::default();
        assert!(rules.is_enabled("SS-001"));

        let rules = RulesConfig {
            disabled: vec!["SS-001".into()],
            ..RulesConfig::default()
        };
        assert!(!rules.is_enabled("SS-001"));

        let only = RulesConfig {
            enabled: vec!["SS-002".into()],
            ..RulesConfig::default()
        };
        assert!(only.is_enabled("SS-002"));
        assert!(!only.is_enabled("SS-001"));
    }

    #[test]
    fn parses_profiles_and_applies_them_with_explicit_precedence() {
        let config = ScanConfig::from_toml(
            r#"
[rules]
profile = "strict"
severity_overrides = { "SS-001" = "critical" }
confidence_overrides = { "SS-007" = "medium" }

[rules.profiles.strict]
severity_overrides = { "SS-001" = "high", "SS-007" = "low" }
confidence_overrides = { "SS-007" = "high", "SS-014" = "low" }
"#,
        )
        .unwrap();

        // Top-level overrides win over the active profile.
        assert_eq!(
            config.severity_override_for("SS-001"),
            Some(Severity::Critical)
        );
        assert_eq!(
            config.confidence_override_for("SS-007"),
            Some(Confidence::Medium)
        );
        // Profile-only entries still apply.
        assert_eq!(config.severity_override_for("SS-007"), Some(Severity::Low));
        assert_eq!(
            config.confidence_override_for("SS-014"),
            Some(Confidence::Low)
        );
        assert_eq!(config.severity_override_for("SS-002"), None);
    }

    #[test]
    fn default_profile_is_unchanged() {
        let config = ScanConfig::default();
        assert!(config.rules.profiles.is_empty());
        assert!(config.rules.profile.is_none());
        assert!(config.rules.active_profile().is_none());
        assert!(config.severity_override_for("SS-001").is_none());
        assert!(config.confidence_override_for("SS-001").is_none());
    }

    #[test]
    fn rejects_invalid_profiles() {
        let cases = [
            ("[rules]\nprofile = \"missing\"\n", "is not defined"),
            (
                r#"
[rules]
[rules.profiles.strict]
severity_overrides = { "SS-1" = "high" }
"#,
                "invalid rule id",
            ),
            (
                r#"
[rules]
[rules.profiles."bad name"]
severity_overrides = { "SS-001" = "high" }
"#,
                "must use only letters",
            ),
        ];
        for (text, expected) in cases {
            let err = ScanConfig::from_toml(text).unwrap_err();
            assert!(matches!(err, crate::error::ScanError::Config(_)));
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?} in {err}"
            );
        }
    }

    #[test]
    fn accepts_unknown_but_well_formed_rule_ids_for_diagnostic_reporting() {
        // The config layer cannot see the registry, so a well-formed unknown id
        // loads; the engine emits CONFIG-005 when the profile is active.
        let config = ScanConfig::from_toml(
            r#"
[rules]
profile = "strict"
[rules.profiles.strict]
severity_overrides = { "SS-999" = "high" }
"#,
        )
        .unwrap();
        assert_eq!(config.severity_override_for("SS-999"), Some(Severity::High));
    }

    #[test]
    fn parses_toml_config() {
        let config = ScanConfig::from_toml(
            r#"
min_severity = "medium"
min_confidence = "low"
exclude = ["vendor/**"]

[rules]
disabled = ["SS-010"]
"#,
        )
        .unwrap();
        assert_eq!(config.min_severity, Severity::Medium);
        assert!(!config.rules.is_enabled("SS-010"));
    }

    #[test]
    fn rule_time_budget_is_disabled_by_default_and_parses() {
        assert_eq!(RulesConfig::default().rule_time_budget_ms, None);

        let config = ScanConfig::from_toml(
            r#"
[rules]
time_budget_ms = 2500
"#,
        )
        .unwrap();
        assert_eq!(config.rules.rule_time_budget_ms, Some(2500));
    }

    #[test]
    fn parses_and_applies_category_filters() {
        let config = ScanConfig::from_toml(
            r#"
[rules]
disabled_categories = ["resource-usage"]
enabled_categories = ["authorization", "storage"]
"#,
        )
        .unwrap();

        assert_eq!(
            config.rules.disabled_categories,
            vec![Category::ResourceUsage]
        );
        assert_eq!(
            config.rules.enabled_categories,
            vec![Category::Authorization, Category::Storage]
        );
        assert!(!config.rules.is_category_enabled(Category::ResourceUsage));
        assert!(config.rules.is_category_enabled(Category::Authorization));
        assert!(config.rules.is_category_enabled(Category::Storage));
        assert!(!config.rules.is_category_enabled(Category::Arithmetic));
    }

    #[test]
    fn accepts_snake_case_category_names() {
        let config = ScanConfig::from_toml(
            r#"
[rules]
disabled_categories = ["resource_usage", "access_control"]
"#,
        )
        .unwrap();
        assert_eq!(
            config.rules.disabled_categories,
            vec![Category::ResourceUsage, Category::AccessControl]
        );
    }

    #[test]
    fn rejects_unknown_category() {
        let err = ScanConfig::from_toml(
            r#"
[rules]
disabled_categories = ["nonsense"]
"#,
        )
        .unwrap_err();
        assert!(matches!(err, crate::error::ScanError::Config(_)));
        assert!(
            err.to_string().contains("unknown category"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = ScanConfig::from_toml("mystery = true").unwrap_err();
        assert!(matches!(err, crate::error::ScanError::Config(_)));
    }

    #[test]
    fn parses_validated_ai_parameters() {
        let config = ScanConfig::from_toml(
            r#"
[ai]
enabled = false
provider = "openai"
model = "example-model"
temperature = 0.2
max_output_tokens = 2048
"#,
        )
        .unwrap();
        assert_eq!(config.ai.temperature, 0.2);
        assert_eq!(config.ai.max_output_tokens, 2048);
        assert_eq!(config.ai.provider.as_deref(), Some("openai"));
    }

    #[test]
    fn defaults_include_conservative_ai_parameters() {
        let config = ScanConfig::default();
        assert_eq!(config.ai.temperature, 0.0);
        assert_eq!(config.ai.max_output_tokens, 1024);
    }

    #[test]
    fn rejects_out_of_range_ai_parameters() {
        let cases = [
            ("[ai]\ntemperature = 1.5\n", "ai.temperature"),
            ("[ai]\ntemperature = -0.1\n", "ai.temperature"),
            ("[ai]\ntemperature = nan\n", "ai.temperature"),
            ("[ai]\nmax_output_tokens = 0\n", "ai.max_output_tokens"),
            ("[ai]\nmax_output_tokens = 9000\n", "ai.max_output_tokens"),
        ];
        for (text, field) in cases {
            let err = ScanConfig::from_toml(text).unwrap_err();
            assert!(matches!(err, crate::error::ScanError::Config(_)));
            assert!(
                err.to_string().contains(field),
                "expected {field} in error: {err}"
            );
        }
    }

    #[test]
    fn parses_suppression_array_of_tables() {
        let config = ScanConfig::from_toml(
            r#"
exclude_generated = true

[[suppressions]]
path = "src/generated/**"
rule = "all"
reason = "generated by the SDK"

[[suppressions]]
path = "tests/**"
rule = "SS-001"

[rules]
disabled = ["SS-010"]
"#,
        )
        .unwrap();

        assert!(config.exclude_generated);
        assert_eq!(config.suppressions.len(), 2);
        let first = &config.suppressions[0];
        assert_eq!(first.path, "src/generated/**");
        assert_eq!(first.rule, "all");
        assert_eq!(first.reason.as_deref(), Some("generated by the SDK"));
        assert!(first.matches_rule("SS-029"));
        let second = &config.suppressions[1];
        assert_eq!(second.rule, "SS-001");
        assert_eq!(second.reason, None);
        assert!(second.matches_rule("ss-001"));
        assert!(!second.matches_rule("SS-002"));
    }

    #[test]
    fn validates_suppression_paths_and_rules() {
        let invalid = [
            r#"[[suppressions]]
path = ""
rule = "SS-001"
"#,
            r#"[[suppressions]]
path = "/absolute/**"
rule = "SS-001"
"#,
            r#"[[suppressions]]
path = "../outside/**"
rule = "SS-001"
"#,
            r#"[[suppressions]]
path = "src/["
rule = "SS-001"
"#,
            r#"[[suppressions]]
path = "src/**"
rule = "SS-1"
"#,
            r#"[[suppressions]]
path = "src/**"
rule = ""
"#,
        ];
        for text in invalid {
            let err = ScanConfig::from_toml(text).unwrap_err();
            assert!(matches!(err, crate::error::ScanError::Config(_)));
            assert!(
                err.to_string().contains("suppressions"),
                "unexpected error for {text:?}: {err}"
            );
        }
    }

    #[test]
    fn validates_loaded_suppressions_directly() {
        let mut config = ScanConfig::default();
        config.suppressions.push(SuppressionRule {
            path: "src/generated/**".to_string(),
            rule: "all".to_string(),
            reason: None,
        });
        assert!(config.validate().is_ok());

        config.suppressions[0].path = "../escape/**".to_string();
        assert!(config.validate().is_err());
    }

    #[test]
    fn parses_waivers_with_owner_reason_and_expiry() {
        let config = ScanConfig::from_toml(
            r#"
[[waivers]]
path = "src/legacy/**"
rule = "SS-001"
owner = "security-team"
reason = "migration tracked in SEC-42"
expires = "2030-06-30"
"#,
        )
        .unwrap();
        assert_eq!(config.waivers.len(), 1);
        let waiver = &config.waivers[0];
        assert_eq!(waiver.owner, "security-team");
        assert_eq!(waiver.reason, "migration tracked in SEC-42");
        assert!(waiver.matches_rule("ss-001"));
        assert!(!waiver.is_expired_on("2030-06-30"));
        assert!(waiver.is_expired_on("2030-07-01"));
    }

    #[test]
    fn waiver_requires_reason_owner_and_valid_expiry() {
        let cases = [
            (
                r#"
[[waivers]]
path = "src/**"
rule = "SS-001"
owner = "team"
expires = "2030-01-01"
"#,
                "missing field `reason`",
            ),
            (
                r#"
[[waivers]]
path = "src/**"
rule = "SS-001"
owner = "team"
reason = "   "
expires = "2030-01-01"
"#,
                "reason must not be empty",
            ),
            (
                r#"
[[waivers]]
path = "src/**"
rule = "SS-001"
owner = ""
reason = "documented"
expires = "2030-01-01"
"#,
                "owner must not be empty",
            ),
            (
                r#"
[[waivers]]
path = "src/**"
rule = "SS-001"
owner = "team"
reason = "documented"
expires = "2030-02-30"
"#,
                "invalid day",
            ),
            (
                r#"
[[waivers]]
path = "src/**"
rule = "SS-001"
owner = "team"
reason = "documented"
expires = "tomorrow"
"#,
                "YYYY-MM-DD",
            ),
        ];
        for (text, expected) in cases {
            let err = ScanConfig::from_toml(text).unwrap_err();
            assert!(matches!(err, crate::error::ScanError::Config(_)));
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?} in {err}"
            );
            assert!(err.to_string().contains("waivers"), "{err}");
        }
    }

    #[test]
    fn utc_date_conversion_uses_fixed_epochs() {
        assert_eq!(utc_date_from_unix(0), "1970-01-01");
        assert_eq!(utc_date_from_unix(1_709_164_800), "2024-02-29");
        assert_eq!(utc_date_from_unix(1_735_689_599), "2024-12-31");
        assert_eq!(utc_date_from_unix(1_735_689_600), "2025-01-01");
    }

    #[test]
    fn parses_and_validates_redaction_fields() {
        let config = ScanConfig::from_toml(
            r#"
redact = ["finding.evidence", "finding.location.file", "suppression.reason"]
"#,
        )
        .unwrap();
        assert_eq!(config.redact.len(), 3);

        let err = ScanConfig::from_toml("redact = [\"not.a.field\"]").unwrap_err();
        assert!(matches!(err, crate::error::ScanError::Config(_)));
        assert!(err.to_string().contains("unknown redaction field"), "{err}");
    }

    #[test]
    fn discovery_options_carry_generated_exclusion() {
        let config = ScanConfig {
            exclude_generated: true,
            ..ScanConfig::default()
        };
        assert!(config.discovery_options().exclude_generated);
    }
}
