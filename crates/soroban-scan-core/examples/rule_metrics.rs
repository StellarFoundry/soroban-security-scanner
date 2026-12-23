use std::error::Error;
use std::path::PathBuf;

use soroban_scan_core::config::ScanConfig;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::report::metrics::{self, MetricsReport};

fn main() -> Result<(), Box<dyn Error>> {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/corpus");
    let registry = RuleRegistry::with_default_rules();
    let report: MetricsReport = metrics::evaluate_corpus(
        &corpus,
        "fixtures/corpus",
        &ScanConfig::default(),
        &registry,
    )?;
    print!("{}", metrics::render_markdown(&report));
    Ok(())
}
