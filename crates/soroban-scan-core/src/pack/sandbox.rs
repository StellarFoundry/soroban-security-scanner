//! Bounded in-process execution for rule packs.
//!
//! Packs are untrusted community input. This module runs a pack's work on a
//! worker thread and fails closed when it exceeds the configured wall-clock,
//! output, or rule-count limits. A panic in pack code is reported as a
//! diagnostic ([`PackLimitError::PackFailed`]) instead of crashing the scanner.
//!
//! Rust cannot forcibly cancel a running thread, so a timeout detaches the
//! worker. Callers must treat a timeout as terminal and never wait for the
//! abandoned work.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Default wall-clock limit for one pack run.
pub const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(5);
/// Default maximum number of bytes a pack may emit (1 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Default maximum number of rules a pack may declare.
pub const DEFAULT_MAX_RULES: usize = 10_000;

/// Hard resource limits applied to a pack run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackLimits {
    /// Maximum wall-clock time the pack may run.
    pub max_duration: Duration,
    /// Maximum UTF-8 byte length of the pack's output.
    pub max_output_bytes: usize,
    /// Maximum number of rules the pack may declare.
    pub max_rules: usize,
}

impl Default for PackLimits {
    fn default() -> Self {
        Self {
            max_duration: DEFAULT_MAX_DURATION,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_rules: DEFAULT_MAX_RULES,
        }
    }
}

/// A pack limit violation or execution failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackLimitError {
    /// The pack did not finish within the time limit.
    #[error("pack exceeded the {0:?} time limit")]
    Timeout(Duration),
    /// The pack emitted more output than allowed.
    #[error("pack output exceeds {limit} bytes")]
    OutputTooLarge {
        /// Configured maximum byte length.
        limit: usize,
    },
    /// The pack declared more rules than allowed.
    #[error("pack declares {count} rules; the limit is {limit}")]
    TooManyRules {
        /// Number of rules the pack declared.
        count: usize,
        /// Configured maximum rule count.
        limit: usize,
    },
    /// The pack panicked or its worker stopped without producing output.
    #[error("pack execution failed")]
    PackFailed,
}

/// Successful, bounded pack output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackOutcome {
    /// Output produced by the pack.
    pub output: String,
    /// Wall-clock time spent running the pack.
    pub elapsed: Duration,
}

/// Bounded UTF-8 sink that pack producers write output into.
///
/// The sink retains at most its configured limit. Once a write would exceed the
/// limit it fails with [`PackLimitError::OutputTooLarge`] without copying the
/// excess bytes, so a producer must stop or fail instead of allocating an
/// arbitrarily large result.
#[derive(Debug)]
pub struct BoundedOutput {
    limit: usize,
    buffer: String,
}

impl BoundedOutput {
    /// Creates a sink retaining at most `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            buffer: String::new(),
        }
    }

    /// Appends `chunk`, failing closed if the limit would be exceeded.
    pub fn write_str(&mut self, chunk: &str) -> Result<(), PackLimitError> {
        if chunk.len() > self.limit.saturating_sub(self.buffer.len()) {
            return Err(PackLimitError::OutputTooLarge { limit: self.limit });
        }
        self.buffer.push_str(chunk);
        Ok(())
    }

    /// Number of bytes currently retained.
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Whether no output has been written.
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}

/// Runs `run` under `limits`, returning bounded output or a diagnostic error.
///
/// The rule count is checked before any work starts. Output is written through
/// a [`BoundedOutput`] so exceeding `max_output_bytes` stops production
/// immediately instead of after buffering the full result. A panic is converted
/// to [`PackLimitError::PackFailed`].
pub fn run_bounded<F>(
    limits: PackLimits,
    rule_count: usize,
    run: F,
) -> Result<PackOutcome, PackLimitError>
where
    F: FnOnce(&mut BoundedOutput) -> Result<(), PackLimitError> + Send + 'static,
{
    if rule_count > limits.max_rules {
        return Err(PackLimitError::TooManyRules {
            count: rule_count,
            limit: limits.max_rules,
        });
    }

    let (sender, receiver) = mpsc::channel();
    let start = Instant::now();
    let max_output_bytes = limits.max_output_bytes;
    let _worker = std::thread::spawn(move || {
        let mut output = BoundedOutput::new(max_output_bytes);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&mut output)));
        let outcome = match result {
            Ok(Ok(())) => Ok(output.buffer),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(PackLimitError::PackFailed),
        };
        let _ = sender.send(outcome);
    });

    match receiver.recv_timeout(limits.max_duration) {
        Ok(Ok(output)) => Ok(PackOutcome {
            output,
            elapsed: start.elapsed(),
        }),
        Ok(Err(error)) => Err(error),
        Err(RecvTimeoutError::Timeout) => Err(PackLimitError::Timeout(limits.max_duration)),
        Err(RecvTimeoutError::Disconnected) => Err(PackLimitError::PackFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max_duration: Duration, max_output_bytes: usize, max_rules: usize) -> PackLimits {
        PackLimits {
            max_duration,
            max_output_bytes,
            max_rules,
        }
    }

    #[test]
    fn successful_pack_returns_bounded_output() {
        let outcome = run_bounded(limits(Duration::from_secs(1), 8, 2), 2, |out| {
            out.write_str("findings")
        })
        .unwrap();
        assert_eq!(outcome.output, "findings");
    }

    #[test]
    fn oversized_output_fails_closed() {
        let error = run_bounded(limits(Duration::from_secs(1), 4, 2), 0, |out| {
            out.write_str("too long")
        })
        .unwrap_err();
        assert_eq!(error, PackLimitError::OutputTooLarge { limit: 4 });
    }

    #[test]
    fn oversized_write_is_not_buffered() {
        let mut sink = BoundedOutput::new(4);
        sink.write_str("ab").unwrap();
        let error = sink.write_str("cde").unwrap_err();
        assert_eq!(error, PackLimitError::OutputTooLarge { limit: 4 });
        assert_eq!(sink.buffer, "ab");
        assert_eq!(sink.len(), 2);
        assert!(!sink.is_empty());
    }

    #[test]
    fn stops_producers_once_output_limit_is_exceeded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let error = run_bounded(limits(Duration::from_secs(1), 16, 0), 0, move |out| {
            for _ in 0..1_000_000 {
                out.write_str("abcd")?;
                counter.fetch_add(4, Ordering::SeqCst);
            }
            panic!("producer kept running past the output cap");
        })
        .unwrap_err();

        assert_eq!(error, PackLimitError::OutputTooLarge { limit: 16 });
        assert_eq!(accepted.load(Ordering::SeqCst), 16);
    }

    #[test]
    fn too_many_rules_are_rejected_before_execution() {
        let error =
            run_bounded(limits(Duration::from_secs(1), 8, 2), 3, |_out| Ok(())).unwrap_err();
        assert_eq!(error, PackLimitError::TooManyRules { count: 3, limit: 2 });
    }

    #[test]
    fn panics_become_diagnostics() {
        let error =
            run_bounded(PackLimits::default(), 0, |_out| panic!("pack blew up")).unwrap_err();
        assert_eq!(error, PackLimitError::PackFailed);
    }

    #[test]
    fn timeouts_fail_closed() {
        let error = run_bounded(limits(Duration::from_millis(20), 8, 2), 0, |out| {
            std::thread::sleep(Duration::from_millis(500));
            out.write_str("late")
        })
        .unwrap_err();
        assert_eq!(error, PackLimitError::Timeout(Duration::from_millis(20)));
    }
}
