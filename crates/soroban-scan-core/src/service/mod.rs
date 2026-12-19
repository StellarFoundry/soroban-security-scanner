//! In-process service building blocks for an opt-in scan API adapter.
//!
//! This module deliberately contains no HTTP listener and no network access.
//! A deployment supplies its own transport and drives the adapter.

pub mod api;
pub mod jobs;
pub mod rate_limit;

pub use api::{ApiRequest, ApiResponse, ScanApi, ServedRoute, MAX_FILE_NAME_BYTES, SERVED_ROUTES};
pub use jobs::{
    Job, JobLimits, JobStatus, JobStore, JobStoreError, DEFAULT_MAX_JOBS,
    DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_RETENTION,
};
pub use rate_limit::{RateLimitConfig, DEFAULT_MAX_TRACKED_TOKENS};
