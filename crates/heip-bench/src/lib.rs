//! Benchmarking engine for HEIP.
//!
//! [`runner::run_sample`]/[`runner::run_scaling_suite`] drive real
//! encrypt/decrypt/add/mul/rotate/dot_product operations through
//! `heip_core::Context` and time, size, and resource-sample them into a
//! [`model::Sample`]; a [`model::BenchReport`] bundles the resulting
//! samples and can be written out as JSON, CSV, SQLite, or a PDF report
//! (see the `output` module).

pub mod error;
pub mod ml;
pub mod model;
pub mod output;
pub mod regression;
pub mod runner;
pub mod scheme_compare;
pub mod stats;

pub use error::{BenchError, BenchResult};
pub use ml::MlComparison;
pub use model::{BenchReport, ReportEnvironment, Sample};
pub use runner::{run_sample, run_scaling_suite};
pub use scheme_compare::SchemeComparison;
pub use stats::TimingStats;
