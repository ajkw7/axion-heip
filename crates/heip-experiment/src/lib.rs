//! Declarative experiment runner: parses `.heip` TOML files and drives
//! `heip-bench` to produce benchmark and ML-comparison reports.

pub mod chart;
pub mod compare;
pub mod dataset;
pub mod error;
pub mod notebook;
pub mod pipeline;
pub mod provenance;
pub mod resilience;
pub mod runner;
pub mod spec;
pub mod system_info;

pub use error::{ExperimentError, Result};
pub use runner::{run, ExperimentResult};
pub use spec::ExperimentSpec;
pub use system_info::SystemInfo;

pub fn load(path: impl AsRef<std::path::Path>) -> Result<ExperimentSpec> {
    let text = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&text)?)
}
