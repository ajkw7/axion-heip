use std::path::Path;

use crate::error::{BenchError, BenchResult};
use crate::model::BenchReport;

pub fn to_string(report: &BenchReport) -> BenchResult<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

pub fn write(report: &BenchReport, path: impl AsRef<Path>) -> BenchResult<()> {
    let json = to_string(report)?;
    std::fs::write(path, json).map_err(BenchError::Io)
}
