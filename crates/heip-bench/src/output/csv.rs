use std::path::Path;

use crate::error::{BenchError, BenchResult};
use crate::model::BenchReport;

/// One row per [`crate::model::Sample`]; report-level metadata
/// (`generated_at_ms`, `heip_version`) isn't repeated per row since CSV has
/// no place for it — read those from the JSON/SQLite output if needed.
pub fn write(report: &BenchReport, path: impl AsRef<Path>) -> BenchResult<()> {
    let mut wtr = ::csv::Writer::from_path(path).map_err(BenchError::Csv)?;
    for sample in &report.samples {
        wtr.serialize(sample).map_err(BenchError::Csv)?;
    }
    wtr.flush().map_err(BenchError::Io)?;
    Ok(())
}
