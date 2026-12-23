use std::path::Path;

use rusqlite::{params, Connection};
use serde::Serialize;

use crate::error::{BenchError, BenchResult};
use crate::model::{BenchReport, Sample};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    generated_at_ms INTEGER NOT NULL,
    heip_version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs(id),
    scheme TEXT NOT NULL,
    preset TEXT NOT NULL,
    vector_len INTEGER NOT NULL,
    mult_depth INTEGER NOT NULL,
    ring_dimension INTEGER NOT NULL,
    security_bits INTEGER NOT NULL,
    iterations INTEGER NOT NULL,
    encrypt_time_ns INTEGER NOT NULL,
    decrypt_time_ns INTEGER NOT NULL,
    add_time_ns INTEGER NOT NULL,
    mul_time_ns INTEGER NOT NULL,
    rotate_time_ns INTEGER NOT NULL,
    dot_product_time_ns INTEGER NOT NULL,
    throughput_ops_per_sec REAL NOT NULL,
    ciphertext_size_bytes INTEGER NOT NULL,
    memory_rss_bytes INTEGER NOT NULL,
    memory_delta_bytes INTEGER NOT NULL,
    cpu_percent REAL NOT NULL,
    timestamp_ms INTEGER NOT NULL
);
";

/// Appends `report` as a new run into `path` (creating the database and
/// schema on first use), so repeated benchmark sessions accumulate in one
/// file instead of overwriting each other — useful for tracking
/// scaling/regression trends across code changes over time.
pub fn write(report: &BenchReport, path: impl AsRef<Path>) -> BenchResult<()> {
    let mut conn = Connection::open(path).map_err(BenchError::Sqlite)?;
    conn.execute_batch(SCHEMA).map_err(BenchError::Sqlite)?;

    let tx = conn.transaction().map_err(BenchError::Sqlite)?;
    tx.execute(
        "INSERT INTO runs (generated_at_ms, heip_version) VALUES (?1, ?2)",
        params![report.generated_at_ms as i64, report.heip_version],
    )
    .map_err(BenchError::Sqlite)?;
    let run_id = tx.last_insert_rowid();

    for sample in &report.samples {
        insert_sample(&tx, run_id, sample)?;
    }
    tx.commit().map_err(BenchError::Sqlite)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub id: i64,
    pub generated_at_ms: i64,
    pub heip_version: String,
    pub sample_count: i64,
}

/// Lists every run stored in `path`, newest first — the entry point for
/// browsing the experiment database (trend/regression analysis across
/// sessions, not just the run that just finished).
pub fn list_runs(path: impl AsRef<Path>) -> BenchResult<Vec<RunSummary>> {
    let conn = Connection::open(path).map_err(BenchError::Sqlite)?;
    let mut stmt = conn
        .prepare(
            "SELECT r.id, r.generated_at_ms, r.heip_version, COUNT(s.id)
             FROM runs r LEFT JOIN samples s ON s.run_id = r.id
             GROUP BY r.id ORDER BY r.id DESC",
        )
        .map_err(BenchError::Sqlite)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(RunSummary {
                id: row.get(0)?,
                generated_at_ms: row.get(1)?,
                heip_version: row.get(2)?,
                sample_count: row.get(3)?,
            })
        })
        .map_err(BenchError::Sqlite)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(BenchError::Sqlite)
}

#[derive(Debug, Clone, Default)]
pub struct SampleFilter {
    pub run_id: Option<i64>,
    pub scheme: Option<String>,
    pub preset: Option<String>,
}

/// Searches `samples` across every run in `path`, filtered by whichever
/// fields in `filter` are set. All user-supplied values are bound as
/// parameters, never interpolated into the query text.
pub fn query_samples(path: impl AsRef<Path>, filter: &SampleFilter) -> BenchResult<Vec<Sample>> {
    let conn = Connection::open(path).map_err(BenchError::Sqlite)?;

    let mut clauses = Vec::new();
    let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    if let Some(run_id) = filter.run_id {
        clauses.push("run_id = ?".to_string());
        values.push(Box::new(run_id));
    }
    if let Some(scheme) = &filter.scheme {
        clauses.push("scheme = ?".to_string());
        values.push(Box::new(scheme.clone()));
    }
    if let Some(preset) = &filter.preset {
        clauses.push("preset = ?".to_string());
        values.push(Box::new(preset.clone()));
    }
    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let sql = format!(
        "SELECT scheme, preset, vector_len, mult_depth, ring_dimension, security_bits, iterations,
                encrypt_time_ns, decrypt_time_ns, add_time_ns, mul_time_ns, rotate_time_ns,
                dot_product_time_ns, throughput_ops_per_sec, ciphertext_size_bytes,
                memory_rss_bytes, memory_delta_bytes, cpu_percent, timestamp_ms
         FROM samples {where_clause} ORDER BY id"
    );
    let mut stmt = conn.prepare(&sql).map_err(BenchError::Sqlite)?;
    let param_refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|v| v.as_ref()).collect();
    let rows = stmt
        .query_map(param_refs.as_slice(), |row| {
            Ok(Sample {
                scheme: row.get(0)?,
                preset: row.get(1)?,
                vector_len: row.get::<_, i64>(2)? as usize,
                mult_depth: row.get(3)?,
                ring_dimension: row.get(4)?,
                security_bits: row.get(5)?,
                iterations: row.get(6)?,
                encrypt_time_ns: row.get::<_, i64>(7)? as u64,
                decrypt_time_ns: row.get::<_, i64>(8)? as u64,
                add_time_ns: row.get::<_, i64>(9)? as u64,
                mul_time_ns: row.get::<_, i64>(10)? as u64,
                rotate_time_ns: row.get::<_, i64>(11)? as u64,
                dot_product_time_ns: row.get::<_, i64>(12)? as u64,
                throughput_ops_per_sec: row.get(13)?,
                ciphertext_size_bytes: row.get::<_, i64>(14)? as usize,
                memory_rss_bytes: row.get::<_, i64>(15)? as u64,
                memory_delta_bytes: row.get(16)?,
                cpu_percent: row.get(17)?,
                timestamp_ms: row.get::<_, i64>(18)? as u128,
            })
        })
        .map_err(BenchError::Sqlite)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(BenchError::Sqlite)
}

fn insert_sample(conn: &Connection, run_id: i64, s: &Sample) -> BenchResult<()> {
    conn.execute(
        "INSERT INTO samples (
            run_id, scheme, preset, vector_len, mult_depth, ring_dimension, security_bits,
            iterations, encrypt_time_ns, decrypt_time_ns, add_time_ns, mul_time_ns,
            rotate_time_ns, dot_product_time_ns, throughput_ops_per_sec, ciphertext_size_bytes,
            memory_rss_bytes, memory_delta_bytes, cpu_percent, timestamp_ms
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
        params![
            run_id,
            s.scheme,
            s.preset,
            s.vector_len as i64,
            s.mult_depth,
            s.ring_dimension,
            s.security_bits,
            s.iterations,
            s.encrypt_time_ns as i64,
            s.decrypt_time_ns as i64,
            s.add_time_ns as i64,
            s.mul_time_ns as i64,
            s.rotate_time_ns as i64,
            s.dot_product_time_ns as i64,
            s.throughput_ops_per_sec,
            s.ciphertext_size_bytes as i64,
            s.memory_rss_bytes as i64,
            s.memory_delta_bytes,
            s.cpu_percent,
            s.timestamp_ms as i64,
        ],
    )
    .map_err(BenchError::Sqlite)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ReportEnvironment;

    fn sample(scheme: &str, vector_len: usize) -> Sample {
        Sample {
            scheme: scheme.to_string(),
            preset: "balanced".to_string(),
            vector_len,
            mult_depth: 3,
            ring_dimension: 16384,
            security_bits: 128,
            iterations: 2,
            encrypt_time_ns: 1,
            decrypt_time_ns: 2,
            add_time_ns: 3,
            mul_time_ns: 4,
            rotate_time_ns: 5,
            dot_product_time_ns: 6,
            throughput_ops_per_sec: 7.5,
            ciphertext_size_bytes: 8,
            memory_rss_bytes: 9,
            memory_delta_bytes: -10,
            cpu_percent: 11.5,
            timestamp_ms: 1_700_000_000_123,
        }
    }

    #[test]
    fn runs_accumulate_and_read_back_unchanged() {
        let path =
            std::env::temp_dir().join(format!("heip_bench_test_{}.sqlite", std::process::id()));
        std::fs::remove_file(&path).ok();
        let first = vec![sample("ckks", 4), sample("bfv", 8)];
        let second = vec![sample("ckks", 16)];
        for samples in [&first, &second] {
            let report = BenchReport {
                generated_at_ms: 1_700_000_000_000,
                heip_version: "test".to_string(),
                environment: ReportEnvironment::capture(),
                samples: samples.clone(),
            };
            write(&report, &path).unwrap();
        }

        let runs = list_runs(&path).unwrap();
        assert_eq!(
            runs.iter()
                .map(|r| (r.generated_at_ms, r.sample_count))
                .collect::<Vec<_>>(),
            [(1_700_000_000_000, 1), (1_700_000_000_000, 2)]
        );

        let find = |filter: SampleFilter| format!("{:?}", query_samples(&path, &filter).unwrap());
        assert_eq!(
            find(SampleFilter {
                run_id: Some(runs[1].id),
                ..Default::default()
            }),
            format!("{first:?}")
        );
        assert_eq!(
            find(SampleFilter {
                scheme: Some("ckks".to_string()),
                preset: Some("balanced".to_string()),
                run_id: Some(runs[0].id)
            }),
            format!("{second:?}")
        );
        assert_eq!(
            find(SampleFilter {
                scheme: Some("' OR 1=1 --".to_string()),
                ..Default::default()
            }),
            "[]"
        );
        std::fs::remove_file(&path).ok();
    }
}
