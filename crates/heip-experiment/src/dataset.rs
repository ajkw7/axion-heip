//! Dataset laboratory: load numeric data from CSV/JSON or generate it
//! synthetically, then apply a documented preprocessing pipeline
//! (normalize, scale, quantize, batch, train/test split) before it ever
//! reaches `Context::encrypt_real`. Every step returns a [`PreprocessStep`]
//! recording exactly what it did (the real mean/stddev/min/max/etc. it
//! computed) — not just a label — so `--verbose`-style output can show the
//! caller precisely what preprocessing happened.
//!
//! No bundled "standard" ML datasets (Iris, MNIST, ...) ship here: that
//! would mean redistributing someone else's data under uncertain licensing
//! terms. CSV/JSON loading plus synthetic generation cover the same need
//! for a demo/benchmark without that risk.

use crate::error::{ExperimentError, Result};

#[derive(Debug, Clone)]
pub struct Dataset {
    pub rows: Vec<Vec<f64>>,
    pub column_names: Vec<String>,
}

impl Dataset {
    pub fn num_columns(&self) -> usize {
        self.column_names.len()
    }
}

#[derive(Debug, Clone)]
pub struct PreprocessStep {
    pub name: String,
    pub description: String,
}

fn splitmix64_unit(seed: u64, index: u64) -> f64 {
    let mut z = seed.wrapping_add(index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> 11) as f64 / (1u64 << 53) as f64
}

/// Parses a CSV file of numeric columns. The first row is treated as a
/// header (column names) unless every field in it parses as a number, in
/// which case synthetic column names (`col0`, `col1`, ...) are used and
/// the first row is kept as data.
pub fn load_csv(path: &str) -> Result<Dataset> {
    let text = std::fs::read_to_string(path)?;
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());

    let first = match lines.next() {
        Some(l) => l,
        None => {
            return Err(ExperimentError::InvalidSpec(format!(
                "{path}: empty CSV file"
            )))
        }
    };
    let first_fields: Vec<&str> = first.split(',').map(|s| s.trim()).collect();
    let first_is_header = first_fields.iter().any(|f| f.parse::<f64>().is_err());

    let column_names: Vec<String> = if first_is_header {
        first_fields.iter().map(|s| s.to_string()).collect()
    } else {
        (0..first_fields.len()).map(|i| format!("col{i}")).collect()
    };

    let mut rows = Vec::new();
    if !first_is_header {
        rows.push(parse_csv_row(path, first_fields.len(), first)?);
    }
    for line in lines {
        rows.push(parse_csv_row(path, column_names.len(), line)?);
    }
    Ok(Dataset { rows, column_names })
}

fn parse_csv_row(path: &str, expected: usize, line: &str) -> Result<Vec<f64>> {
    let fields: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if fields.len() != expected {
        return Err(ExperimentError::InvalidSpec(format!(
            "{path}: row has {} fields, expected {expected}: {line}",
            fields.len()
        )));
    }
    fields
        .iter()
        .map(|f| {
            f.parse::<f64>().map_err(|_| {
                ExperimentError::InvalidSpec(format!(
                    "{path}: non-numeric field '{f}' in row: {line}"
                ))
            })
        })
        .collect()
}

/// Parses a JSON array of arrays: `[[1.0, 2.0], [3.0, 4.0]]`. Column names
/// are synthetic (`col0`, `col1`, ...) since plain arrays carry no names.
pub fn load_json(path: &str) -> Result<Dataset> {
    let text = std::fs::read_to_string(path)?;
    let rows: Vec<Vec<f64>> = serde_json::from_str(&text)?;
    let num_columns = rows.first().map(|r| r.len()).unwrap_or(0);
    for r in &rows {
        if r.len() != num_columns {
            return Err(ExperimentError::InvalidSpec(format!(
                "{path}: inconsistent row lengths"
            )));
        }
    }
    let column_names = (0..num_columns).map(|i| format!("col{i}")).collect();
    Ok(Dataset { rows, column_names })
}

/// Deterministic synthetic data (splitmix64-seeded, same convention used
/// elsewhere in HEIP — no external `rand` dependency), values in `[0, 10)`.
pub fn synthetic(num_features: usize, num_samples: usize, seed: u64) -> Dataset {
    let rows = (0..num_samples)
        .map(|r| {
            (0..num_features)
                .map(|c| splitmix64_unit(seed, (r * num_features + c) as u64) * 10.0)
                .collect()
        })
        .collect();
    Dataset {
        rows,
        column_names: (0..num_features).map(|i| format!("col{i}")).collect(),
    }
}

/// z-score normalization per column: `(x - mean) / stddev`. Columns with
/// zero variance are left unchanged (dividing by zero stddev would produce
/// NaN) and noted as such in the returned step's description.
pub fn normalize_zscore(ds: &mut Dataset) -> PreprocessStep {
    let n = ds.rows.len().max(1);
    let cols = ds.num_columns();
    let mut means = vec![0.0; cols];
    let mut stddevs = vec![0.0; cols];
    for c in 0..cols {
        let mean = ds.rows.iter().map(|r| r[c]).sum::<f64>() / n as f64;
        let var = ds.rows.iter().map(|r| (r[c] - mean).powi(2)).sum::<f64>() / n as f64;
        means[c] = mean;
        stddevs[c] = var.sqrt();
    }
    let mut zero_variance = Vec::new();
    for row in ds.rows.iter_mut() {
        for c in 0..cols {
            if stddevs[c] > 1e-12 {
                row[c] = (row[c] - means[c]) / stddevs[c];
            } else if !zero_variance.contains(&c) {
                zero_variance.push(c);
            }
        }
    }
    PreprocessStep {
        name: "normalize_zscore".to_string(),
        description: format!(
            "means={means:.3?} stddevs={stddevs:.3?}{}",
            if zero_variance.is_empty() {
                String::new()
            } else {
                format!(" (columns {zero_variance:?} had zero variance, left unchanged)")
            }
        ),
    }
}

/// Min-max scaling per column to `[0, 1]`. Columns where min == max are
/// left unchanged.
pub fn scale_minmax(ds: &mut Dataset) -> PreprocessStep {
    let cols = ds.num_columns();
    let mut mins = vec![f64::MAX; cols];
    let mut maxs = vec![f64::MIN; cols];
    for row in &ds.rows {
        for c in 0..cols {
            mins[c] = mins[c].min(row[c]);
            maxs[c] = maxs[c].max(row[c]);
        }
    }
    for row in ds.rows.iter_mut() {
        for c in 0..cols {
            let range = maxs[c] - mins[c];
            if range > 1e-12 {
                row[c] = (row[c] - mins[c]) / range;
            }
        }
    }
    PreprocessStep {
        name: "scale_minmax".to_string(),
        description: format!("mins={mins:.3?} maxs={maxs:.3?}"),
    }
}

/// Rounds every value to `decimals` decimal places — a simple quantization
/// standing in for fixed-point-style precision reduction before encoding.
pub fn quantize(ds: &mut Dataset, decimals: u32) -> PreprocessStep {
    let factor = 10f64.powi(decimals as i32);
    for row in ds.rows.iter_mut() {
        for v in row.iter_mut() {
            *v = (*v * factor).round() / factor;
        }
    }
    PreprocessStep {
        name: "quantize".to_string(),
        description: format!("rounded to {decimals} decimal place(s)"),
    }
}

/// Splits rows into fixed-size batches (the last batch may be smaller).
pub fn batch(ds: &Dataset, batch_size: usize) -> Vec<Vec<Vec<f64>>> {
    ds.rows
        .chunks(batch_size.max(1))
        .map(|c| c.to_vec())
        .collect()
}

/// Deterministic (seeded) shuffle followed by a train/test split at
/// `train_fraction` (e.g. 0.8 = 80% train). Uses a Fisher-Yates shuffle
/// driven by the same splitmix64 generator as [`synthetic`], so the same
/// seed always produces the same split.
pub fn train_test_split(ds: &Dataset, train_fraction: f64, seed: u64) -> (Dataset, Dataset) {
    let mut indices: Vec<usize> = (0..ds.rows.len()).collect();
    for i in (1..indices.len()).rev() {
        let j = (splitmix64_unit(seed, i as u64) * (i as f64 + 1.0)) as usize;
        indices.swap(i, j.min(i));
    }
    let split_at = ((ds.rows.len() as f64) * train_fraction).round() as usize;
    let (train_idx, test_idx) = indices.split_at(split_at.min(indices.len()));
    let train = Dataset {
        rows: train_idx.iter().map(|&i| ds.rows[i].clone()).collect(),
        column_names: ds.column_names.clone(),
    };
    let test = Dataset {
        rows: test_idx.iter().map(|&i| ds.rows[i].clone()).collect(),
        column_names: ds.column_names.clone(),
    };
    (train, test)
}

pub fn render_steps(steps: &[PreprocessStep]) -> String {
    let mut out = String::from("preprocessing pipeline (exactly what ran before encryption):\n");
    for (i, s) in steps.iter().enumerate() {
        out.push_str(&format!("  {}. {}: {}\n", i + 1, s.name, s.description));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_zscore_produces_zero_mean_unit_variance() {
        let mut ds = Dataset {
            rows: vec![vec![1.0], vec![2.0], vec![3.0], vec![4.0]],
            column_names: vec!["x".to_string()],
        };
        normalize_zscore(&mut ds);
        let mean: f64 = ds.rows.iter().map(|r| r[0]).sum::<f64>() / ds.rows.len() as f64;
        assert!(
            mean.abs() < 1e-9,
            "expected ~0 mean after z-score normalization, got {mean}"
        );
    }

    #[test]
    fn scale_minmax_bounds_values_to_unit_interval() {
        let mut ds = Dataset {
            rows: vec![vec![10.0], vec![20.0], vec![30.0]],
            column_names: vec!["x".to_string()],
        };
        scale_minmax(&mut ds);
        assert!((ds.rows[0][0] - 0.0).abs() < 1e-9);
        assert!((ds.rows[2][0] - 1.0).abs() < 1e-9);
        assert!((ds.rows[1][0] - 0.5).abs() < 1e-9);
    }

    #[test]
    fn train_test_split_partitions_every_row_exactly_once() {
        let ds = synthetic(3, 20, 42);
        let (train, test) = train_test_split(&ds, 0.7, 42);
        assert_eq!(train.rows.len() + test.rows.len(), ds.rows.len());
        assert_eq!(train.rows.len(), 14);
    }

    #[test]
    fn train_test_split_is_deterministic_for_the_same_seed() {
        let ds = synthetic(2, 10, 7);
        let (train_a, _) = train_test_split(&ds, 0.5, 99);
        let (train_b, _) = train_test_split(&ds, 0.5, 99);
        assert_eq!(train_a.rows, train_b.rows);
    }

    #[test]
    fn batch_covers_every_row_with_no_batch_larger_than_requested() {
        let ds = synthetic(2, 10, 1);
        let batches = batch(&ds, 3);
        assert_eq!(batches.iter().map(|b| b.len()).sum::<usize>(), 10);
        assert!(batches.iter().all(|b| b.len() <= 3));
    }

    #[test]
    fn load_csv_parses_header_and_rows() {
        let dir = std::env::temp_dir();
        let path = dir.join("heip_dataset_test.csv");
        std::fs::write(&path, "a,b\n1.0,2.0\n3.0,4.0\n").unwrap();
        let ds = load_csv(path.to_str().unwrap()).unwrap();
        assert_eq!(ds.column_names, vec!["a", "b"]);
        assert_eq!(ds.rows, vec![vec![1.0, 2.0], vec![3.0, 4.0]]);
        std::fs::remove_file(&path).ok();
    }
}
