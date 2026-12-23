//! An "encrypted database" demo: a small in-memory table where every row
//! is a single CKKS ciphertext (fields packed into slots). Built entirely
//! from [`crate`]'s and [`heip_ppml::poly`]'s existing primitives — no new
//! HE capability, just a data-layout convention plus a few operations that
//! are real and correct (aggregation, scoring, distance search) and one
//! that's explicitly approximate (soft filtering, since HE can't produce a
//! plaintext boolean without decrypting).
//!
//! This is deliberately narrow. Arbitrary SQL does not run naturally under
//! HE: no native comparisons, no data-dependent branching, no efficient
//! joins across differently-packed ciphertexts, no `LIKE`/string ops, no
//! indexes (every query touches every row). See [`limitations`] for the
//! full list — it's part of the API, not just documentation, so callers
//! can print it alongside results instead of implying more than is true.

use heip_core::{Ciphertext, Context, Result};
use heip_ppml::poly;

pub struct EncryptedTable {
    pub rows: Vec<Ciphertext>,
    pub num_fields: usize,
}

/// Encrypts each row as one ciphertext (fields packed across slots).
/// Panics if rows have inconsistent field counts — a schema mismatch, not
/// a runtime HE failure, so it's caught before any encryption happens.
pub fn encrypt_table(ctx: &Context, rows: &[Vec<f64>]) -> Result<EncryptedTable> {
    let num_fields = rows.first().map(|r| r.len()).unwrap_or(0);
    for r in rows {
        assert_eq!(
            r.len(),
            num_fields,
            "all rows must have the same number of fields"
        );
    }
    let mut cts = Vec::with_capacity(rows.len());
    for row in rows {
        cts.push(ctx.encrypt_real(row)?);
    }
    Ok(EncryptedTable {
        rows: cts,
        num_fields,
    })
}

/// `sum(rows[i][field])` computed in plaintext, for comparison against
/// [`aggregate_sum_encrypted`].
pub fn aggregate_sum_plaintext(rows: &[Vec<f64>], field: usize) -> f64 {
    rows.iter().map(|r| r[field]).sum()
}

/// Column aggregation is column-major HE work, but this table is row-major
/// (one ciphertext per row) so a query over a single field can't reuse
/// `dot_product`'s SIMD eval-sum directly. Instead it masks each row down
/// to just that field (multiply by a one-hot plaintext vector) and adds
/// the masked rows — `rows.len() - 1` additions plus `rows.len()`
/// multiplications by a plaintext mask, no rotations needed. Result is
/// meaningful only in `field`'s slot.
pub fn aggregate_sum_encrypted(
    ctx: &Context,
    table: &EncryptedTable,
    field: usize,
) -> Result<Ciphertext> {
    assert!(
        field < table.num_fields,
        "field {field} out of range (table has {} fields)",
        table.num_fields
    );
    let mut mask = vec![0.0; table.num_fields];
    mask[field] = 1.0;
    let mut acc: Option<Ciphertext> = None;
    for row_ct in &table.rows {
        let masked = ctx.mul(row_ct, &ctx.encrypt_real(&mask)?)?;
        acc = Some(match acc {
            Some(a) => ctx.add(&a, &masked)?,
            None => masked,
        });
    }
    acc.ok_or_else(|| heip_core::HeipError::InvalidParameter("table has no rows".to_string()))
}

pub fn l2_distance_squared_plaintext(a: &[f64], b: &[f64]) -> f64 {
    crate::l2_distance_squared_plaintext(a, b)
}

/// One `dot_product((row - query), (row - query))` per row: a real
/// encrypted nearest-neighbor search. The server never sees the query or
/// any row in plaintext; the client decrypts the returned distances to
/// find the minimum. Every row is touched — there's no index to prune
/// with, since the server can't tell which rows are "close" without
/// decrypting.
pub fn distance_search_encrypted(
    ctx: &Context,
    table: &EncryptedTable,
    query_ct: &Ciphertext,
) -> Result<Vec<Ciphertext>> {
    table
        .rows
        .iter()
        .map(|row_ct| crate::l2_distance_squared_encrypted(ctx, row_ct, query_ct))
        .collect()
}

pub fn nearest_row_plaintext(rows: &[Vec<f64>], query: &[f64]) -> (usize, f64) {
    rows.iter()
        .enumerate()
        .map(|(i, r)| (i, l2_distance_squared_plaintext(r, query)))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .expect("rows must be non-empty")
}

/// `weighted_sum(row, weights)` per row — a linear scoring function (e.g.
/// a credit score, a relevance score), computed identically to
/// [`crate::weighted_sum_encrypted`] but batched over every row.
pub fn scoring_encrypted(
    ctx: &Context,
    table: &EncryptedTable,
    weights: &[f64],
) -> Result<Vec<Ciphertext>> {
    table
        .rows
        .iter()
        .map(|row_ct| crate::weighted_sum_encrypted(ctx, row_ct, weights))
        .collect()
}

pub fn scoring_plaintext(rows: &[Vec<f64>], weights: &[f64]) -> Vec<f64> {
    rows.iter()
        .map(|r| crate::weighted_sum_plaintext(r, weights))
        .collect()
}

/// Encrypted "row matches" filtering, approximated: HE has no comparison
/// operator, so `score > threshold` can't produce an exact 0/1 without
/// decrypting. Instead this evaluates a steep sigmoid polynomial
/// (`heip_ppml::poly::sigmoid_approx_coeffs`) centered on the threshold —
/// the result is *close to* 0 or 1, not exactly either, and the steeper
/// `steepness`, the sharper (but also the more the sigmoid polynomial's
/// own fit error near its saturated tails shows up). This is a soft mask,
/// not a real filter: the caller still gets one ciphertext per row (no
/// rows are dropped), each holding an approximate 0..1 "match confidence."
/// Costs 5 levels total: 1 for the score's dot product, 1 for the
/// steepness scale, and 3 for the degree-3 polynomial; needs a preset
/// with at least that much depth.
pub fn soft_filter_encrypted(
    ctx: &Context,
    table: &EncryptedTable,
    weights: &[f64],
    threshold: f64,
    steepness: f64,
) -> Result<Vec<Ciphertext>> {
    let threshold_ct = ctx.encrypt_real(&[threshold])?;
    table
        .rows
        .iter()
        .map(|row_ct| {
            let score_ct = crate::weighted_sum_encrypted(ctx, row_ct, weights)?;
            let centered_ct = ctx.sub(&score_ct, &threshold_ct)?;
            let scaled_ct = ctx.mul_scalar_real(&centered_ct, steepness)?;
            poly::evaluate_encrypted(ctx, &scaled_ct, &poly::sigmoid_approx_coeffs())
        })
        .collect()
}

/// Plaintext evaluation of the *same polynomial* the encrypted path
/// evaluates (not the true sigmoid) — the correct reference for checking
/// the HE computation is correct. See [`soft_filter_exact_reference`] for
/// how far that polynomial itself drifts from the true sigmoid.
pub fn soft_filter_plaintext(
    rows: &[Vec<f64>],
    weights: &[f64],
    threshold: f64,
    steepness: f64,
) -> Vec<f64> {
    let coeffs = poly::sigmoid_approx_coeffs();
    rows.iter()
        .map(|r| {
            let score = crate::weighted_sum_plaintext(r, weights);
            let x = steepness * (score - threshold);
            coeffs
                .iter()
                .enumerate()
                .map(|(i, c)| c * x.powi(i as i32))
                .sum()
        })
        .collect()
}

/// The true sigmoid, for measuring how much [`soft_filter_plaintext`]'s
/// polynomial fit drifts from the function it's approximating.
pub fn soft_filter_exact_reference(
    rows: &[Vec<f64>],
    weights: &[f64],
    threshold: f64,
    steepness: f64,
) -> Vec<f64> {
    rows.iter()
        .map(|r| {
            let score = crate::weighted_sum_plaintext(r, weights);
            poly::sigmoid_exact(steepness * (score - threshold))
        })
        .collect()
}

/// The limitations this module deliberately does not paper over. Meant to
/// be printed alongside any encrypted-database demo output.
pub fn limitations() -> Vec<&'static str> {
    vec![
        "no native comparison operator: filtering is a smooth sigmoid approximation, not an exact boolean predicate",
        "no data-dependent branching: every row is always processed, so cost scales with table size regardless of selectivity",
        "no indexes: there's no way to prune rows without decrypting, since the server never has the secret key",
        "no efficient joins across differently-packed tables: this module only supports single-table row-major queries",
        "no string operations (LIKE, string equality, etc.) — only numeric fields",
        "CKKS is approximate: aggregation/scoring/distance results carry the same precision loss as any other CKKS computation",
        "the soft filter's sigmoid polynomial is only a good fit within roughly [-8, 8]; outside that range it diverges instead of saturating, so scores must be scaled to stay in range",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams, Preset};

    fn test_ctx(mult_depth: u32, batch_size: u32) -> Context {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth,
            batch_size,
            ..Preset::DeepCircuit.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();
        ctx
    }

    fn sample_rows() -> Vec<Vec<f64>> {
        vec![
            vec![1.0, 2.0, 3.0],
            vec![4.0, 1.0, 0.0],
            vec![2.0, 2.0, 2.0],
            vec![9.0, 9.0, 9.0],
        ]
    }

    #[test]
    fn aggregate_sum_matches_plaintext() {
        let ctx = test_ctx(2, 4);
        let rows = sample_rows();
        let table = encrypt_table(&ctx, &rows).unwrap();
        for field in 0..table.num_fields {
            let ct = aggregate_sum_encrypted(&ctx, &table, field).unwrap();
            let decoded = ctx.decrypt_real(&ct).unwrap();
            assert!((decoded[field] - aggregate_sum_plaintext(&rows, field)).abs() < 1e-6);
        }
    }

    #[test]
    fn distance_search_matches_plaintext() {
        let ctx = test_ctx(2, 4);
        let rows = sample_rows();
        let table = encrypt_table(&ctx, &rows).unwrap();
        let query = vec![2.0, 2.0, 2.0];
        let query_ct = ctx.encrypt_real(&query).unwrap();
        let distances_ct = distance_search_encrypted(&ctx, &table, &query_ct).unwrap();

        let (expected_idx, expected_dist) = nearest_row_plaintext(&rows, &query);
        let mut best = (0usize, f64::MAX);
        for (i, ct) in distances_ct.iter().enumerate() {
            let d = ctx.decrypt_real(ct).unwrap()[0];
            assert!((d - l2_distance_squared_plaintext(&rows[i], &query)).abs() < 1e-6);
            if d < best.1 {
                best = (i, d);
            }
        }
        assert_eq!(best.0, expected_idx);
        assert!((best.1 - expected_dist).abs() < 1e-6);
    }

    #[test]
    fn scoring_matches_plaintext() {
        let ctx = test_ctx(2, 4);
        let rows = sample_rows();
        let table = encrypt_table(&ctx, &rows).unwrap();
        let weights = vec![0.5, 1.0, -0.5];
        let scores_ct = scoring_encrypted(&ctx, &table, &weights).unwrap();
        let expected = scoring_plaintext(&rows, &weights);
        for (i, ct) in scores_ct.iter().enumerate() {
            let d = ctx.decrypt_real(ct).unwrap()[0];
            assert!((d - expected[i]).abs() < 1e-6);
        }
    }

    #[test]
    fn soft_filter_tracks_plaintext_sigmoid() {
        let ctx = test_ctx(5, 4);
        let rows = sample_rows();
        let table = encrypt_table(&ctx, &rows).unwrap();
        // Scaled down so the score stays within the sigmoid polynomial's
        // fitted domain (roughly [-8, 8]) even for the largest row —
        // outside that range the degree-3 fit diverges rather than
        // saturating like a real sigmoid (see the module docs).
        let weights = vec![0.1, 0.1, 0.1];
        let threshold = 0.6;
        let steepness = 1.0;
        let filtered_ct =
            soft_filter_encrypted(&ctx, &table, &weights, threshold, steepness).unwrap();
        // Correctness: the encrypted result must match the *polynomial's*
        // plaintext evaluation tightly — this checks the HE computation
        // itself, independent of how good the sigmoid fit is.
        let expected = soft_filter_plaintext(&rows, &weights, threshold, steepness);
        for (i, ct) in filtered_ct.iter().enumerate() {
            let d = ctx.decrypt_real(ct).unwrap()[0];
            assert!(
                (d - expected[i]).abs() < 1e-3,
                "row {i}: got {d} expected {}",
                expected[i]
            );
        }
        // Approximation quality: how close the polynomial's plaintext
        // output tracks the true sigmoid it's standing in for.
        let exact = soft_filter_exact_reference(&rows, &weights, threshold, steepness);
        for (i, e) in expected.iter().enumerate() {
            assert!(
                (e - exact[i]).abs() < 0.05,
                "row {i}: polynomial {e} drifted too far from true sigmoid {}",
                exact[i]
            );
        }
        // sum=6 row (2,2,2) sits exactly on the threshold -> ~0.5; sum=27
        // row (9,9,9) is far above -> should saturate near 1.0.
        let at_threshold = ctx.decrypt_real(&filtered_ct[2]).unwrap()[0];
        let above_threshold = ctx.decrypt_real(&filtered_ct[3]).unwrap()[0];
        assert!(
            (at_threshold - 0.5).abs() < 0.1,
            "expected ~0.5 at threshold, got {at_threshold}"
        );
        assert!(
            above_threshold > 0.85,
            "expected well above threshold, got {above_threshold}"
        );
    }
}
