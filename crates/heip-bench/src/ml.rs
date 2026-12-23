use std::time::Instant;

use heip_core::{CkksParams, Context, ContextParams, Preset, Result};
use heip_ppml::{Activation, DenseLayer, LinearRegression, LogisticRegression, NeuralNet};
use serde::{Deserialize, Serialize};
use sysinfo::System;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlComparison {
    pub model: String,
    pub num_samples: usize,
    pub accuracy_plaintext: f64,
    pub accuracy_encrypted: f64,
    pub latency_plaintext_ns: u64,
    pub latency_encrypted_ns: u64,
    pub memory_plaintext_bytes: u64,
    pub memory_encrypted_bytes: u64,
    pub ciphertext_size_bytes: usize,
    pub precision_loss: f64,
}

/// splitmix64: a small, dependency-free deterministic hash so the same
/// `seed` always reproduces the same synthetic dataset (the basis of
/// deterministic replay — see `heip-experiment`'s `Dataset::seed`), while
/// different seeds give genuinely different data.
fn seeded_unit(seed: u64, index: u64) -> f64 {
    let mut z = seed.wrapping_add(index.wrapping_mul(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^= z >> 31;
    (z as f64 / u64::MAX as f64) * 2.0 - 1.0
}

fn synth_feature(seed: u64, sample: usize, feature: usize) -> f64 {
    seeded_unit(seed, (sample * 1000 + feature) as u64) * 0.5
}

fn synth_noise(seed: u64, sample: usize) -> f64 {
    seeded_unit(seed.wrapping_add(0xA5A5_A5A5), sample as u64) * 0.05
}

fn r_squared(y_true: &[f64], y_pred: &[f64]) -> f64 {
    let mean: f64 = y_true.iter().sum::<f64>() / y_true.len() as f64;
    let ss_tot: f64 = y_true.iter().map(|y| (y - mean).powi(2)).sum();
    let ss_res: f64 = y_true
        .iter()
        .zip(y_pred)
        .map(|(y, p)| (y - p).powi(2))
        .sum();
    if ss_tot == 0.0 {
        1.0
    } else {
        1.0 - ss_res / ss_tot
    }
}

/// `preset.ckks()` alone doesn't guarantee enough multiplicative depth for
/// every model's circuit (e.g. `Balanced`'s depth 3 covers linear
/// regression's single dot-product but not logistic regression's dot
/// product + degree-3 sigmoid polynomial) — bump the preset's depth up to
/// `min_depth` when it falls short, rather than let a shallow preset fail
/// deep in `EvalMult`.
fn ckks_params_at_least(preset: Preset, min_depth: u32) -> CkksParams {
    let mut params = preset.ckks();
    params.mult_depth = params.mult_depth.max(min_depth);
    params
}

fn process_memory() -> u64 {
    let mut sys = System::new();
    let pid = sysinfo::get_current_pid().expect("current pid must be resolvable");
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
    sys.process(pid).map(|p| p.memory()).unwrap_or(0)
}

fn linear_model(num_features: usize) -> LinearRegression {
    let weights: Vec<f64> = (0..num_features).map(|i| 0.3 + 0.1 * i as f64).collect();
    LinearRegression::new(weights, 0.1)
}

fn logistic_model(num_features: usize) -> LogisticRegression {
    let weights: Vec<f64> = (0..num_features).map(|i| 0.4 - 0.15 * i as f64).collect();
    LogisticRegression::new(weights, 0.05)
}

fn nn_model(num_features: usize, hidden_size: usize) -> NeuralNet {
    let hidden_weights: Vec<Vec<f64>> = (0..hidden_size)
        .map(|h| {
            (0..num_features)
                .map(|i| 0.2 * ((h + i + 1) as f64) * if (h + i) % 2 == 0 { 1.0 } else { -1.0 })
                .collect()
        })
        .collect();
    let hidden_biases: Vec<f64> = (0..hidden_size).map(|h| 0.05 * (h as f64)).collect();
    let hidden = DenseLayer::new(hidden_weights, hidden_biases, Activation::Sigmoid);

    let output_weights = vec![(0..hidden_size).map(|h| 0.5 - 0.1 * h as f64).collect()];
    let output = DenseLayer::new(output_weights, vec![0.1], Activation::Linear);

    NeuralNet::new(vec![hidden, output])
}

pub fn compare_linear_regression(
    preset: Preset,
    num_features: usize,
    num_samples: usize,
    seed: u64,
) -> Result<MlComparison> {
    if num_samples == 0 {
        return Err(heip_core::HeipError::InvalidParameter(
            "num_samples must be at least 1".to_string(),
        ));
    }
    let model = linear_model(num_features);
    let mut ctx = Context::new(ContextParams::Ckks(ckks_params_at_least(preset, 1)))?;
    ctx.key_gen()?;

    let mut plaintext_preds = Vec::with_capacity(num_samples);
    let mut encrypted_preds = Vec::with_capacity(num_samples);
    let mut true_labels = Vec::with_capacity(num_samples);
    let mut ct_size = 0usize;

    let start_plain = Instant::now();
    for s in 0..num_samples {
        let x: Vec<f64> = (0..num_features)
            .map(|f| synth_feature(seed, s, f))
            .collect();
        let pred = model.predict_plaintext(&x);
        true_labels.push(pred + synth_noise(seed, s));
        plaintext_preds.push(pred);
    }
    let plaintext_total = start_plain.elapsed();
    let mem_after_plain = process_memory();

    let start_enc = Instant::now();
    for s in 0..num_samples {
        let x: Vec<f64> = (0..num_features)
            .map(|f| synth_feature(seed, s, f))
            .collect();
        let x_ct = ctx.encrypt_real(&x)?;
        ct_size = x_ct.serialized_size()?;
        let result_ct = model.predict_encrypted(&ctx, &x_ct)?;
        let decoded = ctx.decrypt_real(&result_ct)?;
        encrypted_preds.push(decoded[0]);
    }
    let encrypted_total = start_enc.elapsed();
    let mem_after_enc = process_memory();

    let precision_loss = plaintext_preds
        .iter()
        .zip(&encrypted_preds)
        .map(|(p, e)| (p - e).abs())
        .sum::<f64>()
        / num_samples as f64;

    Ok(MlComparison {
        model: "linear_regression".to_string(),
        num_samples,
        accuracy_plaintext: r_squared(&true_labels, &plaintext_preds),
        accuracy_encrypted: r_squared(&true_labels, &encrypted_preds),
        latency_plaintext_ns: (plaintext_total / num_samples as u32).as_nanos() as u64,
        latency_encrypted_ns: (encrypted_total / num_samples as u32).as_nanos() as u64,
        memory_plaintext_bytes: mem_after_plain,
        memory_encrypted_bytes: mem_after_enc,
        ciphertext_size_bytes: ct_size,
        precision_loss,
    })
}

pub fn compare_logistic_regression(
    preset: Preset,
    num_features: usize,
    num_samples: usize,
    seed: u64,
) -> Result<MlComparison> {
    if num_samples == 0 {
        return Err(heip_core::HeipError::InvalidParameter(
            "num_samples must be at least 1".to_string(),
        ));
    }
    let model = logistic_model(num_features);
    let mut ctx = Context::new(ContextParams::Ckks(ckks_params_at_least(preset, 4)))?;
    ctx.key_gen()?;

    let mut plaintext_preds = Vec::with_capacity(num_samples);
    let mut encrypted_preds = Vec::with_capacity(num_samples);
    let mut true_labels = Vec::with_capacity(num_samples);
    let mut ct_size = 0usize;

    let start_plain = Instant::now();
    for s in 0..num_samples {
        let x: Vec<f64> = (0..num_features)
            .map(|f| synth_feature(seed, s, f))
            .collect();
        let pred = model.predict_plaintext(&x);
        true_labels.push((pred + synth_noise(seed, s)).clamp(0.0, 1.0));
        plaintext_preds.push(pred);
    }
    let plaintext_total = start_plain.elapsed();
    let mem_after_plain = process_memory();

    let start_enc = Instant::now();
    for s in 0..num_samples {
        let x: Vec<f64> = (0..num_features)
            .map(|f| synth_feature(seed, s, f))
            .collect();
        let x_ct = ctx.encrypt_real(&x)?;
        ct_size = x_ct.serialized_size()?;
        let result_ct = model.predict_encrypted(&ctx, &x_ct)?;
        let decoded = ctx.decrypt_real(&result_ct)?;
        encrypted_preds.push(decoded[0]);
    }
    let encrypted_total = start_enc.elapsed();
    let mem_after_enc = process_memory();

    let precision_loss = plaintext_preds
        .iter()
        .zip(&encrypted_preds)
        .map(|(p, e)| (p - e).abs())
        .sum::<f64>()
        / num_samples as f64;

    Ok(MlComparison {
        model: "logistic_regression".to_string(),
        num_samples,
        accuracy_plaintext: r_squared(&true_labels, &plaintext_preds),
        accuracy_encrypted: r_squared(&true_labels, &encrypted_preds),
        latency_plaintext_ns: (plaintext_total / num_samples as u32).as_nanos() as u64,
        latency_encrypted_ns: (encrypted_total / num_samples as u32).as_nanos() as u64,
        memory_plaintext_bytes: mem_after_plain,
        memory_encrypted_bytes: mem_after_enc,
        ciphertext_size_bytes: ct_size,
        precision_loss,
    })
}

pub fn compare_neural_net(
    preset: Preset,
    num_features: usize,
    hidden_size: usize,
    num_samples: usize,
    seed: u64,
) -> Result<MlComparison> {
    if num_samples == 0 {
        return Err(heip_core::HeipError::InvalidParameter(
            "num_samples must be at least 1".to_string(),
        ));
    }
    let net = nn_model(num_features, hidden_size);
    let mut ctx = Context::new(ContextParams::Ckks(ckks_params_at_least(preset, 5)))?;
    ctx.key_gen()?;

    let mut plaintext_preds = Vec::with_capacity(num_samples);
    let mut encrypted_preds = Vec::with_capacity(num_samples);
    let mut true_labels = Vec::with_capacity(num_samples);
    let mut ct_size = 0usize;

    let start_plain = Instant::now();
    for s in 0..num_samples {
        let x: Vec<f64> = (0..num_features)
            .map(|f| synth_feature(seed, s, f))
            .collect();
        let pred = net.predict_plaintext(&x)[0];
        true_labels.push(pred + synth_noise(seed, s));
        plaintext_preds.push(pred);
    }
    let plaintext_total = start_plain.elapsed();
    let mem_after_plain = process_memory();

    let start_enc = Instant::now();
    for s in 0..num_samples {
        let x: Vec<f64> = (0..num_features)
            .map(|f| synth_feature(seed, s, f))
            .collect();
        let x_ct = ctx.encrypt_real(&x)?;
        ct_size = x_ct.serialized_size()?;
        let result_cts = net.predict_encrypted(&ctx, &x_ct)?;
        let decoded = ctx.decrypt_real(&result_cts[0])?;
        encrypted_preds.push(decoded[0]);
    }
    let encrypted_total = start_enc.elapsed();
    let mem_after_enc = process_memory();

    let precision_loss = plaintext_preds
        .iter()
        .zip(&encrypted_preds)
        .map(|(p, e)| (p - e).abs())
        .sum::<f64>()
        / num_samples as f64;

    Ok(MlComparison {
        model: "neural_net".to_string(),
        num_samples,
        accuracy_plaintext: r_squared(&true_labels, &plaintext_preds),
        accuracy_encrypted: r_squared(&true_labels, &encrypted_preds),
        latency_plaintext_ns: (plaintext_total / num_samples as u32).as_nanos() as u64,
        latency_encrypted_ns: (encrypted_total / num_samples as u32).as_nanos() as u64,
        memory_plaintext_bytes: mem_after_plain,
        memory_encrypted_bytes: mem_after_enc,
        ciphertext_size_bytes: ct_size,
        precision_loss,
    })
}

pub fn render_table(cmp: &MlComparison) -> String {
    format!(
        "\n=== {} ({} samples) ===\n\
         Metric            Plaintext        Encrypted\n\
         Accuracy (R²)     {:<16.4} {:<16.4}\n\
         Latency/sample    {:<16} {:<16}\n\
         Memory (RSS)      {:<16} {:<16}\n\
         Ciphertext Size   {:<16} {:<16}\n\
         Precision Loss    {:<16} {:.3e}\n",
        cmp.model,
        cmp.num_samples,
        cmp.accuracy_plaintext,
        cmp.accuracy_encrypted,
        fmt_ns(cmp.latency_plaintext_ns),
        fmt_ns(cmp.latency_encrypted_ns),
        fmt_bytes(cmp.memory_plaintext_bytes),
        fmt_bytes(cmp.memory_encrypted_bytes),
        "—",
        fmt_bytes(cmp.ciphertext_size_bytes as u64),
        "—",
        cmp.precision_loss,
    )
}

fn fmt_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{:.1}us", ns as f64 / 1_000.0)
    } else {
        format!("{:.1}ms", ns as f64 / 1_000_000.0)
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}
