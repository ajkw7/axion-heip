use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use heip_core::{CkksParams, Context, ContextParams, Preset, Result, SchemeKind};
use sysinfo::System;

use crate::model::Sample;

pub(crate) fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// Runs `f` `iterations` times, returning total elapsed time and the last result.
fn time_n<T>(iterations: u32, mut f: impl FnMut() -> Result<T>) -> Result<(Duration, T)> {
    let start = Instant::now();
    let mut last = None;
    for _ in 0..iterations {
        last = Some(f()?);
    }
    Ok((start.elapsed(), last.expect("iterations > 0")))
}

fn mean_ns(total: Duration, iterations: u32) -> u64 {
    (total / iterations).as_nanos() as u64
}

/// One scheme/preset/vector-length benchmark point. `iterations` controls
/// how many times each timed operation (encrypt, decrypt, add, mul,
/// rotate, dot_product) is repeated to get a stable mean.
///
/// For CKKS, `vector_len` is rounded up to the next power of two and used
/// as both the packed slot count and the batch size (required so
/// `Context::rotate` wraps around exactly `vector_len`, matching how
/// `Context::matvec` needs it — see that method's docs). For BFV/BGV,
/// `vector_len` is used as-is.
pub fn run_sample(
    scheme: SchemeKind,
    preset: Preset,
    vector_len: usize,
    iterations: u32,
) -> Result<Sample> {
    if iterations == 0 {
        return Err(heip_core::HeipError::InvalidParameter(
            "iterations must be at least 1".to_string(),
        ));
    }
    let mut sys = System::new();
    let pid = sysinfo::get_current_pid().expect("current pid must be resolvable");
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
    let mem_before = sys.process(pid).map(|p| p.memory()).unwrap_or(0);

    let (mut ctx, len) = build_context(scheme, preset, vector_len)?;
    ctx.key_gen()?;
    ctx.gen_rotation_keys(&[1])?;

    let est = ctx.estimate();

    let (encrypt_total, ct_a) = match scheme {
        SchemeKind::Ckks => {
            let values = sample_reals(len);
            time_n(iterations, || ctx.encrypt_real(&values))?
        }
        SchemeKind::Bfv | SchemeKind::Bgv => {
            let values = sample_ints(len);
            time_n(iterations, || ctx.encrypt_int(&values))?
        }
    };
    let ct_b = match scheme {
        SchemeKind::Ckks => ctx.encrypt_real(&sample_reals(len))?,
        SchemeKind::Bfv | SchemeKind::Bgv => ctx.encrypt_int(&sample_ints(len))?,
    };

    let ciphertext_size_bytes = ct_a.serialized_size()?;

    let (decrypt_total, _) = match scheme {
        SchemeKind::Ckks => time_n(iterations, || ctx.decrypt_real(&ct_a))?,
        SchemeKind::Bfv | SchemeKind::Bgv => {
            let (d, v) = time_n(iterations, || ctx.decrypt_int(&ct_a))?;
            (d, v.into_iter().map(|x| x as f64).collect::<Vec<_>>())
        }
    };

    let (add_total, _) = time_n(iterations, || ctx.add(&ct_a, &ct_b))?;
    let (mul_total, _) = time_n(iterations, || ctx.mul(&ct_a, &ct_b))?;
    let (rotate_total, _) = time_n(iterations, || ctx.rotate(&ct_a, 1))?;
    let (dot_total, _) = time_n(iterations, || ctx.dot_product(&ct_a, &ct_b))?;

    let total_ops = iterations as f64 * 6.0;
    let total_time =
        (encrypt_total + decrypt_total + add_total + mul_total + rotate_total + dot_total)
            .as_secs_f64();
    let throughput_ops_per_sec = if total_time > 0.0 {
        total_ops / total_time
    } else {
        0.0
    };

    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
    let mem_after = sys.process(pid).map(|p| p.memory()).unwrap_or(0);
    let cpu_percent = sys.process(pid).map(|p| p.cpu_usage()).unwrap_or(0.0);

    Ok(Sample {
        scheme: scheme_name(scheme).to_string(),
        preset: preset_name(preset).to_string(),
        vector_len: len,
        mult_depth: est.mult_depth,
        ring_dimension: est.ring_dimension,
        security_bits: est.security_bits,
        iterations,
        encrypt_time_ns: mean_ns(encrypt_total, iterations),
        decrypt_time_ns: mean_ns(decrypt_total, iterations),
        add_time_ns: mean_ns(add_total, iterations),
        mul_time_ns: mean_ns(mul_total, iterations),
        rotate_time_ns: mean_ns(rotate_total, iterations),
        dot_product_time_ns: mean_ns(dot_total, iterations),
        throughput_ops_per_sec,
        ciphertext_size_bytes,
        memory_rss_bytes: mem_after,
        memory_delta_bytes: mem_after as i64 - mem_before as i64,
        cpu_percent,
        timestamp_ms: now_unix_ms(),
    })
}

/// Runs [`run_sample`] once per entry in `vector_lens`, producing the
/// scaling curve: metric-vs-vector-length data for a fixed scheme/preset.
pub fn run_scaling_suite(
    scheme: SchemeKind,
    preset: Preset,
    vector_lens: &[usize],
    iterations: u32,
) -> Result<Vec<Sample>> {
    vector_lens
        .iter()
        .map(|&len| run_sample(scheme, preset, len, iterations))
        .collect()
}

pub(crate) fn build_context(
    scheme: SchemeKind,
    preset: Preset,
    vector_len: usize,
) -> Result<(Context, usize)> {
    match scheme {
        SchemeKind::Ckks => {
            let slots = vector_len.max(2).next_power_of_two();
            let params = CkksParams {
                batch_size: slots as u32,
                ..preset.ckks()
            };
            Ok((Context::new(ContextParams::Ckks(params))?, slots))
        }
        SchemeKind::Bfv => Ok((
            Context::new(ContextParams::Bfv(preset.int_scheme()))?,
            vector_len.max(1),
        )),
        SchemeKind::Bgv => Ok((
            Context::new(ContextParams::Bgv(preset.int_scheme()))?,
            vector_len.max(1),
        )),
    }
}

fn sample_reals(len: usize) -> Vec<f64> {
    (0..len).map(|i| (i as f64 + 1.0) * 0.1).collect()
}

fn sample_ints(len: usize) -> Vec<i64> {
    (0..len).map(|i| i as i64 + 1).collect()
}

fn scheme_name(scheme: SchemeKind) -> &'static str {
    match scheme {
        SchemeKind::Ckks => "ckks",
        SchemeKind::Bfv => "bfv",
        SchemeKind::Bgv => "bgv",
    }
}

fn preset_name(preset: Preset) -> &'static str {
    match preset {
        Preset::FastDemo => "fast-demo",
        Preset::Balanced => "balanced",
        Preset::DeepCircuit => "deep-circuit",
        Preset::HighSecurity => "high-security",
    }
}
