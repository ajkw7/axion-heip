use std::time::{Instant, SystemTime, UNIX_EPOCH};

use heip_core::{Ciphertext, Context, Result};
use sysinfo::{Pid, System};

use crate::trace::{Step, Trace};

/// Heuristic bits of CKKS precision lost per multiplicative level (rescale
/// rounding + relinearization noise growth). Not derived from OpenFHE's own
/// noise estimation internals (not exposed over the FFI boundary) — a
/// rough, consistently-applied approximation for relative comparison
/// across steps, not an exact bound.
const NOISE_BITS_PER_LEVEL: f64 = 3.0;

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// Wraps a `Context`, recording a [`Step`] for every homomorphic operation
/// run through it: ciphertext level, remaining depth, estimated CKKS
/// precision/noise, ciphertext size, process memory, and wall-clock time.
pub struct Tracer {
    ctx: Context,
    scale_mod_size: u32,
    steps: Vec<Step>,
    rotation_count: u32,
    multiplication_count: u32,
    bootstrap_count: u32,
    baseline_memory_bytes: u64,
    sys: System,
    pid: Pid,
}

impl Tracer {
    pub fn new(ctx: Context, scale_mod_size: u32) -> Self {
        let mut sys = System::new();
        let pid = sysinfo::get_current_pid().expect("current pid must be resolvable");
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
        let baseline_memory_bytes = sys.process(pid).map(|p| p.memory()).unwrap_or(0);
        Self {
            ctx,
            scale_mod_size,
            steps: Vec::new(),
            rotation_count: 0,
            multiplication_count: 0,
            bootstrap_count: 0,
            baseline_memory_bytes,
            sys,
            pid,
        }
    }

    pub fn context(&self) -> &Context {
        &self.ctx
    }

    pub fn context_mut(&mut self) -> &mut Context {
        &mut self.ctx
    }

    pub fn trace(&self) -> Trace {
        Trace {
            steps: self.steps.clone(),
            rotation_count: self.rotation_count,
            multiplication_count: self.multiplication_count,
            bootstrap_count: self.bootstrap_count,
            baseline_memory_bytes: self.baseline_memory_bytes,
        }
    }

    pub fn into_context(self) -> Context {
        self.ctx
    }

    pub fn encrypt_real(&mut self, values: &[f64]) -> Result<Ciphertext> {
        let start = Instant::now();
        let ct = self.ctx.encrypt_real(values)?;
        self.push_step("encrypt", 0, ct.level(), &ct, start);
        Ok(ct)
    }

    pub fn encrypt_int(&mut self, values: &[i64]) -> Result<Ciphertext> {
        let start = Instant::now();
        let ct = self.ctx.encrypt_int(values)?;
        self.push_step("encrypt", 0, ct.level(), &ct, start);
        Ok(ct)
    }

    pub fn decrypt_real(&mut self, ct: &Ciphertext) -> Result<Vec<f64>> {
        let start = Instant::now();
        let values = self.ctx.decrypt_real(ct)?;
        self.push_step("decrypt", ct.level(), ct.level(), ct, start);
        Ok(values)
    }

    pub fn decrypt_int(&mut self, ct: &Ciphertext) -> Result<Vec<i64>> {
        let start = Instant::now();
        let values = self.ctx.decrypt_int(ct)?;
        self.push_step("decrypt", ct.level(), ct.level(), ct, start);
        Ok(values)
    }

    pub fn add(&mut self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        let level_before = a.level().max(b.level());
        let start = Instant::now();
        let r = self.ctx.add(a, b)?;
        self.push_step("add", level_before, r.level(), &r, start);
        Ok(r)
    }

    pub fn sub(&mut self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        let level_before = a.level().max(b.level());
        let start = Instant::now();
        let r = self.ctx.sub(a, b)?;
        self.push_step("sub", level_before, r.level(), &r, start);
        Ok(r)
    }

    pub fn mul(&mut self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        let level_before = a.level().max(b.level());
        let start = Instant::now();
        let r = self.ctx.mul(a, b)?;
        self.multiplication_count += 1;
        self.push_step("mul", level_before, r.level(), &r, start);
        Ok(r)
    }

    pub fn mul_scalar_real(&mut self, a: &Ciphertext, scalar: f64) -> Result<Ciphertext> {
        let level_before = a.level();
        let start = Instant::now();
        let r = self.ctx.mul_scalar_real(a, scalar)?;
        self.multiplication_count += 1;
        self.push_step("mul_scalar", level_before, r.level(), &r, start);
        Ok(r)
    }

    /// OpenFHE's `EvalRotate` internally does one automorphism, not a
    /// chain of rotations, so this counts as exactly one rotation.
    pub fn rotate(&mut self, a: &Ciphertext, index: i32) -> Result<Ciphertext> {
        let level_before = a.level();
        let start = Instant::now();
        let r = self.ctx.rotate(a, index)?;
        self.rotation_count += 1;
        self.push_step(
            format!("rotate({index})"),
            level_before,
            r.level(),
            &r,
            start,
        );
        Ok(r)
    }

    /// `EvalInnerProduct` does a multiply plus a log-depth rotate-and-sum
    /// internally; OpenFHE doesn't expose that internal rotation count, so
    /// only the multiplication is counted here.
    pub fn dot_product(&mut self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        let level_before = a.level().max(b.level());
        let start = Instant::now();
        let r = self.ctx.dot_product(a, b)?;
        self.multiplication_count += 1;
        self.push_step("dot_product", level_before, r.level(), &r, start);
        Ok(r)
    }

    pub fn bootstrap(&mut self, ct: &Ciphertext) -> Result<Ciphertext> {
        let level_before = ct.level();
        let start = Instant::now();
        let r = self.ctx.bootstrap(ct)?;
        self.bootstrap_count += 1;
        self.push_step("bootstrap", level_before, r.level(), &r, start);
        Ok(r)
    }

    fn push_step(
        &mut self,
        op: impl Into<String>,
        level_before: u32,
        level_after: u32,
        ct: &Ciphertext,
        start: Instant,
    ) {
        let duration = start.elapsed();
        self.sys
            .refresh_processes(sysinfo::ProcessesToUpdate::Some(&[self.pid]));
        let memory_rss_bytes = self.sys.process(self.pid).map(|p| p.memory()).unwrap_or(0);
        let mult_depth = self.ctx.mult_depth();

        self.steps.push(Step {
            op: op.into(),
            level_before,
            level_after,
            mult_depth,
            remaining_depth: mult_depth.saturating_sub(level_after),
            estimated_precision_bits: (self.scale_mod_size as f64
                - level_after as f64 * NOISE_BITS_PER_LEVEL)
                .max(0.0),
            estimated_noise_bits: level_after as f64 * NOISE_BITS_PER_LEVEL,
            ciphertext_size_bytes: ct.serialized_size().unwrap_or(0),
            memory_rss_bytes,
            duration_ns: duration.as_nanos() as u64,
            timestamp_ms: now_unix_ms(),
        });
    }
}
