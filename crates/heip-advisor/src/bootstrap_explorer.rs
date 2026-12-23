//! Bootstrapping parameter explorer: varies
//! `levels_available_after_bootstrap` (how much usable depth a single
//! bootstrap buys you) within the same known-safe recipe `heip
//! bootstrap-lab` uses (`level_budget=[1,1]`, small fixed ring dimension)
//! — arbitrary bootstrap parameter combinations are known to segfault deep
//! inside OpenFHE's rotation-index tables (hit and fixed earlier in this
//! project), so this deliberately only varies the one axis known to be
//! safe to vary, rather than opening up the full parameter space.

use std::time::Instant;

use heip_core::{Context, SecurityLevel};

#[derive(Debug, Clone)]
pub struct BootstrapExplorerPoint {
    pub levels_available_after_bootstrap: u32,
    pub total_mult_depth: u32,
    pub ring_dimension: u32,
    pub keygen_ns: u64,
    pub failed: Option<String>,
}

pub fn explore(levels_options: &[u32]) -> Vec<BootstrapExplorerPoint> {
    levels_options
        .iter()
        .map(|&levels| {
            let build =
                Context::new_ckks_bootstrap(levels, [1, 1], SecurityLevel::Classic128, 1 << 12);
            match build {
                Ok(mut ctx) => {
                    let t = Instant::now();
                    match ctx.key_gen() {
                        Ok(()) => BootstrapExplorerPoint {
                            levels_available_after_bootstrap: levels,
                            total_mult_depth: ctx.mult_depth(),
                            ring_dimension: ctx.estimate().ring_dimension,
                            keygen_ns: t.elapsed().as_nanos() as u64,
                            failed: None,
                        },
                        Err(e) => BootstrapExplorerPoint {
                            levels_available_after_bootstrap: levels,
                            total_mult_depth: 0,
                            ring_dimension: 0,
                            keygen_ns: 0,
                            failed: Some(e.to_string()),
                        },
                    }
                }
                Err(e) => BootstrapExplorerPoint {
                    levels_available_after_bootstrap: levels,
                    total_mult_depth: 0,
                    ring_dimension: 0,
                    keygen_ns: 0,
                    failed: Some(e.to_string()),
                },
            }
        })
        .collect()
}

pub fn render_text(points: &[BootstrapExplorerPoint]) -> String {
    let mut out = String::from("bootstrapping parameter explorer (levels_available_after_bootstrap swept, level_budget=[1,1] fixed):\n");
    out.push_str(&format!(
        "{:<28} {:<12} {:<12} {}\n",
        "levels_after_bootstrap", "total_depth", "ring_dim", "keygen_us / error"
    ));
    for p in points {
        match &p.failed {
            Some(e) => out.push_str(&format!(
                "{:<28} FAILED: {e}\n",
                p.levels_available_after_bootstrap
            )),
            None => out.push_str(&format!(
                "{:<28} {:<12} {:<12} {:.1}\n",
                p.levels_available_after_bootstrap,
                p.total_mult_depth,
                p.ring_dimension,
                p.keygen_ns as f64 / 1000.0
            )),
        }
    }
    out
}
