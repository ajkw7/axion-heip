use heip_core::ContextParams;

/// Trial division — plenty fast for the plaintext modulus sizes BFV/BGV
/// actually use (well under 2^40, so at most ~2^20 iterations).
fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n.is_multiple_of(2) {
        return n == 2;
    }
    let mut i = 3u64;
    while i.saturating_mul(i) <= n {
        if n.is_multiple_of(i) {
            return false;
        }
        i += 2;
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone)]
pub struct Issue {
    pub severity: Severity,
    pub message: String,
}

/// Pre-flight checks on a `ContextParams` — catches the mistakes that
/// would otherwise surface as a cryptic OpenFHE exception deep inside
/// `GenCryptoContext`, or (worse) construct successfully but with a
/// nonsensical/insecure configuration. Doesn't replace actually building
/// the context (see `recommend`, which does) — this is for checking a
/// user-supplied parameter set *before* paying that cost.
pub fn validate(params: &ContextParams) -> Vec<Issue> {
    let mut issues = Vec::new();
    let err = |msg: String| Issue {
        severity: Severity::Error,
        message: msg,
    };
    let warn = |msg: String| Issue {
        severity: Severity::Warning,
        message: msg,
    };

    match params {
        ContextParams::Ckks(p) => {
            if p.mult_depth == 0 {
                issues.push(err(
                    "mult_depth is 0 — no multiplication (or dot_product/matvec) will be possible"
                        .to_string(),
                ));
            }
            if !p.batch_size.is_power_of_two() || p.batch_size < 2 {
                issues.push(err(format!("batch_size {} must be a power of two, at least 2 (CKKS packs into power-of-two slot counts)", p.batch_size)));
            }
            if !(20..=60).contains(&p.scale_mod_size) {
                issues.push(warn(format!(
                    "scale_mod_size {} is outside the typical 20-60 bit range — very low loses precision fast, very high leaves little room for RNS limbs",
                    p.scale_mod_size
                )));
            }
            if p.ring_dim != 0 {
                if !p.ring_dim.is_power_of_two() {
                    issues.push(err(format!(
                        "ring_dim {} must be a power of two",
                        p.ring_dim
                    )));
                } else if p.ring_dim / 2 < p.batch_size {
                    issues.push(err(format!(
                        "ring_dim {} only supports batch_size up to {}, but batch_size is {}",
                        p.ring_dim,
                        p.ring_dim / 2,
                        p.batch_size
                    )));
                }
                issues.push(warn("ring_dim is overridden explicitly, which also sets security to HEStd_NotSet — not a production security level".to_string()));
            }
            if p.mult_depth > 20 {
                issues.push(warn(format!("mult_depth {} is unusually deep — ring dimension (and so runtime/memory) grows substantially with depth", p.mult_depth)));
            }
        }
        ContextParams::Bfv(p) | ContextParams::Bgv(p) => {
            if p.mult_depth == 0 {
                issues.push(err(
                    "mult_depth is 0 — no multiplication will be possible".to_string()
                ));
            }
            if p.plaintext_modulus < 2 {
                issues.push(err(format!(
                    "plaintext_modulus {} must be at least 2",
                    p.plaintext_modulus
                )));
            } else if !is_prime(p.plaintext_modulus) {
                // Verified, not theoretical: a non-prime plaintext_modulus
                // (1048576) reached OpenFHE's own parameter generation and
                // aborted the whole process — the exception was thrown from
                // inside what looks like an OpenMP-parallelized region,
                // which cxx's usual exception-to-Result translation cannot
                // catch (exceptions escaping a parallel region call
                // std::terminate, not something any try/catch at the FFI
                // boundary can intercept). Error, not Warning: this isn't
                // "works but imprecise", it's "may crash the process."
                issues.push(err(format!(
                    "plaintext_modulus {} is not prime — BFV/BGV need a prime plaintext modulus, and passing a non-prime value has been observed to abort the whole process rather than return a clean error (thrown from inside OpenFHE's parameter generation, past where the FFI boundary can catch it)",
                    p.plaintext_modulus
                )));
            }
            if p.ring_dim != 0 {
                if !p.ring_dim.is_power_of_two() {
                    issues.push(err(format!(
                        "ring_dim {} must be a power of two",
                        p.ring_dim
                    )));
                }
                issues.push(warn("ring_dim is overridden explicitly, which also sets security to HEStd_NotSet — not a production security level".to_string()));
            }
        }
    }

    issues
}

pub fn is_valid(params: &ContextParams) -> bool {
    validate(params)
        .iter()
        .all(|i| i.severity != Severity::Error)
}

pub fn render_text(issues: &[Issue]) -> String {
    if issues.is_empty() {
        return "no issues found".to_string();
    }
    let mut out = String::new();
    for issue in issues {
        let tag = match issue.severity {
            Severity::Error => "ERROR",
            Severity::Warning => "WARNING",
        };
        out.push_str(&format!("[{tag}] {}\n", issue.message));
    }
    out
}
