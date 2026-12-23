//! HE Security & Threat Analysis, split into the three things a
//! "security" claim can mean and that get conflated constantly:
//!
//! - **Cryptographic security**: is the underlying lattice problem hard
//!   enough (security bits, parameter validity)?
//! - **Application-level privacy**: even with a cryptographically sound
//!   scheme, does *how HEIP uses it* leak anything (query patterns,
//!   ciphertext shape, repeated-decryption inference)?
//! - **Implementation security**: does HEIP's own demo code (the
//!   `heip-server` network path) introduce weaknesses that have nothing
//!   to do with the cryptography at all?
//!
//! Findings in the second and third categories are facts about this
//! codebase, verified by reading it (grep-able file:line references are in
//! each message) — not a generic checklist copied from elsewhere.

use heip_core::{Context, ContextParams};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    Cryptographic,
    ApplicationPrivacy,
    Implementation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub domain: Domain,
    pub severity: Severity,
    pub message: String,
}

fn f(domain: Domain, severity: Severity, message: &str) -> Finding {
    Finding {
        domain,
        severity,
        message: message.to_string(),
    }
}

/// Runs the three-domain analysis for a concrete parameter set. Actually
/// constructs the context to measure real security bits rather than
/// trusting the caller's claim about what the parameters achieve.
pub fn analyze(params: &ContextParams) -> Vec<Finding> {
    let mut findings = Vec::new();

    for issue in crate::validate::validate(params) {
        let severity = match issue.severity {
            crate::validate::Severity::Error => Severity::Critical,
            crate::validate::Severity::Warning => Severity::Warning,
        };
        findings.push(Finding {
            domain: Domain::Cryptographic,
            severity,
            message: issue.message,
        });
    }

    match Context::new(params.clone()) {
        Ok(ctx) => {
            let est = ctx.estimate();
            if est.security_bits == 0 {
                findings.push(f(
                    Domain::Cryptographic,
                    Severity::Critical,
                    "security level is unknown: the ring_dim override disables OpenFHE's security check",
                ));
            } else if est.security_bits < 128 {
                findings.push(f(
                    Domain::Cryptographic,
                    Severity::Critical,
                    &format!("measured security level is {}-bit, below the commonly accepted 128-bit classical floor", est.security_bits),
                ));
            } else {
                findings.push(f(
                    Domain::Cryptographic,
                    Severity::Info,
                    &format!("measured security level: {}-bit classical (from OpenFHE's own parameter selection for this ring dimension/modulus chain)", est.security_bits),
                ));
            }
        }
        Err(e) => {
            findings.push(f(
                Domain::Cryptographic,
                Severity::Critical,
                &format!("parameters do not construct a valid context: {e}"),
            ));
        }
    }

    findings.push(f(
        Domain::Cryptographic,
        Severity::Warning,
        "CKKS/BFV/BGV here are IND-CPA secure, not IND-CCA: ciphertexts are homomorphically malleable by design and OpenFHE applies no integrity check (no MAC/AEAD) before evaluating on them — a party able to inject or tamper with ciphertexts before evaluation can cause silently wrong results",
    ));
    findings.push(f(
        Domain::Cryptographic,
        Severity::Warning,
        "CKKS's decryption is approximate: repeatedly revealing raw decrypted floating-point outputs to a party who can also submit chosen ciphertexts is a known way to recover the secret key (Li & Micciancio, EUROCRYPT 2021) — never expose decrypted CKKS output to an untrusted, adaptively-querying party",
    ));

    findings.push(f(
        Domain::ApplicationPrivacy,
        Severity::Info,
        "PublicBundle (used by `heip-server`) never contains the secret key — enforced by construction and covered by crates/heip-core/tests/serialization.rs::public_bundle_can_compute_but_never_decrypt",
    ));
    findings.push(f(
        Domain::ApplicationPrivacy,
        Severity::Warning,
        "ciphertext length/vector shape (Ciphertext::len(), row/column counts like heip-algorithms::database's table dimensions) is plaintext metadata, visible to anyone who can see the wire format even though the values stay hidden — shape can itself be sensitive",
    ));
    findings.push(f(
        Domain::ApplicationPrivacy,
        Severity::Warning,
        "a party who observes many decrypted results over time (e.g. repeated heip-algorithms::database distance/scoring queries against the same encrypted table) can statistically infer more about the underlying plaintext than any single query reveals — HEIP does not rate-limit, aggregate, or add noise to query results",
    ));

    findings.push(f(
        Domain::Implementation,
        Severity::Warning,
        "heip-server (crates/heip-server/src/main.rs) listens on loopback without authentication by default, so any local process can use it; other addresses require HEIP_SERVER_TOKEN, which is sent over plain HTTP — put TLS in front of it on an untrusted network",
    ));
    findings.push(f(
        Domain::Implementation,
        Severity::Info,
        "heip-server limits the size of each request but not how many are sent — a client that is allowed in can still keep it busy; this is a resource-exhaustion (DoS) surface, not a confidentiality one, since the server still never has the secret key",
    ));
    findings.push(f(
        Domain::Implementation,
        Severity::Info,
        "for measured (not just asserted) timing-variance data illustrating why constant-time engineering matters for an HE service, see crates/heip-analysis/src/side_channel.rs",
    ));

    findings
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Warning => "warn",
        Severity::Critical => "CRIT",
    }
}

fn domain_label(d: Domain) -> &'static str {
    match d {
        Domain::Cryptographic => "Cryptographic security",
        Domain::ApplicationPrivacy => "Application-level privacy",
        Domain::Implementation => "Implementation security",
    }
}

pub fn render_text(findings: &[Finding]) -> String {
    let mut out = String::new();
    for domain in [
        Domain::Cryptographic,
        Domain::ApplicationPrivacy,
        Domain::Implementation,
    ] {
        out.push_str(&format!(
            "\n{}\n{}\n",
            domain_label(domain),
            "-".repeat(domain_label(domain).len())
        ));
        for finding in findings.iter().filter(|f| f.domain == domain) {
            out.push_str(&format!(
                "  [{}] {}\n",
                severity_label(finding.severity),
                finding.message
            ));
        }
    }
    let critical = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let warning = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    out.push_str(&format!(
        "\n{critical} critical, {warning} warning finding(s)\n"
    ));
    out
}
