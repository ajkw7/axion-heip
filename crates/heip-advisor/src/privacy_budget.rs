//! Privacy budget / leakage visualization: explicitly separates what HE
//! actually protects from what remains observable to a network-adjacent
//! or server-side party — the two-column breakdown requested, factual
//! rather than aspirational (every "potentially observable" item here is
//! something this codebase's own `serve`/`connect`/`heip-server` genuinely
//! exposes, cross-referenced against `heip_security_lab` where the same
//! fact is established in more depth).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Protected,
    PotentiallyObservable,
}

#[derive(Debug, Clone)]
pub struct PrivacyItem {
    pub category: Category,
    pub item: &'static str,
    pub note: &'static str,
}

pub fn analyze() -> Vec<PrivacyItem> {
    vec![
        PrivacyItem { category: Category::Protected, item: "plaintext data", note: "never leaves the client; the server only ever handles ciphertexts (heip serve/connect, heip-server all verified to never receive a secret key)" },
        PrivacyItem { category: Category::Protected, item: "secret key", note: "stays with whoever ran key_gen; PublicBundle/ContextBundle::save_public structurally excludes it (heip-core's own public_bundle_can_compute_but_never_decrypt test)" },
        PrivacyItem { category: Category::Protected, item: "encrypted computation results (in transit/at rest)", note: "IND-CPA secure under the configured scheme/parameters — see heip security-lab for the cryptographic-security detail" },
        PrivacyItem { category: Category::PotentiallyObservable, item: "ciphertext size", note: "correlates with vector length/batch size and multiplicative depth (more limbs = bigger ciphertext) — see heip modulus-explorer" },
        PrivacyItem { category: Category::PotentiallyObservable, item: "timing", note: "operation latency scales with parameters and (for some ops) data-independent-by-design HE arithmetic — but real timing variance exists; see heip side-channel-lab for measured data" },
        PrivacyItem { category: Category::PotentiallyObservable, item: "access patterns", note: "which ciphertexts/rows a query touches is visible even though their contents aren't — e.g. heip-algorithms::database's queries touch every row (no data-dependent pruning), which is actually a mitigation here, not a leak, but a scheme that DID prune based on decrypted intermediate results would leak through access pattern" },
        PrivacyItem { category: Category::PotentiallyObservable, item: "query patterns", note: "frequency/shape of repeated queries against the same encrypted dataset can leak statistical information over time — see heip security-lab's finding on repeated-decryption inference" },
        PrivacyItem { category: Category::PotentiallyObservable, item: "metadata", note: "vector length, scheme, mult_depth, and other ContextBundle fields travel in the clear over heip serve/connect's wire protocol (by design — needed to construct a compatible context) — see heip communication-analysis for exactly what's on the wire" },
        PrivacyItem { category: Category::PotentiallyObservable, item: "communication volume", note: "upload/download byte counts are visible to any network observer even without decrypting — see heip communication-analysis for measured plaintext-vs-ciphertext expansion" },
    ]
}

pub fn render_text(items: &[PrivacyItem]) -> String {
    let mut out = String::from("Protected\n─────────\n");
    for i in items.iter().filter(|i| i.category == Category::Protected) {
        out.push_str(&format!("✓ {}\n    {}\n", i.item, i.note));
    }
    out.push_str("\nPotentially observable\n───────────────────────\n");
    for i in items.iter().filter(|i| i.category == Category::PotentiallyObservable) {
        out.push_str(&format!("⚠ {}\n    {}\n", i.item, i.note));
    }
    out
}
