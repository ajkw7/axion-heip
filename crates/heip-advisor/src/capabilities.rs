use heip_core::SchemeKind;

#[derive(Debug, Clone, Copy)]
pub struct SchemeCapabilities {
    pub scheme: SchemeKind,
    pub integer_math: &'static str,
    pub approx_math: bool,
    pub simd: bool,
    pub precision: &'static str,
    pub supports_bootstrap: bool,
}

pub fn capabilities(scheme: SchemeKind) -> SchemeCapabilities {
    match scheme {
        SchemeKind::Bfv => SchemeCapabilities {
            scheme,
            integer_math: "exact",
            approx_math: false,
            simd: true,
            precision: "exact",
            supports_bootstrap: false,
        },
        SchemeKind::Bgv => SchemeCapabilities {
            scheme,
            integer_math: "exact",
            approx_math: false,
            simd: true,
            precision: "exact",
            supports_bootstrap: false,
        },
        SchemeKind::Ckks => SchemeCapabilities {
            scheme,
            integer_math: "approximate",
            approx_math: true,
            simd: true,
            precision: "approximate",
            supports_bootstrap: true,
        },
    }
}

pub fn render_matrix() -> String {
    let mut out = String::from("Scheme capability matrix\n");
    out.push_str(&format!(
        "{:<16} {:<10} {:<10} {:<10}\n",
        "", "BFV", "BGV", "CKKS"
    ));
    out.push_str(&format!(
        "{:<16} {:<10} {:<10} {:<10}\n",
        "Integer math",
        capabilities(SchemeKind::Bfv).integer_math,
        capabilities(SchemeKind::Bgv).integer_math,
        capabilities(SchemeKind::Ckks).integer_math
    ));
    out.push_str(&format!(
        "{:<16} {:<10} {:<10} {:<10}\n",
        "Approx math",
        yes_no(capabilities(SchemeKind::Bfv).approx_math),
        yes_no(capabilities(SchemeKind::Bgv).approx_math),
        yes_no(capabilities(SchemeKind::Ckks).approx_math)
    ));
    out.push_str(&format!(
        "{:<16} {:<10} {:<10} {:<10}\n",
        "SIMD",
        yes_no(capabilities(SchemeKind::Bfv).simd),
        yes_no(capabilities(SchemeKind::Bgv).simd),
        yes_no(capabilities(SchemeKind::Ckks).simd)
    ));
    out.push_str(&format!(
        "{:<16} {:<10} {:<10} {:<10}\n",
        "Bootstrap",
        yes_no(capabilities(SchemeKind::Bfv).supports_bootstrap),
        yes_no(capabilities(SchemeKind::Bgv).supports_bootstrap),
        yes_no(capabilities(SchemeKind::Ckks).supports_bootstrap)
    ));
    out
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// Checks whether `op` is valid for `scheme` *before* attempting it, so
/// callers get a clear message instead of a cryptic OpenFHE exception
/// several frames deep. Covers the operations whose validity depends on
/// scheme, not on runtime state (e.g. `rotate` also needs rotation keys
/// generated first — that's still only checkable at runtime).
pub fn validate_operation(scheme: SchemeKind, op: &str) -> Result<(), String> {
    let unsupported =
        |reason: &str| Err(format!("'{op}' is not supported on {scheme:?}: {reason}"));

    match op {
        "encrypt_real" | "decrypt_real" if scheme != SchemeKind::Ckks => unsupported(
            "real-valued encoding is CKKS-only; use encrypt_int/decrypt_int for BFV/BGV",
        ),
        "encrypt_int" | "decrypt_int" if scheme == SchemeKind::Ckks => {
            unsupported("integer-only encoding isn't used by CKKS; use encrypt_real/decrypt_real")
        }
        "bootstrap" if scheme != SchemeKind::Ckks => {
            unsupported("bootstrapping is only implemented for CKKS in heip-ffi")
        }
        "add" | "sub" | "mul" | "mul_scalar_real" | "mul_scalar_int" | "rotate" | "dot_product"
        | "matvec" => Ok(()),
        "encrypt_real" | "decrypt_real" | "encrypt_int" | "decrypt_int" | "bootstrap" => Ok(()),
        other => Err(format!("'{other}' is not a recognized heip-core operation")),
    }
}
