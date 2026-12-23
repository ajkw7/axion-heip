use std::fmt;

use heip_ffi::ffi;
use zeroize::Zeroizing;

use crate::ciphertext::Ciphertext;
use crate::error::{HeipError, Result};

/// Which HE scheme a [`Context`] was constructed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeKind {
    /// Approximate arithmetic over real/complex vectors.
    Ckks,
    /// Exact arithmetic over integers mod a plaintext modulus.
    Bfv,
    /// Exact arithmetic over integers mod a plaintext modulus, with cheaper
    /// modulus switching than BFV at the cost of a noisier ciphertext.
    Bgv,
}

impl SchemeKind {
    fn from_id(id: u8) -> Self {
        match id {
            0 => SchemeKind::Ckks,
            1 => SchemeKind::Bfv,
            2 => SchemeKind::Bgv,
            other => unreachable!("heip-ffi returned unknown scheme id {other}"),
        }
    }

    pub(crate) fn to_id(self) -> u8 {
        match self {
            SchemeKind::Ckks => 0,
            SchemeKind::Bfv => 1,
            SchemeKind::Bgv => 2,
        }
    }
}

/// Target security level, mapped to OpenFHE's standard lattice parameter
/// estimates (see the HomomorphicEncryption.org security standard).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SecurityLevel {
    #[default]
    Classic128,
    Classic192,
    Classic256,
}

impl SecurityLevel {
    pub fn bits(self) -> u32 {
        match self {
            SecurityLevel::Classic128 => 128,
            SecurityLevel::Classic192 => 192,
            SecurityLevel::Classic256 => 256,
        }
    }
}

/// The level OpenFHE enforces for a context. The shim passes `HEStd_NotSet`
/// for any explicit `ring_dim`, so nothing is checked in that case.
fn checked_level(level: SecurityLevel, ring_dim: u32) -> Option<SecurityLevel> {
    (ring_dim == 0).then_some(level)
}

/// Parameters for a CKKS (approximate, floating-point) context.
#[derive(Debug, Clone)]
pub struct CkksParams {
    pub mult_depth: u32,
    pub scale_mod_size: u32,
    pub batch_size: u32,
    pub security_level: SecurityLevel,
    /// Ring dimension override. 0 lets OpenFHE pick one for `security_level`;
    /// anything else turns its security check off, so `security_level` is
    /// not enforced.
    pub ring_dim: u32,
}

impl Default for CkksParams {
    fn default() -> Self {
        Self {
            mult_depth: 1,
            scale_mod_size: 50,
            batch_size: 8,
            security_level: SecurityLevel::default(),
            ring_dim: 0,
        }
    }
}

/// Parameters shared by the exact integer schemes, BFV and BGV.
#[derive(Debug, Clone)]
pub struct IntSchemeParams {
    pub plaintext_modulus: u64,
    pub mult_depth: u32,
    pub security_level: SecurityLevel,
    /// Ring dimension override. 0 lets OpenFHE pick one for `security_level`;
    /// anything else turns its security check off, so `security_level` is
    /// not enforced.
    pub ring_dim: u32,
}

impl Default for IntSchemeParams {
    fn default() -> Self {
        Self {
            plaintext_modulus: 65537,
            mult_depth: 2,
            security_level: SecurityLevel::default(),
            ring_dim: 0,
        }
    }
}

/// Common starting points for context parameters, trading off circuit
/// depth / precision / security against key size and operation latency.
/// Use these as a starting point and override individual fields with
/// struct-update syntax (`CkksParams { mult_depth: 4, ..preset.ckks() }`)
/// rather than tuning ring dimension and modulus sizes from scratch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Smallest workable parameters for quick demos and unit tests.
    /// Shallow circuits (depth 1) only.
    FastDemo,
    /// Reasonable default for general experimentation: enough depth for
    /// a handful of chained multiplications at 128-bit security.
    Balanced,
    /// Deeper multiplicative circuits (e.g. small ML inference), still
    /// at 128-bit security. Larger ciphertexts and slower ops than
    /// Balanced in exchange for the extra depth.
    DeepCircuit,
    /// Balanced's depth at 256-bit security, for when the security
    /// margin matters more than performance.
    HighSecurity,
}

impl Preset {
    pub fn ckks(self) -> CkksParams {
        match self {
            Preset::FastDemo => CkksParams {
                mult_depth: 1,
                scale_mod_size: 40,
                batch_size: 8,
                security_level: SecurityLevel::Classic128,
                ring_dim: 0,
            },
            Preset::Balanced => CkksParams {
                mult_depth: 3,
                scale_mod_size: 50,
                batch_size: 16,
                security_level: SecurityLevel::Classic128,
                ring_dim: 0,
            },
            Preset::DeepCircuit => CkksParams {
                mult_depth: 10,
                scale_mod_size: 50,
                batch_size: 16,
                security_level: SecurityLevel::Classic128,
                ring_dim: 0,
            },
            Preset::HighSecurity => CkksParams {
                mult_depth: 3,
                scale_mod_size: 50,
                batch_size: 16,
                security_level: SecurityLevel::Classic256,
                ring_dim: 0,
            },
        }
    }

    pub fn int_scheme(self) -> IntSchemeParams {
        match self {
            Preset::FastDemo => IntSchemeParams {
                plaintext_modulus: 65537,
                mult_depth: 1,
                security_level: SecurityLevel::Classic128,
                ring_dim: 0,
            },
            Preset::Balanced => IntSchemeParams {
                plaintext_modulus: 65537,
                mult_depth: 3,
                security_level: SecurityLevel::Classic128,
                ring_dim: 0,
            },
            Preset::DeepCircuit => IntSchemeParams {
                plaintext_modulus: 65537,
                mult_depth: 10,
                security_level: SecurityLevel::Classic128,
                ring_dim: 0,
            },
            Preset::HighSecurity => IntSchemeParams {
                plaintext_modulus: 65537,
                mult_depth: 3,
                security_level: SecurityLevel::Classic256,
                ring_dim: 0,
            },
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Preset::FastDemo => "smallest workable params, depth 1, for quick demos and tests",
            Preset::Balanced => "general-purpose default: depth 3 at 128-bit security",
            Preset::DeepCircuit => {
                "depth 10 at 128-bit security, for deeper circuits like small ML inference"
            }
            Preset::HighSecurity => "Balanced's depth 3 at 256-bit security",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ContextParams {
    Ckks(CkksParams),
    Bfv(IntSchemeParams),
    Bgv(IntSchemeParams),
}

/// A serialized [`Context`]: crypto parameters plus (a subset of) its key
/// material, ready to persist or hand to [`Context::load`].
///
/// `secret_key` is empty in bundles produced by [`Context::save_public`],
/// which is what a "server" half of a client/server split should receive
/// — it can encrypt, add, multiply, and rotate, but never decrypt.
/// `eval_rotation_keys` carries both the rotation keys `Context::rotate`
/// needs *and* the eval-sum key `Context::dot_product` needs (OpenFHE
/// stores them in the same registry entry — see
/// `Context::rotation_keys_or_empty`), so it's populated as soon as
/// `key_gen` has run and only empty if the source context never called
/// `key_gen` or `gen_rotation_keys` at all.
///
/// The secret key is wiped from memory on drop and left out of `Debug`.
#[derive(Clone)]
pub struct ContextBundle {
    pub context: Vec<u8>,
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
    pub eval_mult_key: Vec<u8>,
    pub eval_rotation_keys: Vec<u8>,
    pub scheme: SchemeKind,
    pub mult_depth: u32,
    /// `None` when a `ring_dim` override disabled OpenFHE's security check.
    pub security_level: Option<SecurityLevel>,
}

impl fmt::Debug for ContextBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextBundle")
            .field("context", &self.context)
            .field("public_key", &self.public_key)
            .field(
                "secret_key",
                &if self.secret_key.is_empty() {
                    "<none>"
                } else {
                    "<redacted>"
                },
            )
            .field("eval_mult_key", &self.eval_mult_key)
            .field("eval_rotation_keys", &self.eval_rotation_keys)
            .field("scheme", &self.scheme)
            .field("mult_depth", &self.mult_depth)
            .field("security_level", &self.security_level)
            .finish()
    }
}

/// A rough, pre-execution sizing estimate for a [`Context`]'s parameters.
/// `estimated_ciphertext_bytes` assumes a freshly-encrypted ciphertext
/// (2 ring elements across roughly `mult_depth + 2` RNS limbs); it tracks
/// OpenFHE's actual serialized size to within a small constant factor,
/// not an exact figure — call [`Ciphertext::serialized_size`] after
/// encrypting for the real number.
#[derive(Debug, Clone, Copy)]
pub struct ContextEstimate {
    pub scheme: SchemeKind,
    pub ring_dimension: u32,
    pub mult_depth: u32,
    /// The level OpenFHE checked these parameters against, or 0 if a
    /// `ring_dim` override disabled that check and the level is unknown.
    pub security_bits: u32,
    pub estimated_ciphertext_bytes: u64,
}

/// An OpenFHE crypto context plus its key material.
///
/// Wraps `heip_ffi::ffi::HeContext` behind a safe, ergonomic API: every
/// operation that can fail returns a `heip_core::Result`, and ciphertexts
/// remember the length they were encrypted with so decryption doesn't
/// require the caller to pass it back in.
pub struct Context {
    inner: cxx::UniquePtr<ffi::HeContext>,
    security_level: Option<SecurityLevel>,
}

impl Context {
    pub fn new(params: ContextParams) -> Result<Self> {
        let security_level = match &params {
            ContextParams::Ckks(p) => checked_level(p.security_level, p.ring_dim),
            ContextParams::Bfv(p) | ContextParams::Bgv(p) => {
                checked_level(p.security_level, p.ring_dim)
            }
        };
        let inner = match params {
            ContextParams::Ckks(p) => ffi::make_ckks_context(
                p.mult_depth,
                p.scale_mod_size,
                p.batch_size,
                p.security_level.bits(),
                p.ring_dim,
            )?,
            ContextParams::Bfv(p) => ffi::make_bfv_context(
                p.plaintext_modulus,
                p.mult_depth,
                p.security_level.bits(),
                p.ring_dim,
            )?,
            ContextParams::Bgv(p) => ffi::make_bgv_context(
                p.plaintext_modulus,
                p.mult_depth,
                p.security_level.bits(),
                p.ring_dim,
            )?,
        };
        Ok(Self {
            inner,
            security_level,
        })
    }

    /// Builds a CKKS context configured for bootstrapping (full-slot
    /// packing; `mult_depth`/`ring_dim` are computed from
    /// `levels_available_after_bootstrap` and `level_budget`, not chosen
    /// directly — see `heip-ffi`'s `make_ckks_bootstrap_context` for the
    /// exact recipe). `key_gen` on the resulting `Context` also generates
    /// the bootstrap key, after which `bootstrap` is usable.
    pub fn new_ckks_bootstrap(
        levels_available_after_bootstrap: u32,
        level_budget: [u32; 2],
        security_level: SecurityLevel,
        ring_dim: u32,
    ) -> Result<Self> {
        let inner = ffi::make_ckks_bootstrap_context(
            levels_available_after_bootstrap,
            &level_budget,
            security_level.bits(),
            ring_dim,
        )?;
        Ok(Self {
            inner,
            security_level: checked_level(security_level, ring_dim),
        })
    }

    /// Rough, pre-execution parameter sizing. See [`ContextEstimate`].
    pub fn estimate(&self) -> ContextEstimate {
        let ring_dimension = self.ring_dimension();
        let mult_depth = self.mult_depth();
        let limbs = u64::from(mult_depth) + 2;
        ContextEstimate {
            scheme: self.scheme(),
            ring_dimension,
            mult_depth,
            security_bits: self.security_level.map_or(0, SecurityLevel::bits),
            estimated_ciphertext_bytes: 2 * u64::from(ring_dimension) * limbs * 8,
        }
    }

    /// Generates the public/private key pair and the relinearization
    /// (eval-mult) key. Must be called before encrypt/decrypt/mul.
    pub fn key_gen(&mut self) -> Result<()> {
        self.inner.pin_mut().key_gen()?;
        Ok(())
    }

    /// Generates rotation keys for the given signed rotation indices.
    /// Must be called before `rotate` will accept a matching index.
    pub fn gen_rotation_keys(&mut self, indices: &[i32]) -> Result<()> {
        self.inner.pin_mut().gen_rotation_keys(indices)?;
        Ok(())
    }

    pub fn scheme(&self) -> SchemeKind {
        SchemeKind::from_id(self.inner.scheme_id())
    }

    pub fn ring_dimension(&self) -> u32 {
        self.inner.ring_dimension()
    }

    pub fn mult_depth(&self) -> u32 {
        self.inner.mult_depth()
    }

    /// Encrypts a vector of real values under CKKS.
    pub fn encrypt_real(&self, values: &[f64]) -> Result<Ciphertext> {
        let inner = self.inner.encrypt_real(values)?;
        Ok(Ciphertext::new(inner, values.len()))
    }

    /// Encrypts a vector of integers under BFV/BGV.
    pub fn encrypt_int(&self, values: &[i64]) -> Result<Ciphertext> {
        let inner = self.inner.encrypt_int(values)?;
        Ok(Ciphertext::new(inner, values.len()))
    }

    pub fn decrypt_real(&self, ct: &Ciphertext) -> Result<Vec<f64>> {
        Ok(self.inner.decrypt_real(ct.raw(), ct.len())?)
    }

    pub fn decrypt_int(&self, ct: &Ciphertext) -> Result<Vec<i64>> {
        Ok(self.inner.decrypt_int(ct.raw(), ct.len())?)
    }

    pub fn add(&self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        let inner = self.inner.add(a.raw(), b.raw())?;
        Ok(Ciphertext::new(inner, a.len().max(b.len())))
    }

    pub fn sub(&self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        let inner = self.inner.sub(a.raw(), b.raw())?;
        Ok(Ciphertext::new(inner, a.len().max(b.len())))
    }

    pub fn mul(&self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        self.check_depth_budget(a)?;
        self.check_depth_budget(b)?;
        let inner = self.inner.mul(a.raw(), b.raw())?;
        Ok(Ciphertext::new(inner, a.len().max(b.len())))
    }

    pub fn mul_scalar_real(&self, a: &Ciphertext, scalar: f64) -> Result<Ciphertext> {
        self.check_depth_budget(a)?;
        let inner = self.inner.mul_scalar_real(a.raw(), scalar)?;
        Ok(Ciphertext::new(inner, a.len()))
    }

    pub fn mul_scalar_int(&self, a: &Ciphertext, scalar: i64) -> Result<Ciphertext> {
        self.check_depth_budget(a)?;
        let inner = self.inner.mul_scalar_int(a.raw(), scalar)?;
        Ok(Ciphertext::new(inner, a.len()))
    }

    pub fn rotate(&self, a: &Ciphertext, index: i32) -> Result<Ciphertext> {
        let inner = self.inner.rotate(a.raw(), index)?;
        Ok(Ciphertext::new(inner, a.len()))
    }

    /// Packed inner product of two equal-length vectors. The result is
    /// only meaningful in slot 0, so it decrypts to a single-element
    /// vector regardless of the inputs' length. Requires `key_gen`.
    pub fn dot_product(&self, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
        self.check_depth_budget(a)?;
        self.check_depth_budget(b)?;
        let inner = self.inner.dot_product(a.raw(), b.raw())?;
        Ok(Ciphertext::new(inner, 1))
    }

    /// Refreshes `ct` back to full multiplicative depth. Requires the
    /// context to have been built by [`Context::new_ckks_bootstrap`] and
    /// `key_gen` to have already run.
    pub fn bootstrap(&self, ct: &Ciphertext) -> Result<Ciphertext> {
        self.check_depth_budget(ct)?;
        let inner = self.inner.bootstrap(ct.raw())?;
        Ok(Ciphertext::new(inner, ct.len()))
    }

    /// Encrypted square matrix-vector product, via the Halevi-Shoup
    /// diagonal method: `matrix` (n×n, row-major) is decomposed into its
    /// n wraparound diagonals `d_k[i] = matrix[i][(i+k) % n]`, and the
    /// result is `sum_k rotate(x_ct, k) * encrypt(d_k)`. This keeps the
    /// whole matrix product inside one packed ciphertext (rather than one
    /// ciphertext per output row, as a naive per-row `dot_product` loop
    /// would produce), at the cost of one rotation and one plaintext-side
    /// encrypt per diagonal.
    ///
    /// Requires `gen_rotation_keys` to have already been called with every
    /// index in `1..n` (index 0 needs no rotation), and `x_ct` to hold
    /// exactly `n` packed slots. `matrix` must be square with `n == x_ct.len()`.
    ///
    /// Also requires the context's CKKS `batch_size` to equal `n`: OpenFHE's
    /// `EvalRotate` cyclically shifts across the *full* packed slot count,
    /// not around `n`, so if `batch_size > n` the wraparound diagonals
    /// above stop lining up with the rotated ciphertext and the result would
    /// be silently wrong, so any other size is rejected — pick a context
    /// sized exactly for the matrix, or pad `matrix`/`x_ct` out to the
    /// context's batch size.
    pub fn matvec(&self, matrix: &[Vec<f64>], x_ct: &Ciphertext) -> Result<Ciphertext> {
        let n = x_ct.len();
        if n == 0 || matrix.len() != n || matrix.iter().any(|row| row.len() != n) {
            return Err(HeipError::InvalidParameter(format!(
                "matvec requires a non-empty square {n}x{n} matrix matching the {n}-slot input ciphertext"
            )));
        }
        let batch_size = self.inner.batch_size();
        if batch_size as usize != n {
            return Err(HeipError::InvalidParameter(format!(
                "matvec requires the context's batch size ({batch_size}) to equal the matrix size ({n})"
            )));
        }
        self.check_depth_budget(x_ct)?;

        let mut acc: Option<Ciphertext> = None;
        for k in 0..n {
            let diag: Vec<f64> = (0..n).map(|i| matrix[i][(i + k) % n]).collect();
            let rotated;
            let rotated_ref = if k == 0 {
                x_ct
            } else {
                rotated = self.rotate(x_ct, k as i32)?;
                &rotated
            };
            let diag_ct = self.encrypt_real(&diag)?;
            let term = self.mul(rotated_ref, &diag_ct)?;
            acc = Some(match acc {
                Some(prev) => self.add(&prev, &term)?,
                None => term,
            });
        }
        Ok(acc.expect("n == x_ct.len() > 0, loop runs at least once"))
    }

    /// Remaining multiplicative depth before `ct` can no longer be
    /// multiplied (with another ciphertext, a scalar, or via `dot_product`)
    /// without producing an undecryptable result. Bootstrapping needs a
    /// remaining depth of 1 as well.
    pub fn remaining_depth(&self, ct: &Ciphertext) -> u32 {
        self.mult_depth().saturating_sub(ct.level())
    }

    /// Checked upfront (rather than left to OpenFHE's own internal
    /// failure deep inside EvalMult) so the error message names the
    /// actual problem: this context wasn't configured with enough
    /// multiplicative depth for the circuit being built.
    fn check_depth_budget(&self, ct: &Ciphertext) -> Result<()> {
        if ct.level() >= self.mult_depth() {
            return Err(HeipError::DepthExhausted {
                level: ct.level(),
                mult_depth: self.mult_depth(),
            });
        }
        Ok(())
    }

    /// Serializes crypto parameters, public key, secret key, eval-mult
    /// key, and rotation keys (if any). Round-trips with [`Context::load`]
    /// for full persistence/restore of this context.
    pub fn save_full(&self) -> Result<ContextBundle> {
        Ok(ContextBundle {
            context: self.inner.serialize_context()?,
            public_key: self.inner.serialize_public_key()?,
            secret_key: Zeroizing::new(self.inner.serialize_secret_key()?),
            eval_mult_key: self.inner.serialize_eval_mult_key()?,
            eval_rotation_keys: self.rotation_keys_or_empty()?,
            scheme: self.scheme(),
            mult_depth: self.mult_depth(),
            security_level: self.security_level,
        })
    }

    /// Like [`Context::save_full`] but omits the secret key, producing
    /// the bundle a "server" half of a client/server split should
    /// receive: it can encrypt, add, multiply, and rotate, but never
    /// decrypt.
    pub fn save_public(&self) -> Result<ContextBundle> {
        Ok(ContextBundle {
            context: self.inner.serialize_context()?,
            public_key: self.inner.serialize_public_key()?,
            secret_key: Zeroizing::default(),
            eval_mult_key: self.inner.serialize_eval_mult_key()?,
            eval_rotation_keys: self.rotation_keys_or_empty()?,
            scheme: self.scheme(),
            mult_depth: self.mult_depth(),
            security_level: self.security_level,
        })
    }

    /// Reconstructs a context from a bundle produced by `save_full` or
    /// `save_public`. Whatever key material the bundle omits (secret key,
    /// rotation keys) is simply absent from the reconstructed context;
    /// operations that need it will return `Err` until it's loaded some
    /// other way.
    ///
    /// The bundle must come from a trusted source, because OpenFHE is not
    /// built to read crafted data. If somebody else could have changed it on
    /// the way, use [`ContextBundle::from_authenticated_bytes`] to get it.
    pub fn load(bundle: &ContextBundle) -> Result<Self> {
        let inner = ffi::deserialize_context_bundle(
            &bundle.context,
            &bundle.public_key,
            &bundle.secret_key,
            &bundle.eval_mult_key,
            &bundle.eval_rotation_keys,
            bundle.scheme.to_id(),
            bundle.mult_depth,
        )?;
        Ok(Self {
            inner,
            security_level: bundle.security_level,
        })
    }

    /// Despite the name, this also carries the eval-sum key `dot_product`
    /// needs: OpenFHE stores eval-sum and rotation keys in the same
    /// process-global registry entry, so `key_gen()` alone (no
    /// `gen_rotation_keys()` call) already populates what this
    /// serializes — see `HeContext::require_automorphism_keys` in the C++
    /// shim. It's the one piece of key material that's genuinely optional
    /// (a context that never calls either simply doesn't have any), so a
    /// missing-key error here is swallowed into an empty blob rather than
    /// propagated.
    fn rotation_keys_or_empty(&self) -> Result<Vec<u8>> {
        match self.inner.serialize_eval_rotation_keys() {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.what().contains("no rotation or eval-sum keys") => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }
}
