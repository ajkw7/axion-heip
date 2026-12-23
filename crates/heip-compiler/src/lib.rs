//! HEIP's HE compiler: `Expression -> HEIR -> Optimization -> Parameter
//! Analysis -> OpenFHE Execution`.
//!
//! ```text
//! "((a * x) + b)^2 + c"
//!        |  parse (expr.rs)
//!        v
//!    Expr AST
//!        |  lower (lower.rs) — constant folding + CSE happen here
//!        v
//!    HeirGraph (ir.rs) — backend-independent
//!        |  optimize::suggest — advisory only, doesn't rewrite
//!        |  params::analyze + recommend_params — real ContextParams
//!        v
//!    backend_openfhe::execute — real OpenFHE Context, real Ciphertext
//! ```

pub mod approximate;
pub mod backend_openfhe;
pub mod expr;
pub mod ir;
pub mod lower;
pub mod optimize;
pub mod params;
pub mod precision_planner;

use std::collections::HashMap;

use heip_advisor::TargetSecurityBits;
use heip_core::Context;

#[derive(Debug)]
pub enum CompileError {
    Parse(expr::ParseError),
    Crypto(heip_core::HeipError),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::Parse(e) => write!(f, "{e}"),
            CompileError::Crypto(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for CompileError {}
impl From<expr::ParseError> for CompileError {
    fn from(e: expr::ParseError) -> Self {
        CompileError::Parse(e)
    }
}
impl From<heip_core::HeipError> for CompileError {
    fn from(e: heip_core::HeipError) -> Self {
        CompileError::Crypto(e)
    }
}

pub struct CompiledProgram {
    pub source: String,
    pub graph: ir::HeirGraph,
    pub requirements: params::CircuitRequirements,
    pub suggestions: Vec<optimize::Suggestion>,
    pub recommendation: heip_advisor::Recommendation,
}

/// Runs the full front-end pipeline: parse -> lower (fold + CSE) ->
/// analyze -> recommend params. Doesn't execute anything yet — see
/// [`CompiledProgram::run`] for that, which needs a keyed `Context` built
/// from (or compatible with) `recommendation.params`.
pub fn compile(
    source: &str,
    target_security: TargetSecurityBits,
) -> Result<CompiledProgram, CompileError> {
    let ast = expr::parse(source)?;
    let graph = lower::lower(&ast);
    let requirements = params::analyze(&graph);
    let suggestions = optimize::suggest(&graph);
    let recommendation = params::recommend_params(&requirements, target_security)?;
    Ok(CompiledProgram {
        source: source.to_string(),
        graph,
        requirements,
        suggestions,
        recommendation,
    })
}

impl CompiledProgram {
    /// Executes the compiled circuit on a real, already-keyed `Context`
    /// and also returns the plaintext reference result for comparison.
    pub fn run(
        &self,
        ctx: &mut Context,
        bindings: &HashMap<String, f64>,
    ) -> Result<(f64, f64), CompileError> {
        let ast = expr::parse(&self.source)?;
        let expected = expr::eval_plaintext(&ast, bindings)?;
        let result_ct = backend_openfhe::execute(ctx, &self.graph, bindings)?;
        let decoded = ctx.decrypt_real(&result_ct)?[0];
        Ok((decoded, expected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams, Preset};

    #[test]
    fn full_pipeline_compiles_and_runs_the_readme_example() {
        let program = compile("((a * x) + b)^2 + c", TargetSecurityBits::Bits128).unwrap();
        assert_eq!(program.requirements.mult_depth, 2);

        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: program.requirements.mult_depth + 1,
            batch_size: 8,
            ..Preset::Balanced.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();

        let mut bindings = HashMap::new();
        bindings.insert("a".to_string(), 2.0);
        bindings.insert("x".to_string(), 3.0);
        bindings.insert("b".to_string(), 1.0);
        bindings.insert("c".to_string(), 5.0);

        let (decoded, expected) = program.run(&mut ctx, &bindings).unwrap();
        assert!((decoded - expected).abs() < 1e-4);
        assert_eq!(expected, 54.0);
    }
}
