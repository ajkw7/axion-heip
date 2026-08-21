mod bench;
mod communication;
mod distribute;
mod net;

use clap::{Parser, Subcommand, ValueEnum};
use heip_core::{verify, Ciphertext, CkksParams, Context, ContextParams, IntSchemeParams, SecurityLevel};
use heip_ppml::{Activation, DenseLayer, LinearRegression, LogisticRegression, NeuralNet};

use bench::{print_check, Bench};

#[derive(Clone, Copy, ValueEnum)]
enum PresetArg {
    FastDemo,
    Balanced,
    DeepCircuit,
    HighSecurity,
}

impl From<PresetArg> for heip_core::Preset {
    fn from(p: PresetArg) -> Self {
        match p {
            PresetArg::FastDemo => heip_core::Preset::FastDemo,
            PresetArg::Balanced => heip_core::Preset::Balanced,
            PresetArg::DeepCircuit => heip_core::Preset::DeepCircuit,
            PresetArg::HighSecurity => heip_core::Preset::HighSecurity,
        }
    }
}

#[derive(Parser)]
#[command(name = "heip", about = "Homomorphic Encryption Intelligence Platform CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Benchmark CKKS (approximate, floating-point) add/mul/scalar-mul against plaintext.
    Ckks(RealBenchArgs),
    /// Benchmark BFV (exact integer) add/mul/scalar-mul against plaintext.
    Bfv(IntBenchArgs),
    /// Benchmark BGV (exact integer) add/mul/scalar-mul against plaintext.
    Bgv(IntBenchArgs),
    /// Simulate a client/server split over CKKS within a single process
    /// (see `net::run_server`/`run_client` via the `serve`/`connect`
    /// subcommands for the real, two-process version over TCP).
    CloudSim(RealBenchArgs),
    /// Run the server half of a real (two-process) client/server split:
    /// listens on a TCP port, receives a public context and two
    /// ciphertexts, computes add/mul/dot_product, and never has the
    /// means to decrypt (no secret key ever crosses the wire).
    Serve(ServeArgs),
    /// Run the client half: creates its own context (keeping the secret
    /// key local), encrypts two vectors, sends them to a running `serve`
    /// process, and decrypts whatever comes back.
    Connect(ConnectArgs),
    /// List the built-in context parameter presets with their estimated
    /// ring dimension / security / ciphertext size.
    Presets,
    /// Encrypted linear regression inference: the "server" holds a
    /// plaintext model and predicts on the client's encrypted features,
    /// never seeing them or the secret key. Compares against plaintext
    /// prediction for accuracy and timing.
    PpmlLinear(PpmlLinearArgs),
    /// Encrypted logistic regression inference: same split as
    /// ppml-linear, but the sigmoid activation is a degree-3 polynomial
    /// approximation (HE has no native exp/division), compared here
    /// against the true sigmoid to show the approximation error.
    PpmlLogistic(PpmlLogisticArgs),
    /// Encrypted 2-layer neural network inference (dense -> sigmoid ->
    /// dense): demonstrates chaining layers where each neuron's
    /// activation stays a separate ciphertext and later layers combine
    /// them by scalar multiplication (the weights are plaintext, so no
    /// slot-packing/rotation is needed).
    PpmlNn(PpmlNnArgs),
    /// Runs the benchmarking engine: real encrypt/decrypt/add/mul/rotate/
    /// dot_product timings, throughput, memory, CPU, and ciphertext size,
    /// across a scaling curve of vector lengths. Always prints a text
    /// summary; pass any of --json/--csv/--sqlite/--pdf to also write that
    /// format (--sqlite appends a new run rather than overwriting).
    Bench(BenchEngineArgs),
    /// Traces a fixed encrypt -> mul -> rotate -> add -> mul -> bootstrap
    /// -> decrypt CKKS pipeline, printing an ASCII computation graph
    /// annotated with level/depth/estimated precision/size/memory per
    /// step, and op counters (rotations, multiplications, bootstraps).
    Analyze(AnalyzeArgs),
    /// Prints a plaintext-vs-encrypted comparison table (accuracy,
    /// per-sample latency, memory, ciphertext size, precision loss) for
    /// linear regression, logistic regression, and a tiny 2-layer NN over
    /// synthetic data.
    PpmlCompare(PpmlCompareArgs),
    /// Runs a declarative `.heip` TOML experiment file: parameters,
    /// dataset, which PPML models to compare, whether to run the
    /// benchmark scaling suite, and which report formats to write.
    RunExperiment(RunExperimentArgs),
    /// Recommends and validates context parameters for a workload
    /// (scheme, vector size, multiplicative depth, target security).
    Recommend(RecommendArgs),
    /// Queries the SQLite experiment database written by `--sqlite`
    /// outputs (`heip bench`, `heip run-experiment`): list every stored
    /// run, or search samples across all of them by scheme/preset/run.
    Db(DbArgs),
    /// Times a single operation many times and reports full distribution
    /// statistics (mean/median/stddev/min/max/p95), not just a mean —
    /// useful when one average isn't enough to trust a result.
    BenchStats(BenchStatsArgs),
    /// Runs the same workload under BFV, BGV, and CKKS and prints a
    /// unified capability + measured-performance comparison table.
    SchemeCompare(SchemeCompareArgs),
    /// Prints the scheme capability matrix, or checks whether a specific
    /// operation is valid for a given scheme before you try it.
    Capabilities(CapabilitiesArgs),
    /// Constructs a real context from the given scheme/preset (with
    /// optional overrides) and reports its full parameter set, sizing
    /// estimate, capability row, and compatibility check in one view.
    Inspect(InspectArgs),
    /// Re-runs a `.heip` experiment file twice and confirms the seeded
    /// synthetic-data results (ML comparison accuracy figures) match
    /// exactly — verifies the deterministic-replay claim rather than just
    /// asserting it.
    Reproduce(ReproduceArgs),
    /// Searches several CKKS parameter candidates (varying scale_mod_size
    /// and, optionally, security tier) for a workload spec, actually
    /// constructing and measuring each one (real ring dimension,
    /// ciphertext size, key-gen+encrypt+mul latency), then ranks them —
    /// unlike `recommend`, which returns one deterministic answer.
    OptimizeParams(OptimizeParamsArgs),
    /// Demonstrates encrypted-database-style queries (aggregation, nearest-
    /// neighbor distance search, linear scoring, approximate soft
    /// filtering) over a small synthetic table, comparing every result
    /// against its plaintext equivalent. Also prints the demo's explicit
    /// limitations rather than implying arbitrary SQL works under HE.
    DbLab(DbLabArgs),
    /// Runs the three-domain security/threat analysis (cryptographic
    /// security, application-level privacy, implementation security) for
    /// a given parameter set, including real findings about HEIP's own
    /// serve/connect/heip-server demo network code (no TLS, no auth).
    SecurityLab(SecurityLabArgs),
    /// Measures real execution-time distributions for one op run over two
    /// input classes (all-zero vs. large-magnitude), reporting whether
    /// they're statistically distinguishable at 95% confidence — an
    /// educational, non-exploit demonstration of why constant-time
    /// engineering matters for HE services.
    SideChannelLab(SideChannelLabArgs),
    /// Noise/error laboratory: decrypts and compares against a plaintext
    /// reference after *every* op in a user-specified sequence (not just
    /// the final result), so changing `--ops` shows the full consequence
    /// immediately.
    NoiseLab(NoiseLabArgs),
    /// Bootstrapping laboratory: exhausts a ciphertext's depth by repeated
    /// squaring, then measures real bootstrap latency, memory delta,
    /// precision before/after, throughput, and depth restored.
    BootstrapLab,
    /// Loads or generates a dataset and runs it through a documented
    /// preprocessing pipeline (normalize, scale, quantize, train/test
    /// split, batch), printing exactly what each step computed before any
    /// encryption happens.
    DatasetLab(DatasetLabArgs),
    /// Compares 2 or 3 previously-written `run-experiment --json` reports
    /// side by side (parameters, security, latency, throughput, memory,
    /// ciphertext size, depth, accuracy) and juxtaposes which inputs
    /// differ against which outputs differ — not a causal claim, just a
    /// side-by-side diff.
    CompareExperiments(CompareExperimentsArgs),
    /// Fans a schemes x presets x vector_lens benchmark matrix out across
    /// several `heip-server` worker processes (--workers, comma-separated
    /// http://host:port), one thread per worker, and reports real
    /// wall-clock speedup from running them concurrently.
    Distribute(DistributeArgs),
    /// Builds a real branching computation DAG (Input -> {Multiply,
    /// Rotate} -> Add -> Output, i.e. fan-out then fan-in — something
    /// `analyze`'s linear trace can't represent), then inspects a node and
    /// runs the DAG-aware optimizer (dead-branch / duplicate-sibling
    /// detection).
    DagDemo,
    /// Parameter sweep engine: constructs and measures every combination
    /// of the given mult_depths x scale_mod_sizes x security_levels
    /// (real contexts, real key_gen/encrypt/mul timings), then reports
    /// the Pareto frontier (ciphertext size vs. mul latency).
    ParamSweep(ParamSweepArgs),
    /// Modulus-chain / RNS decomposition explorer for a candidate CKKS
    /// configuration, before running anything.
    ModulusExplorer(ModulusExplorerArgs),
    /// Relinearization analysis: measures real eval-mult key-gen cost and
    /// confirms ciphertext size stays flat across a multiply.
    RelinExplorer(RelinExplorerArgs),
    /// Sensitivity analysis: varies exactly one axis (mult_depth or
    /// scale_mod_size) while holding the rest fixed, so you can see how
    /// sensitive real measured metrics are to that one knob in isolation.
    Sensitivity(SensitivityArgs),
    /// Bootstrapping parameter explorer: varies
    /// `levels_available_after_bootstrap` within the known-safe recipe
    /// (see `heip bootstrap-lab`) and reports real depth/latency tradeoffs.
    BootstrapExplorer(BootstrapExplorerArgs),
    /// Compiles an arithmetic expression (e.g. "((a*x)+b)^2+c") through
    /// the full HE compiler pipeline: parse -> HEIR (constant-folded,
    /// CSE'd, dead-code-eliminated) -> optimizer suggestions -> real
    /// recommended CKKS parameters -> real OpenFHE execution, compared
    /// against a plaintext reference evaluation.
    Compile(CompileArgs),
    /// Runs the same BFV workload (encrypt/decrypt, add, multiply, a
    /// 3-deep multiply chain) on both OpenFHE and Microsoft SEAL and
    /// reports correctness, latency, ciphertext size, and depth/noise-
    /// budget consumption side by side.
    DifferentialTest,
    /// Runs one complete named-stage pipeline (Generate Dataset ->
    /// Generate Parameters -> Generate Keys -> Encrypt -> Execute
    /// Workload -> Decrypt -> Verify -> Benchmark -> Analyze -> Generate
    /// Report) with real timing per stage.
    RunPipeline(RunPipelineArgs),
    /// Runs one pipeline per dataset size in --sizes — a real (not
    /// extrapolated) dataset-scale scaling curve.
    PipelineMatrix(PipelineMatrixArgs),
    /// A real, instrumented client/server round trip reporting the full
    /// latency breakdown: encryption, serialization, upload, server
    /// compute (measured server-side), network overhead, download,
    /// deserialization, decryption, total.
    CommunicationAnalysis(CommunicationAnalysisArgs),
    /// Two-column privacy visualization: what HE actually protects vs.
    /// what remains observable to a network-adjacent or server-side party.
    PrivacyBudget,
    /// Three independent clients contributing encrypted data to a
    /// server-side aggregation, none of them (nor the server) able to
    /// decrypt individually — plus an explicit statement of the trust
    /// model this relies on.
    MultiClientDemo,
    /// Encrypted covariance/correlation/rank-approximation, checked
    /// against plaintext.
    AnalyticsDemo,
    /// Compares the most recent stored run in a `--sqlite` benchmark
    /// database against the one before it (same scheme/preset/
    /// vector_len) and flags any metric that regressed by more than
    /// --threshold-pct.
    RegressionCheck(RegressionCheckArgs),
    /// Runs a pipeline matrix with checkpointing (resumable after a
    /// crash/interruption), a per-pipeline timeout, and up to
    /// --max-parallel pipelines running concurrently.
    ResilientMatrix(ResilientMatrixArgs),
    /// Generates the operation reference (Markdown) from the same
    /// metadata registry the application itself uses.
    GenerateDocs(GenerateDocsArgs),
    /// Approximation compiler + precision planner: fits the lowest-degree
    /// polynomial (real least-squares fit, real measured error) that
    /// achieves --target-error over --range for a built-in function, then
    /// recommends real CKKS parameters sized for the resulting depth.
    PrecisionPlan(PrecisionPlanArgs),
    /// Runs one pipeline and prints its provenance hash chain — each
    /// stage's hash folds in every prior stage's real recorded content,
    /// so altering any recorded stage after the fact is detectable.
    ProvenanceDemo(RunPipelineArgs),
    /// Runs a `.heip` experiment and renders it as a full research-grade
    /// Markdown report/notebook (executive summary, objective, hardware/
    /// software, parameters, dataset, performance, correctness, chart,
    /// limitations, reproducibility, conclusions).
    Notebook(NotebookArgs),
    /// Exercises heip-secure end to end: encrypted project storage
    /// (AES-256-GCM + Argon2id), file permission enforcement, a tamper-
    /// evident audit log, and a real OS-keychain availability probe.
    SecureDemo,
    /// Time-travel debugging: loads a trace saved by `heip analyze
    /// --save-trace` and shows the operation timeline, optionally jumping
    /// to (and showing full metadata for) one specific step.
    TimeTravel(TimeTravelArgs),
}

#[derive(clap::Args)]
struct InspectArgs {
    #[arg(long, value_enum, default_value = "ckks")]
    scheme: SchemeArg,
    #[arg(long, value_enum, default_value = "balanced")]
    preset: PresetArg,
    #[arg(long)]
    mult_depth: Option<u32>,
    #[arg(long)]
    batch_size: Option<u32>,
}

#[derive(clap::Args)]
struct ReproduceArgs {
    path: String,
}

#[derive(clap::Args)]
struct SchemeCompareArgs {
    #[arg(long, value_enum, default_value = "balanced")]
    preset: PresetArg,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    #[arg(long, default_value_t = 5)]
    iterations: u32,
}

#[derive(clap::Args)]
struct CapabilitiesArgs {
    #[arg(long, value_enum)]
    scheme: Option<SchemeArg>,
    #[arg(long)]
    check_op: Option<String>,
}

#[derive(clap::Args)]
struct BenchStatsArgs {
    #[arg(long, value_enum, default_value = "ckks")]
    scheme: SchemeArg,
    #[arg(long, value_enum, default_value = "balanced")]
    preset: PresetArg,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    #[arg(long, default_value = "add")]
    op: String,
    #[arg(long, default_value_t = 30)]
    iterations: u32,
    #[arg(long, default_value_t = 5)]
    warmup: u32,
}

#[derive(clap::Args)]
struct DbArgs {
    path: String,
    #[command(subcommand)]
    action: DbAction,
}

#[derive(Subcommand)]
enum DbAction {
    ListRuns,
    Query(DbQueryArgs),
}

#[derive(clap::Args)]
struct DbQueryArgs {
    #[arg(long)]
    run_id: Option<i64>,
    #[arg(long)]
    scheme: Option<String>,
    #[arg(long)]
    preset: Option<String>,
}

#[derive(clap::Args)]
struct RecommendArgs {
    #[arg(long, value_enum, default_value = "ckks")]
    scheme: SchemeArg,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    #[arg(long, default_value_t = 3)]
    mult_depth: u32,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
    #[arg(long, default_value_t = 65537)]
    plaintext_modulus: u64,
}

#[derive(clap::Args)]
struct OptimizeParamsArgs {
    #[arg(long, value_enum, default_value = "ckks")]
    scheme: SchemeArg,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    #[arg(long, default_value_t = 3)]
    mult_depth: u32,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
    #[arg(long, default_value_t = 0)]
    target_precision_bits: u32,
    #[arg(long, default_value_t = false)]
    compare_higher_security: bool,
    #[arg(long, default_value_t = 65537)]
    plaintext_modulus: u64,
}

#[derive(clap::Args)]
struct SecurityLabArgs {
    #[arg(long, value_enum, default_value = "ckks")]
    scheme: SchemeArg,
    #[arg(long, value_enum, default_value = "balanced")]
    preset: PresetArg,
}

#[derive(clap::Args)]
struct SideChannelLabArgs {
    #[arg(long, default_value = "mul")]
    op: String,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    #[arg(long, default_value_t = 50)]
    trials: u32,
    #[arg(long, default_value_t = 5)]
    warmup: u32,
}

#[derive(clap::Args)]
struct ParamSweepArgs {
    #[arg(long, default_value = "1,2,3")]
    mult_depths: String,
    #[arg(long, default_value = "40,50,59")]
    scale_mod_sizes: String,
    /// Comma-separated: 128,192,256
    #[arg(long, default_value = "128,192")]
    security_bits: String,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
}

#[derive(clap::Args)]
struct ModulusExplorerArgs {
    #[arg(long, default_value_t = 3)]
    mult_depth: u32,
    #[arg(long, default_value_t = 50)]
    scale_mod_size: u32,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
}

#[derive(clap::Args)]
struct RelinExplorerArgs {
    #[arg(long, default_value_t = 3)]
    mult_depth: u32,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
}

#[derive(clap::Args)]
struct SensitivityArgs {
    #[arg(long, value_enum, default_value = "depth")]
    axis: SensitivityAxis,
    #[arg(long, default_value = "1,2,3,4")]
    values: String,
    #[arg(long, default_value_t = 50)]
    fixed_scale_mod_size: u32,
    #[arg(long, default_value_t = 3)]
    fixed_mult_depth: u32,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
}

#[derive(Clone, Copy, ValueEnum)]
enum SensitivityAxis {
    Depth,
    Scale,
}

#[derive(clap::Args)]
struct BootstrapExplorerArgs {
    #[arg(long, default_value = "1,2,3")]
    levels: String,
}

#[derive(clap::Args)]
struct CompileArgs {
    #[arg(long)]
    expr: String,
    /// Comma-separated name=value bindings, e.g. "a=2,x=3,b=1,c=5"
    #[arg(long)]
    inputs: String,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
}

#[derive(clap::Args)]
struct RunPipelineArgs {
    #[arg(long, default_value_t = 20)]
    num_samples: usize,
    #[arg(long, default_value_t = 4)]
    num_features: usize,
    #[arg(long, default_value_t = 42)]
    seed: u64,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
    /// Print each stage's name/duration/detail as it completes, instead of
    /// only in the final summary table.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    live: bool,
}

#[derive(clap::Args)]
struct PipelineMatrixArgs {
    #[arg(long, default_value = "10,50,200,1000")]
    sizes: String,
    #[arg(long, default_value_t = 4)]
    num_features: usize,
    #[arg(long, default_value_t = 42)]
    seed: u64,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
    /// Print each stage's name/duration/detail as it completes, for every
    /// pipeline in the matrix, instead of only in the final summary table.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    live: bool,
}

#[derive(clap::Args)]
struct PrecisionPlanArgs {
    #[arg(long, value_enum, default_value = "sigmoid")]
    function: PlannerFunction,
    #[arg(long, default_value_t = -4.0)]
    range_low: f64,
    #[arg(long, default_value_t = 4.0)]
    range_high: f64,
    #[arg(long, default_value_t = 1e-3)]
    target_error: f64,
    #[arg(long, default_value_t = 10)]
    max_degree: u32,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PlannerFunction {
    Sigmoid,
    Exp,
    Tanh,
}

#[derive(clap::Args)]
struct NotebookArgs {
    path: String,
    #[arg(long)]
    out: Option<String>,
}

#[derive(clap::Args)]
struct TimeTravelArgs {
    path: String,
    #[arg(long)]
    step: Option<usize>,
}

#[derive(clap::Args)]
struct GenerateDocsArgs {
    #[arg(long)]
    out: Option<String>,
}

#[derive(clap::Args)]
struct ResilientMatrixArgs {
    #[arg(long, default_value = "10,50,200")]
    sizes: String,
    #[arg(long, default_value_t = 4)]
    num_features: usize,
    #[arg(long, default_value_t = 42)]
    seed: u64,
    #[arg(long, default_value_t = 128)]
    security_bits: u32,
    #[arg(long, default_value = "/tmp/heip_checkpoint.json")]
    checkpoint: String,
    #[arg(long, default_value_t = 30)]
    timeout_secs: u64,
    #[arg(long, default_value_t = 2)]
    max_parallel: usize,
}

#[derive(clap::Args)]
struct RegressionCheckArgs {
    #[arg(long)]
    db: String,
    #[arg(long, value_enum, default_value = "ckks")]
    scheme: SchemeArg,
    #[arg(long, value_enum, default_value = "balanced")]
    preset: PresetArg,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    #[arg(long, default_value_t = 10.0)]
    threshold_pct: f64,
    /// Exit with a nonzero status if a regression is found — for CI use.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    fail_on_regression: bool,
}

#[derive(clap::Args)]
struct CommunicationAnalysisArgs {
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    #[arg(long, default_value_t = 5)]
    simulated_latency_ms: u64,
}

#[derive(clap::Args)]
struct DistributeArgs {
    /// Comma-separated worker addresses, e.g. http://127.0.0.1:9001,http://127.0.0.1:9002
    #[arg(long)]
    workers: String,
    #[arg(long, default_value = "ckks")]
    schemes: String,
    #[arg(long, default_value = "balanced")]
    presets: String,
    #[arg(long, default_value = "4,8")]
    vector_lens: String,
    #[arg(long, default_value_t = 2)]
    iterations: u32,
}

#[derive(clap::Args)]
struct CompareExperimentsArgs {
    /// Paths to 2 or 3 `run-experiment --json` report files.
    #[arg(required = true, num_args = 2..=3)]
    json_paths: Vec<String>,
}

#[derive(clap::Args)]
struct DatasetLabArgs {
    /// Path to a CSV or JSON (array-of-arrays) file. If omitted, generates
    /// synthetic data instead.
    #[arg(long)]
    path: Option<String>,
    #[arg(long, default_value_t = 4)]
    num_features: usize,
    #[arg(long, default_value_t = 10)]
    num_samples: usize,
    #[arg(long, default_value_t = 42)]
    seed: u64,
    #[arg(long, default_value_t = 0.8)]
    train_fraction: f64,
    #[arg(long, default_value_t = 3)]
    batch_size: usize,
    #[arg(long, default_value_t = 3)]
    quantize_decimals: u32,
}

#[derive(clap::Args)]
struct NoiseLabArgs {
    #[arg(long, default_value_t = 4)]
    vector_len: usize,
    #[arg(long, default_value_t = 8)]
    mult_depth: u32,
    /// Comma-separated op sequence: mul_self, add_self, rotate1.
    #[arg(long, default_value = "mul_self,rotate1,add_self,mul_self")]
    ops: String,
}

#[derive(clap::Args)]
struct DbLabArgs {
    #[arg(long, default_value_t = 8)]
    num_rows: usize,
    #[arg(long, default_value_t = 3)]
    num_fields: usize,
    #[arg(long, default_value_t = 7)]
    seed: u64,
}

#[derive(clap::Args)]
struct RunExperimentArgs {
    path: String,
}

#[derive(clap::Args)]
struct PpmlCompareArgs {
    #[arg(long, default_value_t = 4)]
    num_features: usize,
    #[arg(long, default_value_t = 4)]
    hidden_size: usize,
    #[arg(long, default_value_t = 20)]
    num_samples: usize,
    #[arg(long, default_value_t = 42)]
    seed: u64,
}

#[derive(clap::Args)]
struct AnalyzeArgs {
    #[arg(long, default_value_t = 4)]
    vector_len: usize,
    #[arg(long, default_value_t = false)]
    bootstrap: bool,
    #[arg(long)]
    dot: Option<String>,
    #[arg(long, default_value_t = false)]
    memory_profile: bool,
    #[arg(long, default_value_t = false)]
    optimize: bool,
    #[arg(long, default_value_t = false)]
    modulus_chain: bool,
    #[arg(long, default_value_t = false)]
    workload: bool,
    #[arg(long, default_value_t = false)]
    rotation_keys: bool,
    #[arg(long, default_value_t = false)]
    keyswitch: bool,
    #[arg(long, default_value_t = false)]
    error_report: bool,
    /// Saves the full trace as JSON, for `heip time-travel` to scrub
    /// through afterward.
    #[arg(long)]
    save_trace: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum SchemeArg {
    Ckks,
    Bfv,
    Bgv,
}

impl From<SchemeArg> for heip_core::SchemeKind {
    fn from(s: SchemeArg) -> Self {
        match s {
            SchemeArg::Ckks => heip_core::SchemeKind::Ckks,
            SchemeArg::Bfv => heip_core::SchemeKind::Bfv,
            SchemeArg::Bgv => heip_core::SchemeKind::Bgv,
        }
    }
}

#[derive(clap::Args)]
struct BenchEngineArgs {
    #[arg(long, value_enum, default_value = "ckks")]
    scheme: SchemeArg,
    #[arg(long, value_enum, default_value = "balanced")]
    preset: PresetArg,
    /// Comma-separated vector lengths to benchmark; each is one point on
    /// the scaling curve.
    #[arg(long, default_value = "4,8,16,32,64")]
    vector_lens: String,
    #[arg(long, default_value_t = 5)]
    iterations: u32,
    #[arg(long)]
    json: Option<String>,
    #[arg(long)]
    csv: Option<String>,
    #[arg(long)]
    sqlite: Option<String>,
    #[arg(long)]
    pdf: Option<String>,
}

#[derive(clap::Args)]
struct PpmlLinearArgs {
    #[arg(long, default_value_t = 4)]
    num_features: usize,
    #[arg(long, value_enum, default_value = "balanced")]
    preset: PresetArg,
}

#[derive(clap::Args)]
struct PpmlLogisticArgs {
    #[arg(long, default_value_t = 4)]
    num_features: usize,
    // Balanced's mult_depth (3) isn't enough for logistic regression's
    // dot_product (1 level) + degree-3 sigmoid polynomial (3 levels) = 4
    // levels needed, so this defaults deeper than ppml-linear's.
    #[arg(long, value_enum, default_value = "deep-circuit")]
    preset: PresetArg,
}

#[derive(clap::Args)]
struct PpmlNnArgs {
    #[arg(long, default_value_t = 3)]
    num_features: usize,
    #[arg(long, default_value_t = 4)]
    hidden_size: usize,
    #[arg(long, value_enum, default_value = "deep-circuit")]
    preset: PresetArg,
}

#[derive(clap::Args)]
struct ServeArgs {
    #[arg(long, default_value_t = 7878)]
    port: u16,
}

#[derive(clap::Args)]
struct ConnectArgs {
    #[arg(long, default_value = "127.0.0.1:7878")]
    server: String,
    #[arg(long, default_value_t = 2)]
    mult_depth: u32,
    #[arg(long, default_value_t = 50)]
    scale_mod_size: u32,
    #[arg(long, default_value_t = 8)]
    batch_size: u32,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
    /// Simulated one-way network delay applied before sending the request
    /// and before reading each response.
    #[arg(long, default_value_t = 0)]
    latency_ms: u64,
}

#[derive(clap::Args)]
struct RealBenchArgs {
    #[arg(long, default_value_t = 2)]
    mult_depth: u32,
    #[arg(long, default_value_t = 50)]
    scale_mod_size: u32,
    #[arg(long, default_value_t = 8)]
    batch_size: u32,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
}

#[derive(clap::Args)]
struct IntBenchArgs {
    #[arg(long, default_value_t = 2)]
    mult_depth: u32,
    #[arg(long, default_value_t = 65537)]
    plaintext_modulus: u64,
    #[arg(long, default_value_t = 8)]
    vector_len: usize,
}

fn main() {
    let cli = Cli::parse();

    // Serve/Connect use a different error type (io::Error/String, not
    // heip_core::HeipError — network failures aren't crypto failures),
    // so they report their own error and exit rather than flowing
    // through the uniform heip_core::Result<()> match below.
    match cli.command {
        Command::Serve(args) => {
            if let Err(e) = net::run_server(args.port) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::Connect(args) => {
            let req = net::ClientRequest {
                server_addr: args.server,
                mult_depth: args.mult_depth,
                scale_mod_size: args.scale_mod_size,
                batch_size: args.batch_size,
                vector_len: args.vector_len,
                latency_ms: args.latency_ms,
            };
            if let Err(e) = net::run_client(&req) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::Bench(args) => {
            if let Err(e) = run_bench(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::RunExperiment(args) => {
            if let Err(e) = run_experiment(&args.path) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::Notebook(args) => {
            if let Err(e) = run_notebook(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::Reproduce(args) => {
            if let Err(e) = run_reproduce(&args.path) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::Db(args) => {
            if let Err(e) = run_db(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::RegressionCheck(args) => {
            if let Err(e) = run_regression_check(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::DatasetLab(args) => {
            if let Err(e) = run_dataset_lab(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::CompareExperiments(args) => {
            if let Err(e) = run_compare_experiments(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::Compile(args) => {
            if let Err(e) = run_compile(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::DifferentialTest => {
            if let Err(e) = run_differential_test() {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Command::CommunicationAnalysis(args) => {
            if let Err(e) = run_communication_analysis(args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        other => {
            let result = match other {
                Command::Ckks(args) => run_ckks(args),
                Command::Bfv(args) => run_int("BFV", ContextParams::Bfv(int_params(&args)), args.vector_len),
                Command::Bgv(args) => run_int("BGV", ContextParams::Bgv(int_params(&args)), args.vector_len),
                Command::CloudSim(args) => run_cloud_sim(args),
                Command::Presets => {
                    run_presets();
                    Ok(())
                }
                Command::PpmlLinear(args) => run_ppml_linear(args),
                Command::PpmlLogistic(args) => run_ppml_logistic(args),
                Command::PpmlNn(args) => run_ppml_nn(args),
                Command::Analyze(args) => run_analyze(args),
                Command::PpmlCompare(args) => run_ppml_compare(args),
                Command::Recommend(args) => run_recommend(args),
                Command::BenchStats(args) => run_bench_stats(args),
                Command::SchemeCompare(args) => run_scheme_compare(args),
                Command::Capabilities(args) => run_capabilities(args),
                Command::Inspect(args) => run_inspect(args),
                Command::OptimizeParams(args) => run_optimize_params(args),
                Command::DbLab(args) => run_db_lab(args),
                Command::SecurityLab(args) => run_security_lab(args),
                Command::SideChannelLab(args) => run_side_channel_lab(args),
                Command::NoiseLab(args) => run_noise_lab(args),
                Command::BootstrapLab => run_bootstrap_lab(),
                Command::Distribute(args) => run_distribute(args),
                Command::DagDemo => run_dag_demo(),
                Command::RunPipeline(args) => run_pipeline_cmd(args),
                Command::PipelineMatrix(args) => run_pipeline_matrix(args),
                Command::PrivacyBudget => run_privacy_budget(),
                Command::ResilientMatrix(args) => run_resilient_matrix(args),
                Command::GenerateDocs(args) => run_generate_docs(args),
                Command::PrecisionPlan(args) => run_precision_plan(args),
                Command::ProvenanceDemo(args) => run_provenance_demo(args),
                Command::SecureDemo => run_secure_demo(),
                Command::TimeTravel(args) => run_time_travel(args),
                Command::MultiClientDemo => run_multi_client_demo(),
                Command::AnalyticsDemo => run_analytics_demo(),
                Command::ParamSweep(args) => run_param_sweep(args),
                Command::ModulusExplorer(args) => run_modulus_explorer(args),
                Command::RelinExplorer(args) => run_relin_explorer(args),
                Command::Sensitivity(args) => run_sensitivity(args),
                Command::BootstrapExplorer(args) => run_bootstrap_explorer(args),
                Command::Serve(_)
                | Command::Connect(_)
                | Command::Bench(_)
                | Command::RunExperiment(_)
                | Command::Notebook(_)
                | Command::Db(_)
                | Command::RegressionCheck(_)
                | Command::DatasetLab(_)
                | Command::CompareExperiments(_)
                | Command::Compile(_)
                | Command::DifferentialTest
                | Command::CommunicationAnalysis(_)
                | Command::Reproduce(_) => {
                    unreachable!("handled above")
                }
            };
            if let Err(e) = result {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn int_params(args: &IntBenchArgs) -> IntSchemeParams {
    IntSchemeParams {
        plaintext_modulus: args.plaintext_modulus,
        mult_depth: args.mult_depth,
        security_level: SecurityLevel::Classic128,
        ring_dim: 0,
    }
}

fn run_ckks(args: RealBenchArgs) -> heip_core::Result<()> {
    let a: Vec<f64> = (0..args.vector_len).map(|i| (i as f64 + 1.0) * 0.5).collect();
    let b: Vec<f64> = (0..args.vector_len).map(|i| (i as f64 + 1.0) * 0.25).collect();
    let scalar = 3.0_f64;

    let mut bench = Bench::new("CKKS");

    let mut ctx = bench.time("context_create", || {
        Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: args.mult_depth,
            scale_mod_size: args.scale_mod_size,
            batch_size: args.batch_size,
            security_level: SecurityLevel::Classic128,
            ring_dim: 0,
        }))
    })?;
    bench.time("key_gen", || ctx.key_gen())?;

    let ct_a = bench.time("encrypt_a", || ctx.encrypt_real(&a))?;
    let ct_b = bench.time("encrypt_b", || ctx.encrypt_real(&b))?;

    let ct_add = bench.time("add", || ctx.add(&ct_a, &ct_b))?;
    let ct_mul = bench.time("mul", || ctx.mul(&ct_a, &ct_b))?;
    let ct_scalar = bench.time("mul_scalar", || ctx.mul_scalar_real(&ct_a, scalar))?;
    let ct_dot = bench.time("dot_product", || ctx.dot_product(&ct_a, &ct_b))?;

    let dec_add = bench.time("decrypt_add", || ctx.decrypt_real(&ct_add))?;
    let dec_mul = bench.time("decrypt_mul", || ctx.decrypt_real(&ct_mul))?;
    let dec_scalar = bench.time("decrypt_scalar", || ctx.decrypt_real(&ct_scalar))?;
    let dec_dot = bench.time("decrypt_dot", || ctx.decrypt_real(&ct_dot))?;

    bench.print_timings();

    println!("\n=== CKKS correctness (encrypted vs. plaintext) ===");
    let expected_add: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    let expected_mul: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    let expected_scalar: Vec<f64> = a.iter().map(|x| x * scalar).collect();
    let expected_dot: Vec<f64> = vec![a.iter().zip(&b).map(|(x, y)| x * y).sum()];

    let tol = 1e-6;
    print_check(
        "add",
        verify::approx_eq(&expected_add, &dec_add, tol),
        &format!("max_abs_error = {:.3e}", verify::max_abs_error(&expected_add, &dec_add)),
    );
    print_check(
        "mul",
        verify::approx_eq(&expected_mul, &dec_mul, tol),
        &format!("max_abs_error = {:.3e}", verify::max_abs_error(&expected_mul, &dec_mul)),
    );
    print_check(
        "mul_scalar",
        verify::approx_eq(&expected_scalar, &dec_scalar, tol),
        &format!(
            "max_abs_error = {:.3e}",
            verify::max_abs_error(&expected_scalar, &dec_scalar)
        ),
    );
    print_check(
        "dot_product",
        verify::approx_eq(&expected_dot, &dec_dot, tol),
        &format!("max_abs_error = {:.3e}", verify::max_abs_error(&expected_dot, &dec_dot)),
    );

    println!("\n=== Ciphertext analysis ===");
    println!("ring_dimension: {}", ctx.ring_dimension());
    println!("mult_depth (configured): {}", ctx.mult_depth());
    println!(
        "ct_add:    level={} size={}B",
        ct_add.level(),
        ct_add.serialized_size()?
    );
    println!(
        "ct_mul:    level={} size={}B",
        ct_mul.level(),
        ct_mul.serialized_size()?
    );
    println!(
        "ct_scalar: level={} size={}B",
        ct_scalar.level(),
        ct_scalar.serialized_size()?
    );

    Ok(())
}

fn run_int(name: &str, params: ContextParams, vector_len: usize) -> heip_core::Result<()> {
    let a: Vec<i64> = (0..vector_len).map(|i| i as i64 + 1).collect();
    let b: Vec<i64> = (0..vector_len).map(|i| (i as i64 + 1) * 2).collect();
    let scalar: i64 = 3;

    let mut bench = Bench::new(name);

    let mut ctx = bench.time("context_create", || Context::new(params))?;
    bench.time("key_gen", || ctx.key_gen())?;

    let ct_a = bench.time("encrypt_a", || ctx.encrypt_int(&a))?;
    let ct_b = bench.time("encrypt_b", || ctx.encrypt_int(&b))?;

    let ct_add = bench.time("add", || ctx.add(&ct_a, &ct_b))?;
    let ct_mul = bench.time("mul", || ctx.mul(&ct_a, &ct_b))?;
    let ct_scalar = bench.time("mul_scalar", || ctx.mul_scalar_int(&ct_a, scalar))?;

    let dec_add = bench.time("decrypt_add", || ctx.decrypt_int(&ct_add))?;
    let dec_mul = bench.time("decrypt_mul", || ctx.decrypt_int(&ct_mul))?;
    let dec_scalar = bench.time("decrypt_scalar", || ctx.decrypt_int(&ct_scalar))?;

    bench.print_timings();

    println!("\n=== {name} correctness (encrypted vs. plaintext) ===");
    let expected_add: Vec<i64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    let expected_mul: Vec<i64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    let expected_scalar: Vec<i64> = a.iter().map(|x| x * scalar).collect();

    print_check("add", verify::exact_eq(&expected_add, &dec_add), "exact match required");
    print_check("mul", verify::exact_eq(&expected_mul, &dec_mul), "exact match required");
    print_check(
        "mul_scalar",
        verify::exact_eq(&expected_scalar, &dec_scalar),
        "exact match required",
    );

    println!("\n=== Ciphertext analysis ===");
    println!("ring_dimension: {}", ctx.ring_dimension());
    println!("mult_depth (configured): {}", ctx.mult_depth());
    println!(
        "ct_add:    level={} size={}B",
        ct_add.level(),
        ct_add.serialized_size()?
    );
    println!(
        "ct_mul:    level={} size={}B",
        ct_mul.level(),
        ct_mul.serialized_size()?
    );
    println!(
        "ct_scalar: level={} size={}B",
        ct_scalar.level(),
        ct_scalar.serialized_size()?
    );

    Ok(())
}

/// Simulates a client/server split in a single process: a "client"
/// context holds the secret key and never shares it; a "server" context
/// is reconstructed purely from a public bundle (crypto params, public
/// key, eval-mult key — no secret key) and raw ciphertext bytes, and
/// computes on them without ever being able to decrypt.
///
/// OpenFHE's eval-key registries are process-global and exclusively
/// owned by whichever key tag registered them, so a real client and
/// server (separate processes, separate registries) can stay alive
/// concurrently — but simulated in one process here, the client and
/// server contexts share a key tag and can't both be live at once. Each
/// role is scoped and dropped before the next is constructed; the
/// client's own full bundle (saved before it's dropped) is what lets it
/// come back for the final decrypt.
fn run_cloud_sim(args: RealBenchArgs) -> heip_core::Result<()> {
    let a: Vec<f64> = (0..args.vector_len).map(|i| (i as f64 + 1.0) * 0.5).collect();
    let b: Vec<f64> = (0..args.vector_len).map(|i| (i as f64 + 1.0) * 0.25).collect();

    let mut bench = Bench::new("Cloud simulation");

    println!("--- client ---");
    let (full_bundle, public_bundle, ct_a_bytes, ct_b_bytes) = {
        let mut client_ctx = bench.time("client: context_create", || {
            Context::new(ContextParams::Ckks(CkksParams {
                mult_depth: args.mult_depth,
                scale_mod_size: args.scale_mod_size,
                batch_size: args.batch_size,
                security_level: SecurityLevel::Classic128,
                ring_dim: 0,
            }))
        })?;
        bench.time("client: key_gen", || client_ctx.key_gen())?;

        let ct_a = bench.time("client: encrypt_a", || client_ctx.encrypt_real(&a))?;
        let ct_b = bench.time("client: encrypt_b", || client_ctx.encrypt_real(&b))?;

        // full_bundle (incl. secret key) never leaves this process; it's
        // only here so this same simulated "client" can come back later
        // to decrypt. public_bundle — crypto params, public key,
        // eval-mult key, no secret key — is the only thing that crosses
        // to the server.
        let full_bundle = bench.time("client: save_full bundle", || client_ctx.save_full())?;
        let public_bundle = bench.time("client: save_public bundle", || client_ctx.save_public())?;
        let ct_a_bytes = bench.time("client: serialize ct_a", || ct_a.to_bytes())?;
        let ct_b_bytes = bench.time("client: serialize ct_b", || ct_b.to_bytes())?;
        (full_bundle, public_bundle, ct_a_bytes, ct_b_bytes)
        // client_ctx dropped here, releasing its key-tag registration.
    };

    println!("--- server ---");
    let (sum_bytes, product_bytes) = {
        let server_ctx = bench.time("server: load public context", || Context::load(&public_bundle))?;
        let server_ct_a = bench.time("server: deserialize ct_a", || {
            Ciphertext::from_bytes(&ct_a_bytes, a.len())
        })?;
        let server_ct_b = bench.time("server: deserialize ct_b", || {
            Ciphertext::from_bytes(&ct_b_bytes, b.len())
        })?;

        let server_sum = bench.time("server: add", || server_ctx.add(&server_ct_a, &server_ct_b))?;
        let server_product = bench.time("server: mul", || server_ctx.mul(&server_ct_a, &server_ct_b))?;

        print_check(
            "server cannot decrypt",
            server_ctx.decrypt_real(&server_sum).is_err(),
            "decrypt on a public-only context must fail: no secret key was ever sent",
        );

        let sum_bytes = bench.time("server: serialize result", || server_sum.to_bytes())?;
        let product_bytes = bench.time("server: serialize result", || server_product.to_bytes())?;
        (sum_bytes, product_bytes)
        // server_ctx dropped here, releasing its key-tag registration.
    };

    println!("--- client ---");
    let client_ctx = bench.time("client: reload from full bundle", || Context::load(&full_bundle))?;
    let client_sum = bench.time("client: deserialize result", || {
        Ciphertext::from_bytes(&sum_bytes, a.len())
    })?;
    let client_product = bench.time("client: deserialize result", || {
        Ciphertext::from_bytes(&product_bytes, a.len())
    })?;
    let dec_sum = bench.time("client: decrypt", || client_ctx.decrypt_real(&client_sum))?;
    let dec_product = bench.time("client: decrypt", || client_ctx.decrypt_real(&client_product))?;

    bench.print_timings();

    println!("\n=== Cloud simulation correctness (encrypted vs. plaintext) ===");
    let expected_sum: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    let expected_product: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    let tol = 1e-6;
    print_check(
        "add (computed entirely server-side)",
        verify::approx_eq(&expected_sum, &dec_sum, tol),
        &format!("max_abs_error = {:.3e}", verify::max_abs_error(&expected_sum, &dec_sum)),
    );
    print_check(
        "mul (computed entirely server-side)",
        verify::approx_eq(&expected_product, &dec_product, tol),
        &format!(
            "max_abs_error = {:.3e}",
            verify::max_abs_error(&expected_product, &dec_product)
        ),
    );

    Ok(())
}

fn run_presets() {
    println!("{:<14} {:<9} {:<9} {:<12} {:<20} description", "preset", "depth", "security", "ring_dim", "est. ct size");
    for preset in [
        heip_core::Preset::FastDemo,
        heip_core::Preset::Balanced,
        heip_core::Preset::DeepCircuit,
        heip_core::Preset::HighSecurity,
    ] {
        let ctx = match Context::new(ContextParams::Ckks(preset.ckks())) {
            Ok(ctx) => ctx,
            Err(e) => {
                eprintln!("{preset:?}: failed to construct context: {e}");
                continue;
            }
        };
        let est = ctx.estimate();
        println!(
            "{:<14} {:<9} {:<9} {:<12} {:<20} {}",
            format!("{preset:?}"),
            est.mult_depth,
            format!("{}-bit", est.security_bits),
            est.ring_dimension,
            format!("~{} KB", est.estimated_ciphertext_bytes / 1024),
            preset.description(),
        );
    }
}

/// Encrypted linear regression inference: a "server" holding a plaintext
/// model predicts on a client's encrypted feature vector. Demonstrates
/// the PPML pattern from the spec — compare plaintext vs. encrypted
/// inference for accuracy and latency (memory: see ciphertext sizes).
fn run_ppml_linear(args: PpmlLinearArgs) -> heip_core::Result<()> {
    let preset: heip_core::Preset = args.preset.into();
    let weights: Vec<f64> = (0..args.num_features).map(|i| 0.1 * (i as f64 + 1.0)).collect();
    let bias = 0.75;
    let model = LinearRegression::new(weights, bias);

    let features: Vec<f64> = (0..args.num_features).map(|i| (i as f64 + 1.0) * 0.3).collect();

    let mut bench = Bench::new("PPML: Linear Regression");

    let plaintext_prediction = bench.time("plaintext: predict", || {
        Ok::<_, heip_core::HeipError>(model.predict_plaintext(&features))
    })?;

    let mut ctx = bench.time("encrypted: context_create", || {
        Context::new(ContextParams::Ckks(preset.ckks()))
    })?;
    bench.time("encrypted: key_gen", || ctx.key_gen())?;

    let x_ct = bench.time("encrypted: client encrypts features", || ctx.encrypt_real(&features))?;
    let result_ct = bench.time("encrypted: server predicts", || model.predict_encrypted(&ctx, &x_ct))?;
    let decoded = bench.time("encrypted: client decrypts", || ctx.decrypt_real(&result_ct))?;
    let encrypted_prediction = decoded[0];

    bench.print_timings();

    println!("\n=== PPML linear regression: plaintext vs. encrypted ===");
    println!("plaintext prediction:  {plaintext_prediction:.4}");
    println!("encrypted prediction:  {encrypted_prediction:.4}");
    print_check(
        "prediction accuracy",
        (plaintext_prediction - encrypted_prediction).abs() < 1e-6,
        &format!("abs_error = {:.3e}", (plaintext_prediction - encrypted_prediction).abs()),
    );

    println!("\n=== Cost of privacy ===");
    println!("plaintext input:   {} bytes ({} f64 features)", args.num_features * 8, args.num_features);
    println!("encrypted input:   {} bytes (ciphertext)", x_ct.serialized_size()?);
    println!(
        "remaining mult depth after inference: {}",
        ctx.remaining_depth(&result_ct)
    );

    Ok(())
}

/// Encrypted logistic regression inference. Same shape as
/// `run_ppml_linear`, but the plaintext/encrypted comparison is against
/// an approximation (the polynomial sigmoid), not an exact match — the
/// printed accuracy check uses a looser tolerance to reflect that.
fn run_ppml_logistic(args: PpmlLogisticArgs) -> heip_core::Result<()> {
    let preset: heip_core::Preset = args.preset.into();
    let weights: Vec<f64> = (0..args.num_features)
        .map(|i| 0.3 * (i as f64 + 1.0) * if i % 2 == 0 { 1.0 } else { -1.0 })
        .collect();
    let bias = -0.2;
    let model = LogisticRegression::new(weights, bias);

    let features: Vec<f64> = (0..args.num_features).map(|i| (i as f64 + 1.0) * 0.4 - 1.0).collect();

    let mut bench = Bench::new("PPML: Logistic Regression");

    let plaintext_prediction = bench.time("plaintext: predict", || {
        Ok::<_, heip_core::HeipError>(model.predict_plaintext(&features))
    })?;

    let mut ctx = bench.time("encrypted: context_create", || {
        Context::new(ContextParams::Ckks(preset.ckks()))
    })?;
    bench.time("encrypted: key_gen", || ctx.key_gen())?;

    let x_ct = bench.time("encrypted: client encrypts features", || ctx.encrypt_real(&features))?;
    let result_ct = bench.time("encrypted: server predicts", || model.predict_encrypted(&ctx, &x_ct))?;
    let decoded = bench.time("encrypted: client decrypts", || ctx.decrypt_real(&result_ct))?;
    let encrypted_prediction = decoded[0];

    bench.print_timings();

    println!("\n=== PPML logistic regression: plaintext (exact sigmoid) vs. encrypted (polynomial approx) ===");
    println!("plaintext prediction:  {plaintext_prediction:.4}");
    println!("encrypted prediction:  {encrypted_prediction:.4}");
    print_check(
        "prediction accuracy",
        (plaintext_prediction - encrypted_prediction).abs() < 0.05,
        &format!(
            "abs_error = {:.3e} (polynomial sigmoid approximation, not exact)",
            (plaintext_prediction - encrypted_prediction).abs()
        ),
    );

    println!("\n=== Cost of privacy ===");
    println!("plaintext input:   {} bytes ({} f64 features)", args.num_features * 8, args.num_features);
    println!("encrypted input:   {} bytes (ciphertext)", x_ct.serialized_size()?);
    println!(
        "remaining mult depth after inference: {}",
        ctx.remaining_depth(&result_ct)
    );

    Ok(())
}

/// Encrypted 2-layer neural network inference: a fixed (untrained)
/// hidden-layer -> sigmoid -> output-layer topology, to demonstrate
/// chaining multiple encrypted layers rather than to model anything.
fn run_ppml_nn(args: PpmlNnArgs) -> heip_core::Result<()> {
    let preset: heip_core::Preset = args.preset.into();

    let hidden_weights: Vec<Vec<f64>> = (0..args.hidden_size)
        .map(|h| {
            (0..args.num_features)
                .map(|i| 0.2 * ((h + i + 1) as f64) * if (h + i) % 2 == 0 { 1.0 } else { -1.0 })
                .collect()
        })
        .collect();
    let hidden_biases: Vec<f64> = (0..args.hidden_size).map(|h| 0.05 * (h as f64)).collect();
    let hidden = DenseLayer::new(hidden_weights, hidden_biases, Activation::Sigmoid);

    let output_weights = vec![(0..args.hidden_size).map(|h| 0.5 - 0.1 * h as f64).collect()];
    let output = DenseLayer::new(output_weights, vec![0.1], Activation::Linear);

    let net = NeuralNet::new(vec![hidden, output]);

    let features: Vec<f64> = (0..args.num_features).map(|i| (i as f64 + 1.0) * 0.3 - 0.5).collect();

    let mut bench = Bench::new("PPML: Neural Network (dense -> sigmoid -> dense)");

    let plaintext_prediction = bench.time("plaintext: predict", || {
        Ok::<_, heip_core::HeipError>(net.predict_plaintext(&features))
    })?;

    let mut ctx = bench.time("encrypted: context_create", || {
        Context::new(ContextParams::Ckks(preset.ckks()))
    })?;
    bench.time("encrypted: key_gen", || ctx.key_gen())?;

    let x_ct = bench.time("encrypted: client encrypts features", || ctx.encrypt_real(&features))?;
    let result_cts = bench.time("encrypted: server predicts", || net.predict_encrypted(&ctx, &x_ct))?;
    let decoded: Vec<f64> = result_cts
        .iter()
        .map(|ct| ctx.decrypt_real(ct).map(|v| v[0]))
        .collect::<heip_core::Result<_>>()?;

    bench.print_timings();

    println!("\n=== PPML neural net: plaintext vs. encrypted ===");
    for (i, (p, e)) in plaintext_prediction.iter().zip(&decoded).enumerate() {
        println!("output[{i}]: plaintext={p:.4}  encrypted={e:.4}  abs_error={:.3e}", (p - e).abs());
    }
    let all_close = plaintext_prediction
        .iter()
        .zip(&decoded)
        .all(|(p, e)| (p - e).abs() < 0.05);
    print_check(
        "prediction accuracy (all outputs)",
        all_close,
        "polynomial sigmoid approximation compounds across the hidden layer, not exact",
    );

    println!("\n=== Cost of privacy ===");
    println!("plaintext input:   {} bytes ({} f64 features)", args.num_features * 8, args.num_features);
    println!("encrypted input:   {} bytes (ciphertext)", x_ct.serialized_size()?);
    for (i, ct) in result_cts.iter().enumerate() {
        println!(
            "output[{i}]: level={} remaining mult depth={}",
            ct.level(),
            ctx.remaining_depth(ct)
        );
    }

    Ok(())
}

fn run_scheme_compare(args: SchemeCompareArgs) -> heip_core::Result<()> {
    let cmp = heip_bench::scheme_compare::compare_schemes(args.preset.into(), args.vector_len, args.iterations)?;
    println!("{}", heip_bench::scheme_compare::render_table(&cmp));
    Ok(())
}

fn run_capabilities(args: CapabilitiesArgs) -> heip_core::Result<()> {
    if let (Some(scheme), Some(op)) = (args.scheme, &args.check_op) {
        match heip_advisor::capabilities::validate_operation(scheme.into(), op) {
            Ok(()) => println!("'{op}' is supported on {:?}", heip_core::SchemeKind::from(scheme)),
            Err(msg) => println!("not supported: {msg}"),
        }
        return Ok(());
    }
    println!("{}", heip_advisor::capabilities::render_matrix());
    Ok(())
}

fn run_inspect(args: InspectArgs) -> heip_core::Result<()> {
    let scheme: heip_core::SchemeKind = args.scheme.into();
    let preset: heip_core::Preset = args.preset.into();

    let params = match scheme {
        heip_core::SchemeKind::Ckks => ContextParams::Ckks(CkksParams {
            mult_depth: args.mult_depth.unwrap_or(preset.ckks().mult_depth),
            batch_size: args.batch_size.unwrap_or(preset.ckks().batch_size),
            ..preset.ckks()
        }),
        heip_core::SchemeKind::Bfv => ContextParams::Bfv(heip_core::IntSchemeParams {
            mult_depth: args.mult_depth.unwrap_or(preset.int_scheme().mult_depth),
            ..preset.int_scheme()
        }),
        heip_core::SchemeKind::Bgv => ContextParams::Bgv(heip_core::IntSchemeParams {
            mult_depth: args.mult_depth.unwrap_or(preset.int_scheme().mult_depth),
            ..preset.int_scheme()
        }),
    };

    println!("\n=== Parameters ===");
    println!("{params:#?}");

    let ctx = Context::new(params.clone())?;
    let est = ctx.estimate();
    println!("\n=== Sizing estimate ===");
    println!(
        "scheme={:?}  ring_dimension={}  mult_depth={}  security_bits={}  est_fresh_ciphertext_bytes={}",
        est.scheme, est.ring_dimension, est.mult_depth, est.security_bits, est.estimated_ciphertext_bytes
    );

    println!("\n=== Capability row ===");
    let cap = heip_advisor::capabilities::capabilities(scheme);
    println!(
        "integer_math={}  approx_math={}  simd={}  precision={}  bootstrap={}",
        cap.integer_math, cap.approx_math, cap.simd, cap.precision, cap.supports_bootstrap
    );

    println!("\n=== Compatibility check ===");
    let issues = heip_advisor::validate::validate(&params);
    println!("{}", heip_advisor::validate::render_text(&issues));

    Ok(())
}

fn run_reproduce(path: &str) -> heip_experiment::Result<()> {
    println!("=== run 1 ===");
    let spec = heip_experiment::load(path)?;
    let run1 = heip_experiment::run(&spec)?;

    println!("\n=== run 2 (re-running from the same spec/seed) ===");
    let run2 = heip_experiment::run(&spec)?;

    let mut mismatches = Vec::new();
    if run1.ml_comparisons.len() != run2.ml_comparisons.len() {
        mismatches.push("different number of ML comparisons between runs".to_string());
    }
    for (a, b) in run1.ml_comparisons.iter().zip(&run2.ml_comparisons) {
        if a.model != b.model {
            mismatches.push(format!("model mismatch: {} vs {}", a.model, b.model));
            continue;
        }
        if (a.accuracy_plaintext - b.accuracy_plaintext).abs() > 1e-12 || (a.accuracy_encrypted - b.accuracy_encrypted).abs() > 1e-12 {
            mismatches.push(format!(
                "{}: accuracy differs between runs ({} vs {}, {} vs {})",
                a.model, a.accuracy_plaintext, b.accuracy_plaintext, a.accuracy_encrypted, b.accuracy_encrypted
            ));
        }
    }

    println!("\n=== Reproducibility check ===");
    if mismatches.is_empty() {
        println!("PASS: both runs produced bit-identical ML comparison accuracy figures (seed={})", spec.dataset.seed);
    } else {
        println!("FAIL:");
        for m in &mismatches {
            println!("  - {m}");
        }
    }

    Ok(())
}

fn run_bench_stats(args: BenchStatsArgs) -> heip_core::Result<()> {
    let stats = heip_bench::stats::run_op_stats(
        args.scheme.into(),
        args.preset.into(),
        args.vector_len,
        &args.op,
        args.iterations,
        args.warmup,
    )?;
    println!("\n=== Timing statistics ===");
    println!("{}", heip_bench::stats::render_text(&stats));
    Ok(())
}

fn run_recommend(args: RecommendArgs) -> heip_core::Result<()> {
    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        256 => heip_advisor::TargetSecurityBits::Bits256,
        other => {
            return Err(heip_core::HeipError::InvalidParameter(format!(
                "unsupported security_bits {other} (expected 128, 192, or 256)"
            )))
        }
    };
    let req = heip_advisor::WorkloadRequirements {
        scheme: args.scheme.into(),
        vector_len: args.vector_len,
        mult_depth_needed: args.mult_depth,
        target_security,
        plaintext_modulus: args.plaintext_modulus,
    };
    let rec = heip_advisor::recommend(&req)?;

    println!("\n=== Parameter recommendation ===");
    println!("{:#?}", rec.params);
    println!(
        "\nestimate: scheme={:?} ring_dimension={} mult_depth={} security_bits={} est_ciphertext_bytes={}",
        rec.estimate.scheme, rec.estimate.ring_dimension, rec.estimate.mult_depth, rec.estimate.security_bits, rec.estimate.estimated_ciphertext_bytes
    );
    println!("\nnotes:");
    for note in &rec.notes {
        println!("  - {note}");
    }

    let issues = heip_advisor::validate::validate(&rec.params);
    println!("\ncompatibility check:");
    println!("{}", heip_advisor::validate::render_text(&issues));

    Ok(())
}

fn run_optimize_params(args: OptimizeParamsArgs) -> heip_core::Result<()> {
    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        256 => heip_advisor::TargetSecurityBits::Bits256,
        other => {
            return Err(heip_core::HeipError::InvalidParameter(format!(
                "unsupported security_bits {other} (expected 128, 192, or 256)"
            )))
        }
    };
    let spec = heip_advisor::optimize::WorkloadSpec {
        scheme: args.scheme.into(),
        vector_len: args.vector_len,
        mult_depth_needed: args.mult_depth,
        target_security,
        target_precision_bits: args.target_precision_bits,
        compare_higher_security: args.compare_higher_security,
        plaintext_modulus: args.plaintext_modulus,
    };
    println!("\n=== Parameter search ===");
    let result = heip_advisor::optimize::search(&spec);
    println!("{}", heip_advisor::optimize::render_text(&result));
    Ok(())
}

fn splitmix64_unit(seed: u64, index: u64) -> f64 {
    let mut z = seed.wrapping_add(index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> 11) as f64 / (1u64 << 53) as f64
}

fn run_db_lab(args: DbLabArgs) -> heip_core::Result<()> {
    let num_fields = args.num_fields.max(1);
    let rows: Vec<Vec<f64>> = (0..args.num_rows)
        .map(|r| (0..num_fields).map(|f| (splitmix64_unit(args.seed, (r * num_fields + f) as u64) * 10.0 * 10.0).round() / 10.0).collect())
        .collect();
    let query: Vec<f64> = (0..num_fields).map(|f| (splitmix64_unit(args.seed.wrapping_add(0x51), f as u64) * 10.0 * 10.0).round() / 10.0).collect();

    println!("\n=== Encrypted database laboratory ===");
    println!("table: {} rows x {} fields", rows.len(), num_fields);
    for (i, r) in rows.iter().enumerate() {
        println!("  row[{i}] = {r:?}");
    }
    println!("query = {query:?}");

    let batch_size = num_fields.max(2).next_power_of_two() as u32;
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams { mult_depth: 5, scale_mod_size: 50, batch_size, ..Default::default() }))?;
    ctx.key_gen()?;

    let table = heip_algorithms::database::encrypt_table(&ctx, &rows)?;

    println!("\n-- aggregation (per-field sum) --");
    for field in 0..num_fields {
        let plain = heip_algorithms::database::aggregate_sum_plaintext(&rows, field);
        let ct = heip_algorithms::database::aggregate_sum_encrypted(&ctx, &table, field)?;
        let got = ctx.decrypt_real(&ct)?[field];
        println!("  field[{field}]: plaintext={plain:.4} encrypted={got:.4}");
    }

    println!("\n-- nearest-neighbor distance search --");
    let query_ct = ctx.encrypt_real(&query)?;
    let distances_ct = heip_algorithms::database::distance_search_encrypted(&ctx, &table, &query_ct)?;
    let (expected_idx, expected_dist) = heip_algorithms::database::nearest_row_plaintext(&rows, &query);
    let mut best = (usize::MAX, f64::MAX);
    for (i, ct) in distances_ct.iter().enumerate() {
        let d = ctx.decrypt_real(ct)?[0];
        println!("  row[{i}] squared_distance={d:.4}");
        if d < best.1 {
            best = (i, d);
        }
    }
    println!("  nearest (encrypted, client-decrypted): row[{}] dist={:.4}", best.0, best.1);
    println!("  nearest (plaintext reference):         row[{expected_idx}] dist={expected_dist:.4}");

    println!("\n-- linear scoring --");
    let weights: Vec<f64> = (0..num_fields).map(|_| 1.0 / num_fields as f64).collect();
    let scores_ct = heip_algorithms::database::scoring_encrypted(&ctx, &table, &weights)?;
    let scores_plain = heip_algorithms::database::scoring_plaintext(&rows, &weights);
    for (i, ct) in scores_ct.iter().enumerate() {
        let got = ctx.decrypt_real(ct)?[0];
        println!("  row[{i}]: plaintext={:.4} encrypted={got:.4}", scores_plain[i]);
    }

    println!("\n-- approximate soft filter (score > mean score) --");
    let mean_score = scores_plain.iter().sum::<f64>() / scores_plain.len() as f64;
    let scaled_weights: Vec<f64> = weights.iter().map(|w| w * 0.1).collect();
    let scaled_threshold = mean_score * 0.1;
    let filtered_ct = heip_algorithms::database::soft_filter_encrypted(&ctx, &table, &scaled_weights, scaled_threshold, 1.0)?;
    let filtered_plain = heip_algorithms::database::soft_filter_plaintext(&rows, &scaled_weights, scaled_threshold, 1.0);
    for (i, ct) in filtered_ct.iter().enumerate() {
        let got = ctx.decrypt_real(ct)?[0];
        println!("  row[{i}]: plaintext_poly={:.4} encrypted={got:.4} (match confidence, not exact boolean)", filtered_plain[i]);
    }

    println!("\n-- limitations (read this before trusting the demo above) --");
    for l in heip_algorithms::database::limitations() {
        println!("  - {l}");
    }

    Ok(())
}

fn run_security_lab(args: SecurityLabArgs) -> heip_core::Result<()> {
    let scheme: heip_core::SchemeKind = args.scheme.into();
    let preset: heip_core::Preset = args.preset.into();
    let params = match scheme {
        heip_core::SchemeKind::Ckks => ContextParams::Ckks(preset.ckks()),
        heip_core::SchemeKind::Bfv => ContextParams::Bfv(preset.int_scheme()),
        heip_core::SchemeKind::Bgv => ContextParams::Bgv(preset.int_scheme()),
    };
    println!("\n=== HE Security & Threat Analysis ===");
    println!("scheme={scheme:?} preset={preset:?}");
    let findings = heip_advisor::security_lab::analyze(&params);
    println!("{}", heip_advisor::security_lab::render_text(&findings));
    Ok(())
}

fn run_side_channel_lab(args: SideChannelLabArgs) -> heip_core::Result<()> {
    println!("\n=== Side-channel research mode ===");
    println!("(educational: measures timing, does not attempt key recovery)");
    let report = heip_analysis::side_channel::run(&args.op, args.vector_len, args.trials, args.warmup)?;
    println!("{}", heip_analysis::side_channel::render_text(&report));
    Ok(())
}

fn run_noise_lab(args: NoiseLabArgs) -> heip_core::Result<()> {
    let slots = args.vector_len.max(2).next_power_of_two();
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth: args.mult_depth,
        scale_mod_size: 50,
        batch_size: slots as u32,
        security_level: SecurityLevel::Classic128,
        ring_dim: 0,
    }))?;
    ctx.key_gen()?;
    ctx.gen_rotation_keys(&[1])?;

    let ops: Vec<String> = args.ops.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let values: Vec<f64> = (0..slots).map(|i| (i as f64 + 1.0) * 0.1).collect();

    println!("\n=== Noise/error laboratory ===");
    println!("initial values = {values:?}");
    let steps = heip_analysis::noise_lab::run(&ctx, &values, &ops)?;
    println!("{}", heip_analysis::noise_lab::render_text(&steps));
    Ok(())
}

fn run_bootstrap_lab() -> heip_core::Result<()> {
    println!("\n=== Bootstrapping laboratory ===");
    println!("building a bootstrap-capable context — not secure parameters, just fast for a demo...");
    let report = heip_analysis::bootstrap_lab::run()?;
    println!("{}", heip_analysis::bootstrap_lab::render_text(&report));
    Ok(())
}

fn run_dataset_lab(args: DatasetLabArgs) -> heip_experiment::Result<()> {
    println!("\n=== Dataset laboratory ===");
    let mut ds = match &args.path {
        Some(path) if path.ends_with(".json") => {
            println!("loading JSON: {path}");
            heip_experiment::dataset::load_json(path)?
        }
        Some(path) => {
            println!("loading CSV: {path}");
            heip_experiment::dataset::load_csv(path)?
        }
        None => {
            println!("no --path given: generating synthetic data (num_features={} num_samples={} seed={})", args.num_features, args.num_samples, args.seed);
            heip_experiment::dataset::synthetic(args.num_features, args.num_samples, args.seed)
        }
    };
    println!("loaded {} rows x {} columns: {:?}", ds.rows.len(), ds.num_columns(), ds.column_names);
    println!("sample row[0] before preprocessing: {:?}", ds.rows.first());

    let steps = vec![
        heip_experiment::dataset::normalize_zscore(&mut ds),
        heip_experiment::dataset::scale_minmax(&mut ds),
        heip_experiment::dataset::quantize(&mut ds, args.quantize_decimals),
    ];
    println!("\n{}", heip_experiment::dataset::render_steps(&steps));
    println!("sample row[0] after preprocessing: {:?}", ds.rows.first());

    let (train, test) = heip_experiment::dataset::train_test_split(&ds, args.train_fraction, args.seed);
    println!(
        "\ntrain/test split (train_fraction={}, seed={}): {} train rows, {} test rows",
        args.train_fraction,
        args.seed,
        train.rows.len(),
        test.rows.len()
    );

    let batches = heip_experiment::dataset::batch(&train, args.batch_size);
    println!("batched train set into {} batches of up to {} rows", batches.len(), args.batch_size);
    if let Some(first) = batches.first() {
        println!("batch[0] ({} rows): {:?}", first.len(), first);
    }

    Ok(())
}

/// Parses a comma-separated list of numbers, e.g. `--mult-depths 1,2,3`.
/// Unlike a bare `filter_map(...).ok())`, a malformed entry is a hard
/// error (naming the flag and the bad entry) rather than silently
/// dropped — a typo in one entry of a sweep/matrix argument should fail
/// loudly instead of quietly shrinking the requested run.
fn parse_comma_list<T>(s: &str, flag: &str) -> Result<Vec<T>, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    s.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.parse::<T>().map_err(|e| format!("invalid --{flag} entry '{entry}': {e}")))
        .collect()
}

fn security_level_from_bits(bits: u32) -> heip_core::Result<SecurityLevel> {
    match bits {
        128 => Ok(SecurityLevel::Classic128),
        192 => Ok(SecurityLevel::Classic192),
        256 => Ok(SecurityLevel::Classic256),
        other => Err(heip_core::HeipError::InvalidParameter(format!("unsupported security_bits {other} (expected 128, 192, or 256)"))),
    }
}

fn run_param_sweep(args: ParamSweepArgs) -> heip_core::Result<()> {
    let mult_depths: Vec<u32> = parse_comma_list(&args.mult_depths, "mult-depths").map_err(heip_core::HeipError::InvalidParameter)?;
    let scale_mod_sizes: Vec<u32> = parse_comma_list(&args.scale_mod_sizes, "scale-mod-sizes").map_err(heip_core::HeipError::InvalidParameter)?;
    let security_bits: Vec<u32> = parse_comma_list(&args.security_bits, "security-bits").map_err(heip_core::HeipError::InvalidParameter)?;
    let security_levels: Vec<SecurityLevel> = security_bits.iter().map(|&b| security_level_from_bits(b)).collect::<heip_core::Result<Vec<_>>>()?;

    println!("\n=== Parameter sweep ===");
    println!("mult_depths={mult_depths:?} scale_mod_sizes={scale_mod_sizes:?} security_bits={:?}", args.security_bits);
    let points = heip_advisor::sweep::sweep(&mult_depths, &scale_mod_sizes, &security_levels, args.vector_len);
    println!("{}", heip_advisor::sweep::render_table(&points));

    let frontier = heip_advisor::sweep::pareto_frontier_min_min(&points, |p| p.ciphertext_bytes as f64, |p| p.mul_ns as f64);
    println!("{}", heip_advisor::sweep::render_pareto(&points, &frontier, "ciphertext_bytes", "mul_latency"));
    Ok(())
}

fn run_modulus_explorer(args: ModulusExplorerArgs) -> heip_core::Result<()> {
    let security_level = security_level_from_bits(args.security_bits)?;
    println!("\n=== Modulus-chain / RNS decomposition explorer ===");
    let explanation = heip_advisor::modulus_explorer::explain_ckks(args.mult_depth, args.scale_mod_size, security_level)?;
    println!("{}", heip_advisor::modulus_explorer::render_text(&explanation));
    Ok(())
}

fn run_relin_explorer(args: RelinExplorerArgs) -> heip_core::Result<()> {
    let security_level = security_level_from_bits(args.security_bits)?;
    println!("\n=== Relinearization analysis ===");
    let analysis = heip_advisor::relin_explorer::analyze(args.mult_depth, security_level)?;
    println!("{}", heip_advisor::relin_explorer::render_text(&analysis));
    Ok(())
}

fn run_sensitivity(args: SensitivityArgs) -> heip_core::Result<()> {
    let security_level = security_level_from_bits(args.security_bits)?;
    let values: Vec<u32> = parse_comma_list(&args.values, "values").map_err(heip_core::HeipError::InvalidParameter)?;

    println!("\n=== Sensitivity analysis ===");
    let points = match args.axis {
        SensitivityAxis::Depth => {
            println!("varying mult_depth over {values:?}, scale_mod_size={} fixed", args.fixed_scale_mod_size);
            heip_advisor::sweep::sensitivity_over_depth(&values, args.fixed_scale_mod_size, security_level, args.vector_len)
        }
        SensitivityAxis::Scale => {
            println!("varying scale_mod_size over {values:?}, mult_depth={} fixed", args.fixed_mult_depth);
            heip_advisor::sweep::sensitivity_over_scale(args.fixed_mult_depth, &values, security_level, args.vector_len)
        }
    };
    println!("{}", heip_advisor::sweep::render_table(&points));
    Ok(())
}

fn run_compile(args: CompileArgs) -> Result<(), heip_compiler::CompileError> {
    let mut bindings = std::collections::HashMap::new();
    for pair in args.inputs.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').ok_or_else(|| heip_compiler::CompileError::from(heip_core::HeipError::InvalidParameter(format!("invalid binding '{pair}', expected name=value"))))?;
        let value: f64 = value.trim().parse().map_err(|_| heip_compiler::CompileError::from(heip_core::HeipError::InvalidParameter(format!("invalid number in binding '{pair}'"))))?;
        bindings.insert(name.trim().to_string(), value);
    }

    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        256 => heip_advisor::TargetSecurityBits::Bits256,
        other => return Err(heip_core::HeipError::InvalidParameter(format!("unsupported security_bits {other} (expected 128, 192, or 256)")).into()),
    };

    println!("\n=== HE Compiler ===");
    println!("source: {}", args.expr);
    let program = heip_compiler::compile(&args.expr, target_security)?;

    println!("\n{}", program.graph.render_text());
    println!("{}", heip_compiler::params::render_text(&program.requirements));
    println!("{}", heip_compiler::optimize::render_text(&program.suggestions));

    println!("recommended parameters:");
    println!("{:#?}", program.recommendation.params);
    for note in &program.recommendation.notes {
        println!("  - {note}");
    }

    let mut ctx = Context::new(program.recommendation.params.clone())?;
    ctx.key_gen()?;

    println!("\nbindings: {bindings:?}");
    let (decoded, expected) = program.run(&mut ctx, &bindings)?;
    println!("encrypted result: {decoded:.6}");
    println!("plaintext result: {expected:.6}");
    println!("abs error:        {:.3e}", (decoded - expected).abs());

    Ok(())
}

fn run_bootstrap_explorer(args: BootstrapExplorerArgs) -> heip_core::Result<()> {
    let levels: Vec<u32> = parse_comma_list(&args.levels, "levels").map_err(heip_core::HeipError::InvalidParameter)?;
    println!("\n=== Bootstrapping parameter explorer ===");
    println!("building bootstrap-capable contexts — not secure parameters, just fast for exploration...");
    let points = heip_advisor::bootstrap_explorer::explore(&levels);
    println!("{}", heip_advisor::bootstrap_explorer::render_text(&points));
    Ok(())
}

fn run_dag_demo() -> heip_core::Result<()> {
    println!("\n=== Computation DAG demo ===");
    let slots = 4u32;
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams { mult_depth: 3, scale_mod_size: 50, batch_size: slots, security_level: SecurityLevel::Classic128, ring_dim: 0 }))?;
    ctx.key_gen()?;
    ctx.gen_rotation_keys(&[1])?;

    let mut tracer = heip_analysis::dag::DagTracer::new(&ctx);
    let values: Vec<f64> = (0..slots).map(|i| (i as f64 + 1.0) * 0.1).collect();

    let input = tracer.input(&values)?;
    let multiply = tracer.mul(&input, &input)?;
    let rotate = tracer.rotate(&input, 1)?;
    let add = tracer.add(&multiply, &rotate)?;

    let dag = tracer.dag();
    println!("{}", heip_analysis::dag::render_text(&dag, add.id));

    println!("--- inspect(node[{}]) ---", multiply.id);
    if let Some(detail) = heip_analysis::dag::inspect(&dag, multiply.id) {
        println!("{detail}");
    }

    println!("\n--- DAG optimizer ---");
    let suggestions = heip_analysis::dag::optimize(&dag, add.id);
    for s in &suggestions {
        println!("  [{}] {}", s.category, s.message);
    }

    let decoded = ctx.decrypt_real(&add.ct)?;
    println!("\ndecoded output: {:?}", &decoded[..slots as usize]);
    Ok(())
}

fn run_distribute(args: DistributeArgs) -> heip_core::Result<()> {
    let workers: Vec<String> = args.workers.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if workers.is_empty() {
        return Err(heip_core::HeipError::InvalidParameter("--workers must list at least one http://host:port address".to_string()));
    }
    let schemes: Vec<String> = args.schemes.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let presets: Vec<String> = args.presets.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let vector_lens: Vec<usize> = parse_comma_list(&args.vector_lens, "vector-lens").map_err(heip_core::HeipError::InvalidParameter)?;

    println!("\n=== Distributed experiments ===");
    println!("workers: {workers:?}");
    println!("job matrix: {} schemes x {} presets x {} vector_lens = {} jobs", schemes.len(), presets.len(), vector_lens.len(), schemes.len() * presets.len() * vector_lens.len());

    let (results, wall_time) = distribute::run_matrix(&workers, &schemes, &presets, &vector_lens, args.iterations);
    println!("{}", distribute::render_text(&results, wall_time));
    Ok(())
}

fn run_pipeline_cmd(args: RunPipelineArgs) -> heip_core::Result<()> {
    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        _ => heip_advisor::TargetSecurityBits::Bits256,
    };
    println!("\n=== Pipeline ===");
    let config = heip_experiment::pipeline::PipelineConfig { num_samples: args.num_samples, num_features: args.num_features, seed: args.seed, target_security };
    let result = if args.live {
        heip_experiment::pipeline::run_pipeline_with_telemetry(&config, |stage| {
            println!("  [live] {:<20} {:>10.2}ms  {}", stage.name, stage.duration_ns as f64 / 1e6, stage.detail);
        })?
    } else {
        heip_experiment::pipeline::run_pipeline(&config)?
    };
    println!("{}", heip_experiment::pipeline::render_text(&result));
    Ok(())
}

fn run_pipeline_matrix(args: PipelineMatrixArgs) -> heip_core::Result<()> {
    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        _ => heip_advisor::TargetSecurityBits::Bits256,
    };
    let sizes: Vec<usize> = parse_comma_list(&args.sizes, "sizes").map_err(heip_core::HeipError::InvalidParameter)?;
    println!("\n=== Pipeline matrix (dataset-scale) ===");
    println!("sizes: {sizes:?} (each a real, independent, fully-verified pipeline run — not extrapolated)");
    let results = if args.live {
        sizes
            .iter()
            .map(|&num_samples| {
                println!(" -- num_samples={num_samples} --");
                let config = heip_experiment::pipeline::PipelineConfig { num_samples, num_features: args.num_features, seed: args.seed, target_security };
                heip_experiment::pipeline::run_pipeline_with_telemetry(&config, |stage| {
                    println!("  [live] {:<20} {:>10.2}ms  {}", stage.name, stage.duration_ns as f64 / 1e6, stage.detail);
                })
            })
            .collect::<heip_core::Result<Vec<_>>>()?
    } else {
        heip_experiment::pipeline::run_pipeline_matrix(&sizes, args.num_features, args.seed, target_security)?
    };
    println!("{}", heip_experiment::pipeline::render_matrix_text(&results));
    Ok(())
}

fn run_communication_analysis(args: CommunicationAnalysisArgs) -> Result<(), String> {
    println!("\n=== Communication analysis ===");
    let breakdown = communication::run_analysis(args.vector_len, args.simulated_latency_ms)?;
    println!("{}", communication::render_text(&breakdown));
    Ok(())
}

fn run_privacy_budget() -> heip_core::Result<()> {
    println!("\n=== Privacy budget / leakage visualization ===");
    let items = heip_advisor::privacy_budget::analyze();
    println!("{}", heip_advisor::privacy_budget::render_text(&items));
    Ok(())
}

fn run_multi_client_demo() -> heip_core::Result<()> {
    println!("\n=== Multi-client HE lab ===");
    println!("phase 1: coordinator generates keys");
    let (full_bundle, public_bundle) = heip_algorithms::multi_client::setup(ContextParams::Ckks(CkksParams { mult_depth: 1, batch_size: 2, ..Default::default() }))?;

    println!("phase 2: clients encrypt, server aggregates (shared public context, coordinator's context not alive right now)");
    let contributions = vec![("A", vec![10.0]), ("B", vec![20.0]), ("C", vec![30.0])];
    println!("clients: {contributions:?}");
    let (sum_bytes, mean_bytes, length) = heip_algorithms::multi_client::run_clients_and_server(&public_bundle, &contributions)?;

    println!("phase 3: coordinator (only secret-key holder) decrypts the result");
    let (sum, mean) = heip_algorithms::multi_client::coordinator_decrypt(&full_bundle, &sum_bytes, &mean_bytes, length)?;
    println!("sum={:.4} mean={:.4}", sum[0], mean[0]);

    println!("\n-- trust model --");
    for note in heip_algorithms::multi_client::trust_model_notes() {
        println!("  - {note}");
    }
    Ok(())
}

fn run_analytics_demo() -> heip_core::Result<()> {
    println!("\n=== Encrypted analytics laboratory ===");
    // mult_depth=6: covariance needs ~3 levels, rank_approx_encrypted's
    // sub+mul_scalar+degree-3-poly chain needs 5 — sized for the deepest
    // op run in this demo, with a small margin.
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams { mult_depth: 6, batch_size: 8, ..Default::default() }))?;
    ctx.key_gen()?;

    let x = vec![1.0, 2.0, 3.0, 4.0];
    let y = vec![2.0, 1.0, 4.0, 3.0];
    let x_ct = ctx.encrypt_real(&x)?;
    let y_ct = ctx.encrypt_real(&y)?;

    let cov_ct = heip_algorithms::analytics::covariance_encrypted(&ctx, &x_ct, &y_ct, x.len())?;
    let cov = ctx.decrypt_real(&cov_ct)?[0];
    println!("covariance: encrypted={cov:.4} plaintext={:.4}", heip_algorithms::analytics::covariance_plaintext(&x, &y));

    let parts = heip_algorithms::analytics::correlation_parts_encrypted(&ctx, &x_ct, &y_ct, x.len())?;
    let cov2 = ctx.decrypt_real(&parts.covariance_ct)?[0];
    let var_x = ctx.decrypt_real(&parts.variance_x_ct)?[0];
    let var_y = ctx.decrypt_real(&parts.variance_y_ct)?[0];
    let correlation = heip_algorithms::analytics::finish_correlation(cov2, var_x, var_y);
    println!("correlation: encrypted_parts_then_plaintext_ratio={correlation:.4} plaintext={:.4}", heip_algorithms::analytics::correlation_plaintext(&x, &y));

    let values = vec![30.0, 10.0, 40.0, 20.0];
    let values_ct: Vec<heip_core::Ciphertext> = values.iter().map(|&v| ctx.encrypt_real(&[v])).collect::<heip_core::Result<_>>()?;
    println!("approximate rank of {values:?}:");
    let mut ranks = Vec::new();
    for i in 0..values.len() {
        let rank_ct = heip_algorithms::analytics::rank_approx_encrypted(&ctx, &values_ct, i, 0.1)?;
        ranks.push(ctx.decrypt_real(&rank_ct)?[0]);
    }
    for (i, v) in values.iter().enumerate() {
        println!("  value={v}  approx_rank={:.2}  exact_rank={}", ranks[i], heip_algorithms::analytics::rank_plaintext(&values, i));
    }
    Ok(())
}

fn run_differential_test() -> Result<(), String> {
    println!("\n=== Differential backend test: OpenFHE vs SEAL ===");
    let results = heip_backend::differential::run_differential_suite()?;
    println!("{}", heip_backend::differential::render_text(&results));
    Ok(())
}

fn run_compare_experiments(args: CompareExperimentsArgs) -> heip_experiment::Result<()> {
    let labels = ["A", "B", "C"];
    let mut experiments = Vec::new();
    for (i, path) in args.json_paths.iter().enumerate() {
        experiments.push(heip_experiment::compare::load(labels[i], path)?);
    }
    println!("{}", heip_experiment::compare::render_text(&experiments));
    Ok(())
}

fn run_precision_plan(args: PrecisionPlanArgs) -> heip_core::Result<()> {
    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        _ => heip_advisor::TargetSecurityBits::Bits256,
    };
    let target_fn: fn(f64) -> f64 = match args.function {
        PlannerFunction::Sigmoid => |x: f64| 1.0 / (1.0 + (-x).exp()),
        PlannerFunction::Exp => f64::exp,
        PlannerFunction::Tanh => f64::tanh,
    };

    println!("\n=== Precision planner ===");
    println!("function={:?} range=[{},{}] target_error={:.3e}", args.function, args.range_low, args.range_high, args.target_error);
    match heip_compiler::precision_planner::plan(target_fn, args.range_low, args.range_high, args.target_error, args.max_degree, target_security)? {
        Some(plan) => println!("{}", heip_compiler::precision_planner::render_text(&plan)),
        None => println!("no degree up to {} achieved target_error={:.3e} over this range", args.max_degree, args.target_error),
    }
    Ok(())
}

fn run_time_travel(args: TimeTravelArgs) -> heip_core::Result<()> {
    let trace = heip_analysis::time_travel::load_trace(&args.path).map_err(|e| heip_core::HeipError::InvalidParameter(format!("failed to load {}: {e}", args.path)))?;

    println!("\n=== Time-travel debugger: {} ===", args.path);
    println!("{}\n", heip_analysis::time_travel::render_timeline(&trace, args.step));

    match args.step {
        Some(step) => match heip_analysis::time_travel::render_step_detail(&trace, step) {
            Some(detail) => println!("{detail}"),
            None => println!("step {step} out of range (trace has {} steps, 0..{})", trace.steps.len(), trace.steps.len().saturating_sub(1)),
        },
        None => println!("pass --step N to inspect one operation's full metadata"),
    }
    Ok(())
}

fn run_secure_demo() -> heip_core::Result<()> {
    use serde::{Deserialize, Serialize};
    #[derive(Serialize, Deserialize, Debug)]
    struct DemoProject {
        name: String,
        note: String,
    }

    println!("\n=== Security architecture demo ===");
    println!("mode: {}", heip_secure::mode::SecurityMode::Demo.warning().unwrap_or("Production"));

    let project_path = std::env::temp_dir().join("heip_secure_demo_project.enc");
    let project_path_str = project_path.to_str().unwrap();
    let project = DemoProject { name: "demo".to_string(), note: "contains no real secrets — this is a CLI demo".to_string() };

    heip_secure::keystore::save_encrypted_json(project_path_str, &project, "demo-passphrase")
        .map_err(|e| heip_core::HeipError::InvalidParameter(format!("keystore save failed: {e}")))?;
    println!("[ok] saved AES-256-GCM-encrypted project to {project_path_str}");

    let loaded: DemoProject = heip_secure::keystore::load_encrypted_json(project_path_str, "demo-passphrase")
        .map_err(|e| heip_core::HeipError::InvalidParameter(format!("keystore load failed: {e}")))?;
    println!("[ok] decrypted and loaded back: {loaded:?}");

    let wrong_pw = heip_secure::keystore::load_encrypted_json::<DemoProject>(project_path_str, "wrong-passphrase");
    println!("[ok] wrong passphrase correctly rejected: {}", wrong_pw.is_err());

    #[cfg(unix)]
    {
        let restricted = heip_secure::permissions::is_restricted_to_owner(project_path_str).unwrap_or(false);
        println!("[ok] file permissions owner-only: {restricted}");
    }

    let audit_path = std::env::temp_dir().join("heip_secure_demo_audit.log");
    let audit_path_str = audit_path.to_str().unwrap();
    std::fs::remove_file(&audit_path).ok();
    let mut log = heip_secure::audit_log::AuditLog::open(audit_path_str).map_err(|e| heip_core::HeipError::InvalidParameter(e.to_string()))?;
    log.record("project_save", &format!("path={project_path_str}")).ok();
    log.record("project_load", &format!("path={project_path_str}")).ok();
    let verified = heip_secure::audit_log::verify_log(audit_path_str).map_err(|e| heip_core::HeipError::InvalidParameter(e.to_string()))?;
    println!("[ok] audit log recorded and verified: {}", verified.is_ok());

    match heip_secure::keychain::probe_availability() {
        Ok(()) => println!("[ok] OS keychain: available"),
        Err(e) => println!("[info] OS keychain: unavailable in this environment — {e}"),
    }
    println!("[info] hardware-backed (TPM/HSM) key storage: not implemented — no such hardware exposed to this environment");

    std::fs::remove_file(&project_path).ok();
    std::fs::remove_file(&audit_path).ok();
    Ok(())
}

fn run_provenance_demo(args: RunPipelineArgs) -> heip_core::Result<()> {
    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        _ => heip_advisor::TargetSecurityBits::Bits256,
    };
    println!("\n=== Provenance demo ===");
    let config = heip_experiment::pipeline::PipelineConfig { num_samples: args.num_samples, num_features: args.num_features, seed: args.seed, target_security };
    let result = heip_experiment::pipeline::run_pipeline(&config)?;
    let chain = heip_experiment::provenance::compute_chain(&result);
    println!("{}", heip_experiment::provenance::render_text(&chain));

    let verified = heip_experiment::provenance::verify_chain(&result, &chain);
    println!("self-check (recompute and compare): {}", if verified { "PASS" } else { "FAIL" });
    Ok(())
}

fn run_generate_docs(args: GenerateDocsArgs) -> heip_core::Result<()> {
    let markdown = heip_advisor::operation_docs::render_markdown(&heip_advisor::operation_docs::registry());
    match args.out {
        Some(path) => {
            std::fs::write(&path, &markdown).map_err(|e| heip_core::HeipError::InvalidParameter(format!("failed to write {path}: {e}")))?;
            println!("wrote operation reference to {path} ({} bytes)", markdown.len());
        }
        None => println!("{markdown}"),
    }
    Ok(())
}

fn run_resilient_matrix(args: ResilientMatrixArgs) -> heip_core::Result<()> {
    let target_security = match args.security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        _ => heip_advisor::TargetSecurityBits::Bits256,
    };
    let sizes: Vec<usize> = parse_comma_list(&args.sizes, "sizes").map_err(heip_core::HeipError::InvalidParameter)?;

    println!("\n=== Resilient pipeline matrix ===");
    println!("checkpoint: {}  timeout_secs={}  max_parallel={}", args.checkpoint, args.timeout_secs, args.max_parallel);
    let outcomes =
        heip_experiment::resilience::run_resumable_matrix(&sizes, args.num_features, args.seed, target_security, &args.checkpoint, args.timeout_secs, args.max_parallel);
    println!("{}", heip_experiment::resilience::render_text(&outcomes));
    Ok(())
}

fn run_regression_check(args: RegressionCheckArgs) -> heip_bench::BenchResult<()> {
    let scheme: heip_core::SchemeKind = args.scheme.into();
    let preset: heip_core::Preset = args.preset.into();
    let scheme_name = match scheme {
        heip_core::SchemeKind::Ckks => "ckks",
        heip_core::SchemeKind::Bfv => "bfv",
        heip_core::SchemeKind::Bgv => "bgv",
    };
    let preset_name = match preset {
        heip_core::Preset::FastDemo => "fast-demo",
        heip_core::Preset::Balanced => "balanced",
        heip_core::Preset::DeepCircuit => "deep-circuit",
        heip_core::Preset::HighSecurity => "high-security",
    };

    println!("\n=== Regression check ===");
    let report = heip_bench::regression::detect_regressions(&args.db, scheme_name, preset_name, args.vector_len, args.threshold_pct)?;
    println!("{}", heip_bench::regression::render_text(&report));

    if args.fail_on_regression && report.any_regressed() {
        std::process::exit(2);
    }
    Ok(())
}

fn run_db(args: DbArgs) -> heip_bench::BenchResult<()> {
    match args.action {
        DbAction::ListRuns => {
            let runs = heip_bench::output::sqlite::list_runs(&args.path)?;
            println!("{:<6} {:<20} {:<10} heip_version", "id", "generated_at_ms", "samples");
            for r in runs {
                println!("{:<6} {:<20} {:<10} {}", r.id, r.generated_at_ms, r.sample_count, r.heip_version);
            }
        }
        DbAction::Query(q) => {
            let filter = heip_bench::output::sqlite::SampleFilter { run_id: q.run_id, scheme: q.scheme, preset: q.preset };
            let samples = heip_bench::output::sqlite::query_samples(&args.path, &filter)?;
            println!("{:<8} {:<14} {:>6} {:>12} {:>10}", "scheme", "preset", "n", "encrypt_ns", "ct_bytes");
            for s in samples {
                println!(
                    "{:<8} {:<14} {:>6} {:>12} {:>10}",
                    s.scheme, s.preset, s.vector_len, s.encrypt_time_ns, s.ciphertext_size_bytes
                );
            }
        }
    }
    Ok(())
}

fn run_notebook(args: NotebookArgs) -> heip_experiment::Result<()> {
    let spec = heip_experiment::load(&args.path)?;
    let result = heip_experiment::run(&spec)?;
    let markdown = heip_experiment::notebook::render_markdown(&result);
    match args.out {
        Some(out_path) => {
            std::fs::write(&out_path, &markdown)?;
            println!("wrote notebook report to {out_path} ({} bytes)", markdown.len());
        }
        None => println!("{markdown}"),
    }
    Ok(())
}

fn run_experiment(path: &str) -> heip_experiment::Result<()> {
    let spec = heip_experiment::load(path)?;
    heip_experiment::run(&spec)?;
    Ok(())
}

fn run_ppml_compare(args: PpmlCompareArgs) -> heip_core::Result<()> {
    let linear = heip_bench::ml::compare_linear_regression(heip_core::Preset::Balanced, args.num_features, args.num_samples, args.seed)?;
    println!("{}", heip_bench::ml::render_table(&linear));

    let logistic = heip_bench::ml::compare_logistic_regression(heip_core::Preset::DeepCircuit, args.num_features, args.num_samples, args.seed)?;
    println!("{}", heip_bench::ml::render_table(&logistic));

    let nn = heip_bench::ml::compare_neural_net(heip_core::Preset::DeepCircuit, args.num_features, args.hidden_size, args.num_samples, args.seed)?;
    println!("{}", heip_bench::ml::render_table(&nn));

    Ok(())
}

fn run_analyze(args: AnalyzeArgs) -> heip_core::Result<()> {
    let scale_mod_size = 59;

    let (mut ctx, slots) = if args.bootstrap {
        // Small ring dim + HEStd_NotSet (via ring_dim override), matching
        // OpenFHE's own bootstrapping example: this demo is about showing
        // the mechanism at reasonable speed, not production security.
        println!("building a bootstrap-capable context — not secure parameters, just fast for a demo...");
        let ctx = Context::new_ckks_bootstrap(2, [1, 1], SecurityLevel::Classic128, 1 << 12)?;
        let slots = (ctx.estimate().ring_dimension / 2) as usize;
        (ctx, slots)
    } else {
        let slots = args.vector_len.max(2).next_power_of_two();
        let ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: 3,
            scale_mod_size,
            batch_size: slots as u32,
            security_level: SecurityLevel::Classic128,
            ring_dim: 0,
        }))?;
        (ctx, slots)
    };
    ctx.key_gen()?;
    ctx.gen_rotation_keys(&[1])?;

    let mut tracer = heip_analysis::Tracer::new(ctx, scale_mod_size);
    let values: Vec<f64> = (0..slots).map(|i| (i as f64 + 1.0) * 0.1).collect();

    let ct1 = tracer.encrypt_real(&values)?;
    let ct2 = tracer.mul(&ct1, &ct1)?;
    let ct3 = tracer.rotate(&ct2, 1)?;
    let ct4 = tracer.add(&ct3, &ct2)?;
    let ct5 = tracer.mul(&ct4, &ct1)?;
    let ct6 = if args.bootstrap { tracer.bootstrap(&ct5)? } else { ct5 };
    let decoded = tracer.decrypt_real(&ct6)?;

    let sq: Vec<f64> = values.iter().map(|v| v * v).collect();
    let rotated: Vec<f64> = (0..slots).map(|i| sq[(i + 1) % slots]).collect();
    let combined: Vec<f64> = rotated.iter().zip(&sq).map(|(a, b)| a + b).collect();
    let expected: Vec<f64> = combined.iter().zip(&values).map(|(a, b)| a * b).collect();

    let trace = tracer.trace();
    println!("\n=== Computation graph ===");
    println!("{}", heip_analysis::graph::render_ascii(&trace));
    println!("decoded[0..4]: {:?}", &decoded[..decoded.len().min(4)]);

    if let Some(path) = &args.save_trace {
        heip_analysis::time_travel::save_trace(&trace, path).map_err(|e| heip_core::HeipError::InvalidParameter(format!("failed to write {path}: {e}")))?;
        println!("saved trace to {path} for `heip time-travel`");
    }

    if let Some(path) = &args.dot {
        std::fs::write(path, heip_analysis::graph::render_dot(&trace))
            .map_err(|e| heip_core::HeipError::InvalidParameter(format!("failed to write {path}: {e}")))?;
        println!("wrote Graphviz DOT graph to {path}");
    }

    if args.memory_profile {
        let profile = heip_analysis::profiler::profile(&trace);
        println!("\n=== Memory profile ===");
        println!("{}", heip_analysis::profiler::render_text(&profile));
    }

    if args.optimize {
        let suggestions = heip_analysis::optimizer::analyze(&trace);
        println!("\n=== Optimizer ===");
        println!("{}", heip_analysis::optimizer::render_text(&suggestions));
        println!("{}", heip_analysis::optimizer::render_before_after(&trace));
    }

    if args.modulus_chain {
        println!("\n=== Modulus chain ===");
        println!("{}", heip_analysis::moduli::render_modulus_chain(&trace));
    }

    if args.workload {
        let analysis = heip_analysis::workload::analyze(&trace);
        println!("\n{}", heip_analysis::workload::render_text(&analysis));
    }

    if args.rotation_keys {
        println!("\n=== Rotation-key dependencies ===");
        println!("{}", heip_analysis::rotation_keys::render_text(&trace));
    }

    if args.keyswitch {
        println!("\n=== Key-switching cost ===");
        println!("{}", heip_analysis::keyswitch::render_text(&trace));
    }

    if args.error_report {
        let report = heip_analysis::error_report::compare_to_plaintext(&decoded, &expected);
        println!("\n=== Error report (measured vs. exact plaintext) ===");
        println!("{}", heip_analysis::error_report::render_text(&report));
    }

    Ok(())
}

/// Runs the `heip-bench` engine across a scaling curve of vector lengths
/// and prints a plain-text summary, writing any of the requested output
/// formats. Uses `heip_bench::BenchError`/`BenchResult`, not
/// `heip_core::Result`, since it also covers I/O and serialization
/// failures from the output writers — reported and exited directly here
/// rather than flowing through the uniform `heip_core::Result<()>` match
/// in `main` (same reasoning as `serve`/`connect`).
fn run_bench(args: BenchEngineArgs) -> heip_bench::BenchResult<()> {
    let vector_lens: Vec<usize> = parse_comma_list(&args.vector_lens, "vector-lens").map_err(heip_bench::BenchError::InvalidConfig)?;
    let scheme: heip_core::SchemeKind = args.scheme.into();
    let preset: heip_core::Preset = args.preset.into();

    println!(
        "\n=== Benchmark: scheme={scheme:?} preset={preset:?} vector_lens={vector_lens:?} iterations={} ===",
        args.iterations,
    );

    let samples = heip_bench::run_scaling_suite(scheme, preset, &vector_lens, args.iterations)?;
    let report = heip_bench::BenchReport::new(samples);

    let width_scheme = 8;
    println!(
        "{:<width_scheme$} {:<14} {:>6} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>14} {:>10} {:>10} {:>7}",
        "scheme", "preset", "n", "encrypt", "decrypt", "add", "mul", "rotate", "dot", "throughput", "ct_size", "mem", "cpu"
    );
    for s in &report.samples {
        println!(
            "{:<width_scheme$} {:<14} {:>6} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>13.1}/s {:>9}B {:>9}B {:>6.1}%",
            s.scheme,
            s.preset,
            s.vector_len,
            format!("{}us", s.encrypt_time_ns / 1_000),
            format!("{}us", s.decrypt_time_ns / 1_000),
            format!("{}us", s.add_time_ns / 1_000),
            format!("{}us", s.mul_time_ns / 1_000),
            format!("{}us", s.rotate_time_ns / 1_000),
            format!("{}us", s.dot_product_time_ns / 1_000),
            s.throughput_ops_per_sec,
            s.ciphertext_size_bytes,
            s.memory_rss_bytes,
            s.cpu_percent,
        );
    }

    if let Some(path) = &args.json {
        heip_bench::output::json::write(&report, path)?;
        println!("\nwrote JSON report to {path}");
    }
    if let Some(path) = &args.csv {
        heip_bench::output::csv::write(&report, path)?;
        println!("wrote CSV report to {path}");
    }
    if let Some(path) = &args.sqlite {
        heip_bench::output::sqlite::write(&report, path)?;
        println!("appended run to SQLite database at {path}");
    }
    if let Some(path) = &args.pdf {
        heip_bench::output::pdf::write(&report, path)?;
        println!("wrote PDF report to {path}");
    }

    Ok(())
}
