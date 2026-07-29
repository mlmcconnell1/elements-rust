#![recursion_limit = "256"]

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use arch_app::enrich_views::robot_progress;
use arch_app::robot_analysis::{
    shortest_path_response, topological_sort_response, violations_response,
};
use arch_app::robot_context::{ContextDirection, ContextOptions, context as context_response};
use arch_app::robot_graph::{
    GraphFilter, budgeted_graph_response, cycles_response, graph_response, hotspots_response,
};
use arch_app::robot_impact::{ChangeMode, ImpactService};
use arch_app::robot_layers::{
    LayersOptions, RollupOptions, layers as layers_response, rollup as rollup_response,
};
use arch_app::robot_plan::{PlanOptions, plan as plan_response, plan_node as plan_node_response};
use arch_app::robot_read::{RobotFilter, filtered_ids, node, search, summary};
use arch_app::robot_reconcile::{IntentEvaluationOptions, reconciliation};
use arch_app::{DatasetContext, ExitStatus, MachineError};
use arch_schema::ElementKind;
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use elements_app as arch_app;
use elements_schema as arch_schema;
use elements_session_server as arch_session_server;

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust scaffold")]
struct ScaffoldCli {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long, default_value = arch_app::scaffold::DEFAULT_OUTPUT)]
    out: PathBuf,
    #[arg(long, default_value = arch_app::scaffold::DEFAULT_REGISTRY)]
    registry: PathBuf,
    #[arg(long, value_delimiter = ',')]
    language: Vec<String>,
    #[arg(long)]
    check: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(
    name = "elements-rust merge",
    about = "Export presentation-only JSONL from a CCSM scaffold and annotations"
)]
struct MergeCli {
    #[arg(long)]
    scaffold: PathBuf,
    #[arg(long)]
    annotations: Option<PathBuf>,
    /// Output path, or `-` for stdout.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Clone, Debug, Parser)]
#[command(
    name = "elements-rust automation",
    about = "Execute versioned policy-governed machine operations"
)]
struct AutomationCli {
    #[command(subcommand)]
    command: AutomationCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum AutomationCommand {
    /// Emit the complete policy-governed operation contract.
    Capabilities,
    /// Execute one strict JSON request without prompts or TTY interaction.
    Execute(AutomationExecuteCli),
}

#[derive(Clone, Debug, Parser)]
#[command(group(
    ArgGroup::new("automation_input")
        .required(true)
        .multiple(false)
        .args(["input", "stdin"])
))]
struct AutomationExecuteCli {
    #[arg(long)]
    input: Option<PathBuf>,
    #[arg(long)]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum EnrichScopeCli {
    #[default]
    Production,
    Files,
    Packages,
    ProductionPackages,
    All,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum CoverageCli {
    Missing,
    Partial,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum SourceModeCli {
    None,
    Docstring,
    Excerpt,
    #[default]
    Full,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum RequestFormat {
    #[default]
    Json,
    Jsonl,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust enrich request")]
struct EnrichRequestCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    #[arg(long)]
    repo: Option<PathBuf>,
    #[arg(long)]
    pending: bool,
    #[arg(long, value_enum)]
    status: Option<CoverageCli>,
    #[arg(long, value_enum, default_value_t)]
    scope: EnrichScopeCli,
    #[arg(long = "id")]
    ids: Vec<String>,
    #[arg(long, default_value = "")]
    path_prefix: String,
    #[arg(long, default_value = "")]
    language: String,
    #[arg(long)]
    kind: Option<String>,
    #[arg(long)]
    limit: Option<usize>,
    #[arg(long)]
    compact: bool,
    #[arg(long, value_enum)]
    source: Option<SourceModeCli>,
    #[arg(long, default_value_t = 80)]
    excerpt_lines: usize,
    #[arg(long)]
    max_deps: Option<usize>,
    #[arg(long)]
    max_reverse_deps: Option<usize>,
    #[arg(long)]
    token_budget: Option<usize>,
    #[arg(long, value_enum, default_value_t)]
    format: RequestFormat,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust enrich import")]
struct EnrichImportCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    #[arg(long)]
    input: Option<PathBuf>,
    #[arg(long)]
    stdin: bool,
    #[arg(long)]
    strict: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust enrich upsert")]
#[allow(clippy::struct_excessive_bools)]
struct EnrichUpsertCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    #[arg(long)]
    input: Option<PathBuf>,
    #[arg(long)]
    stdin: bool,
    #[arg(long)]
    id: Option<String>,
    #[arg(long)]
    summary: Option<String>,
    #[arg(long)]
    layer: Option<String>,
    #[arg(long)]
    confidence: Option<f64>,
    #[arg(long)]
    notes: Option<String>,
    #[arg(long, value_delimiter = ',')]
    tags: Option<Vec<String>>,
    #[arg(long, value_delimiter = ',')]
    owners: Option<Vec<String>>,
    #[arg(long, value_delimiter = ',')]
    responsibilities: Option<Vec<String>>,
    #[arg(long)]
    clear_summary: bool,
    #[arg(long)]
    clear_layer: bool,
    #[arg(long)]
    clear_confidence: bool,
    #[arg(long)]
    clear_notes: bool,
    #[arg(long)]
    clear_tags: bool,
    #[arg(long)]
    clear_owners: bool,
    #[arg(long)]
    clear_responsibilities: bool,
    #[arg(long)]
    strict: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust enrich view")]
struct EnrichViewCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t)]
    scope: EnrichScopeCli,
    #[arg(long, value_enum)]
    status: Option<CoverageCli>,
    #[arg(long)]
    limit: Option<usize>,
    /// Emit JSON without presentation whitespace.
    #[arg(long)]
    compact: bool,
    #[arg(long, default_value = "")]
    repository: String,
    #[arg(long, default_value = "")]
    branch: String,
    #[arg(long, default_value = "")]
    profile: String,
    #[arg(long, default_value = "")]
    environment: String,
    #[arg(long = "changed-id")]
    changed_ids: Vec<String>,
    #[arg(long)]
    assessments: Option<PathBuf>,
    #[arg(long = "derived-output")]
    derived_outputs: Vec<PathBuf>,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust enrich pending")]
struct EnrichPendingCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t)]
    scope: EnrichScopeCli,
    #[arg(long, value_enum)]
    status: Option<CoverageCli>,
    #[arg(long = "id")]
    ids: Vec<String>,
    #[arg(long, default_value = "")]
    path_prefix: String,
    #[arg(long, default_value = "")]
    language: String,
    #[arg(long)]
    kind: Option<String>,
    #[arg(long)]
    limit: Option<usize>,
    #[arg(long)]
    summary: bool,
    #[arg(long)]
    jsonl: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust enrich audit")]
struct EnrichAuditCli {
    #[arg(long)]
    scaffold: Option<PathBuf>,
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
}

const DEFAULT_INTENT: &str = ".elements/elements.intent.jsonl";

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust change inspect")]
struct ChangeInspectCli {
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)]
    file: PathBuf,
    #[arg(long)]
    id: Option<String>,
    #[arg(long = "element-id")]
    element_id: Option<String>,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust change mutation")]
struct ChangeMutationCli {
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)]
    file: PathBuf,
    #[arg(long, required_unless_present = "stdin", conflicts_with = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum ChangeFreshnessCli {
    #[default]
    Current,
    Stale,
    Indeterminate,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust change resolve")]
struct ChangeResolveCli {
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)]
    file: PathBuf,
    #[arg(
        long = "project-metadata",
        default_value = arch_app::change_provider::DEFAULT_PROJECT_METADATA
    )]
    project_metadata: PathBuf,
    #[arg(long, value_enum, default_value_t)]
    freshness: ChangeFreshnessCli,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust capabilities")]
struct CapabilitiesCli {
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)]
    change_ledger: PathBuf,
    #[arg(
        long = "project-metadata",
        default_value = arch_app::change_provider::DEFAULT_PROJECT_METADATA
    )]
    project_metadata: PathBuf,
    /// Provider discovery contract. The default remains the retained v1 wire shape.
    #[arg(long = "contract-version", default_value = "1.0")]
    contract_version: String,
}

#[derive(Clone, Debug, clap::Args)]
struct MigrationV6InputsCli {
    #[arg(long = "intent-source", required = true)]
    intent_sources: Vec<PathBuf>,
    #[arg(long = "change-source")]
    change_sources: Vec<PathBuf>,
    #[arg(long = "goal-source")]
    goal_sources: Vec<PathBuf>,
    #[arg(long = "consumer-capability-source")]
    consumer_capability_sources: Vec<PathBuf>,
    #[arg(long)]
    target: PathBuf,
    #[arg(long = "migration-ledger")]
    migration_ledger: PathBuf,
    #[arg(long = "review-decisions")]
    review_decisions: Option<PathBuf>,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent migration-v6-audit")]
struct MigrationV6AuditCli {
    #[command(flatten)]
    inputs: MigrationV6InputsCli,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent migration-v6-apply")]
struct MigrationV6ApplyCli {
    #[command(flatten)]
    inputs: MigrationV6InputsCli,
    #[arg(long = "reviewed-audit")]
    reviewed_audit: PathBuf,
    #[arg(long = "audit-witness")]
    audit_witness: String,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent validate")]
struct IntentValidateCli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    file: PathBuf,
    #[arg(long, conflicts_with = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, conflicts_with = "input")]
    stdin: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent resolve")]
struct IntentResolveCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(
        long = "project-metadata",
        default_value = arch_app::change_provider::DEFAULT_PROJECT_METADATA
    )]
    project_metadata: PathBuf,
    #[arg(long)]
    id: String,
    #[arg(long = "project-id")]
    project_id: Option<String>,
    #[arg(long, value_enum, default_value_t)]
    freshness: ChangeFreshnessCli,
    #[arg(long, default_value = "")]
    repository: String,
    #[arg(long, default_value = "")]
    branch: String,
    #[arg(long, default_value = "")]
    profile: String,
    #[arg(long, default_value = "")]
    environment: String,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent view")]
struct IntentViewCli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    file: PathBuf,
    #[arg(long = "id")]
    ids: Vec<String>,
    #[arg(long = "record-type")]
    record_types: Vec<String>,
    #[arg(long)]
    limit: Option<usize>,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent import")]
struct IntentImportCli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    file: PathBuf,
    #[arg(long, required_unless_present = "stdin", conflicts_with = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent upsert")]
struct IntentUpsertCli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    file: PathBuf,
    #[arg(long, required_unless_present = "stdin", conflicts_with = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent mapping")]
struct IntentMappingCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long)]
    id: String,
    #[arg(long, default_value = "observed")]
    mapping_id: String,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent promotion")]
struct IntentPromotionCli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    file: PathBuf,
    #[arg(long = "id")]
    ids: Vec<String>,
    #[arg(long = "parent-id")]
    parent_id: Option<String>,
    #[arg(long)]
    all_proposed: bool,
    #[arg(
        long,
        default_value_t = arch_app::intent_mutation::DEFAULT_PROMOTION_LIMIT
    )]
    limit: usize,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent promote")]
struct IntentPromoteCli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    file: PathBuf,
    #[arg(long = "id")]
    ids: Vec<String>,
    #[arg(long = "parent-id")]
    parent_id: Option<String>,
    #[arg(long)]
    all_proposed: bool,
    #[arg(
        long,
        default_value_t = arch_app::intent_mutation::DEFAULT_PROMOTION_LIMIT
    )]
    limit: usize,
    #[arg(long = "confirm-proposal")]
    confirm_proposal: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent migrate-v4")]
struct IntentMigrateV4Cli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    source: PathBuf,
    #[arg(long, default_value = DEFAULT_INTENT)]
    out: PathBuf,
    #[arg(
        long,
        default_value = arch_app::intent_migration::DEFAULT_RETAINED_INTENT
    )]
    retained_source: PathBuf,
    #[arg(
        long,
        default_value = arch_app::intent_migration::DEFAULT_MIGRATION_REPORT
    )]
    report: PathBuf,
    #[arg(
        long = "project-metadata",
        default_value = arch_app::change_provider::DEFAULT_PROJECT_METADATA
    )]
    project_metadata: PathBuf,
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)]
    change_ledger: PathBuf,
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent migration-check")]
struct IntentMigrationCheckCli {
    #[arg(
        long,
        default_value = arch_app::intent_migration::DEFAULT_RETAINED_INTENT
    )]
    source: PathBuf,
    #[arg(long, default_value = DEFAULT_INTENT)]
    target: PathBuf,
    #[arg(
        long,
        default_value = arch_app::intent_migration::DEFAULT_RETAINED_INTENT
    )]
    retained_source: PathBuf,
    #[arg(
        long,
        default_value = arch_app::intent_migration::DEFAULT_MIGRATION_REPORT
    )]
    report: PathBuf,
    #[arg(
        long = "project-metadata",
        default_value = arch_app::change_provider::DEFAULT_PROJECT_METADATA
    )]
    project_metadata: PathBuf,
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)]
    change_ledger: PathBuf,
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elements-rust intent migration-audit-v5")]
struct IntentMigrationAuditV5Cli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    source: PathBuf,
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Scope {
    All,
    Production,
    Tests,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    Json,
    Toon,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ScaffoldCheck {
    Warn,
    Refresh,
    Off,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum Direction {
    Dependencies,
    Reverse,
    #[default]
    Both,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct KindSet(Vec<String>);

impl std::str::FromStr for KindSet {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const ALLOWED: &[&str] = &["file", "package", "symbol", "module", "crate_target"];
        if value == "all" {
            return Ok(Self(Vec::new()));
        }
        let values: Vec<_> = value.split(',').map(str::to_owned).collect();
        if values.is_empty() || values.iter().any(String::is_empty) {
            return Err("kinds must be a comma-separated list".into());
        }
        if let Some(invalid) = values
            .iter()
            .find(|value| !ALLOWED.contains(&value.as_str()))
        {
            return Err(format!("unknown kind {invalid:?}"));
        }
        Ok(Self(values))
    }
}

#[derive(Clone, Debug, Parser)]
#[command(
    name = "elements-rust",
    version,
    about = "Inspect and govern canonical repository architecture",
    subcommand_required = true,
    arg_required_else_help = true
)]
struct PrimaryCli {
    #[command(subcommand)]
    command: PrimaryCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryCommand {
    /// Summarize the current structural architecture.
    Summary(PrimaryReadCli),
    /// Resolve one exact Element ID or repository-relative path.
    Node(PrimaryExactCli),
    /// Find bounded literal matches without selecting a candidate.
    Search(PrimarySearchCli),
    /// Show the immediate structural neighborhood of one exact Element.
    Graph(PrimaryExactCli),
    /// List structural dependency cycles.
    Cycles(PrimaryReadCli),
    /// Summarize architectural layers.
    Layers(PrimaryReadCli),
    /// Analyze structural impact from repository changes.
    Impact(PrimaryImpactCli),
    /// Preview one exact architecture mutation without writing.
    Plan(PrimaryGateCli),
    /// Reconcile observed structure with accepted architecture intent.
    Reconcile(PrimaryWorkflowCli),
    /// Explain one exact retained v6 reconciliation revision.
    Explain(PrimaryWorkflowCli),
    /// Extract deterministic architecture facts from a repository.
    Scaffold(ScaffoldCli),
    /// Approve an exact, digest-bound architecture mutation proposal.
    Approve(PrimaryGateCli),
    /// Apply an exact, previously approved architecture mutation proposal.
    Apply(PrimaryGateCli),
}

#[derive(Clone, Debug, Args)]
struct PrimaryReadCli {
    /// Architecture JSONL dataset. Defaults to the nearest project scaffold.
    #[arg(long, value_name = "PATH")]
    dataset: Option<PathBuf>,
    /// Git worktree for repository-aware operations.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Scope::All)]
    scope: Scope,
    #[arg(long, default_value = "all")]
    kinds: KindSet,
    #[arg(long, value_parser = parse_primary_limit)]
    limit: Option<usize>,
    #[arg(long)]
    compact: bool,
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    #[arg(long, default_value = "")]
    path_prefix: String,
    #[arg(long, default_value = "")]
    language: String,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    is_test: Option<bool>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    is_generated: Option<bool>,
    #[arg(long, default_value = "")]
    layer: String,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    in_cycle: Option<bool>,
    #[arg(long, default_value = "")]
    package: String,
    #[arg(long = "tag", value_delimiter = ',')]
    tags: Vec<String>,
    #[arg(long, value_enum, default_value_t = ScaffoldCheck::Warn)]
    scaffold_check: ScaffoldCheck,
    /// Include full supporting evidence instead of the concise projection.
    #[arg(long)]
    evidence: bool,
    /// Hard maximum for the common structural response envelope.
    #[arg(long, value_parser = parse_primary_byte_budget)]
    byte_budget: Option<usize>,
    /// Opaque continuation emitted by a previous response from this operation.
    #[arg(long)]
    continuation_token: Option<String>,
}

impl Default for PrimaryReadCli {
    fn default() -> Self {
        Self {
            dataset: None,
            repo: None,
            scope: Scope::All,
            kinds: KindSet(Vec::new()),
            limit: None,
            compact: false,
            format: OutputFormat::Json,
            path_prefix: String::new(),
            language: String::new(),
            is_test: None,
            is_generated: None,
            layer: String::new(),
            in_cycle: None,
            package: String::new(),
            tags: Vec::new(),
            scaffold_check: ScaffoldCheck::Warn,
            evidence: false,
            byte_budget: None,
            continuation_token: None,
        }
    }
}

fn parse_primary_limit(value: &str) -> Result<usize, String> {
    let limit = value
        .parse::<usize>()
        .map_err(|_| "limit must be a positive integer".to_owned())?;
    if (1..=arch_app::operation_registry::MAX_PAGE_ITEMS).contains(&limit) {
        Ok(limit)
    } else {
        Err(format!(
            "limit must be between 1 and {}",
            arch_app::operation_registry::MAX_PAGE_ITEMS
        ))
    }
}

fn parse_primary_byte_budget(value: &str) -> Result<usize, String> {
    const MINIMUM: usize = 512;
    let budget = value
        .parse::<usize>()
        .map_err(|_| "byte budget must be a positive integer".to_owned())?;
    if (MINIMUM..=arch_app::operation_registry::MAX_OPERATION_OUTPUT_BYTES).contains(&budget) {
        Ok(budget)
    } else {
        Err(format!(
            "byte budget must be between {MINIMUM} and {}",
            arch_app::operation_registry::MAX_OPERATION_OUTPUT_BYTES
        ))
    }
}

#[derive(Clone, Debug, Args)]
struct PrimaryExactCli {
    /// Exact canonical Element ID or exact repository-relative path.
    #[arg(value_name = "ID_OR_PATH")]
    id_or_path: String,
    #[command(flatten)]
    read: PrimaryReadCli,
}

#[derive(Clone, Debug, Args)]
struct PrimarySearchCli {
    /// Literal substring to match against structural identity fields.
    #[arg(value_name = "LITERAL")]
    literal: String,
    #[command(flatten)]
    read: PrimaryReadCli,
}

#[derive(Clone, Debug, Args)]
struct PrimaryImpactCli {
    #[command(flatten)]
    read: PrimaryReadCli,
    #[arg(long)]
    staged: bool,
    #[arg(long, conflicts_with = "staged")]
    base_ref: Option<String>,
    #[arg(long, requires = "base_ref")]
    head_ref: Option<String>,
    #[arg(long)]
    max_depth: Option<usize>,
}

#[derive(Clone, Debug, Args)]
struct PrimaryWorkflowCli {
    /// Strict elements.workflow/1.0 JSON request.
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    /// Read the strict workflow request from standard input.
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    /// Mixed retained/native v6 architecture JSONL.
    #[arg(long, value_name = "PATH", required = true)]
    v6_records: PathBuf,
    /// Immutable Element-change ledger.
    #[arg(long = "change-ledger", value_name = "PATH", required = true)]
    change_ledger: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryGateCli {
    /// Canonical JSON request containing the exact proposal and witness.
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    /// Read the canonical JSON request from standard input.
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum PrimaryArchitecturePlanRequest {
    Proposal {
        attribution: PrimaryRevisionAttribution,
        proposal: Box<PrimaryAssertionProposal>,
    },
    Transition {
        assertion_id: String,
        attribution: PrimaryRevisionAttribution,
        transition: PrimaryAssertionTransition,
    },
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryRevisionAttribution {
    revision_id: arch_schema::V6Identity,
    recorded_at: arch_schema::V6Identity,
    provenance: arch_schema::V6Provenance,
}

impl From<PrimaryRevisionAttribution> for elements_core::planned_assertions::RevisionAttribution {
    fn from(value: PrimaryRevisionAttribution) -> Self {
        Self {
            revision_id: value.revision_id,
            recorded_at: value.recorded_at,
            provenance: value.provenance,
        }
    }
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryAssertionProposal {
    assertion_id: arch_schema::V6Identity,
    project_id: arch_schema::ProjectId,
    applicability: arch_schema::ApplicabilityContext,
    rationale: String,
    target: arch_schema::PlannedAssertionTarget,
    #[serde(default)]
    realization_work_refs: Vec<arch_schema::V6RealizationWorkReference>,
}

impl From<PrimaryAssertionProposal> for elements_core::planned_assertions::AssertionProposal {
    fn from(value: PrimaryAssertionProposal) -> Self {
        Self {
            assertion_id: value.assertion_id,
            project_id: value.project_id,
            applicability: value.applicability,
            rationale: value.rationale,
            target: value.target,
            realization_work_refs: value.realization_work_refs,
        }
    }
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryAssertionRevision {
    applicability: arch_schema::ApplicabilityContext,
    rationale: String,
    target: arch_schema::PlannedAssertionTarget,
    #[serde(default)]
    realization_work_refs: Vec<arch_schema::V6RealizationWorkReference>,
}

impl From<PrimaryAssertionRevision> for elements_core::planned_assertions::AssertionRevision {
    fn from(value: PrimaryAssertionRevision) -> Self {
        Self {
            applicability: value.applicability,
            rationale: value.rationale,
            target: value.target,
            realization_work_refs: value.realization_work_refs,
        }
    }
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryReviewAttribution {
    actor: arch_schema::V6Identity,
    authority_witness: arch_schema::ContentWitness,
    rationale: arch_schema::V6Identity,
}

impl From<PrimaryReviewAttribution> for elements_core::planned_assertions::ReviewAttribution {
    fn from(value: PrimaryReviewAttribution) -> Self {
        Self {
            actor: value.actor,
            authority_witness: value.authority_witness,
            rationale: value.rationale,
        }
    }
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PrimaryAssertionTransition {
    Revise {
        revision: Box<PrimaryAssertionRevision>,
    },
    Accept {
        review: PrimaryReviewAttribution,
    },
    Defer {
        rationale: String,
    },
    Reject {
        review: PrimaryReviewAttribution,
    },
    Withdraw {
        review: PrimaryReviewAttribution,
    },
    NotApplicable {
        review: PrimaryReviewAttribution,
    },
    Replace {
        decision: PrimaryReviewAttribution,
        replacement_assertion_id: arch_schema::V6Identity,
    },
    Supersede {
        decision: PrimaryReviewAttribution,
        replacement_assertion_id: arch_schema::V6Identity,
    },
}

impl From<PrimaryAssertionTransition> for elements_core::planned_assertions::AssertionTransition {
    fn from(value: PrimaryAssertionTransition) -> Self {
        use elements_core::planned_assertions::AssertionTransition;
        match value {
            PrimaryAssertionTransition::Revise { revision } => {
                AssertionTransition::Revise(Box::new((*revision).into()))
            }
            PrimaryAssertionTransition::Accept { review } => {
                AssertionTransition::Accept(review.into())
            }
            PrimaryAssertionTransition::Defer { rationale } => {
                AssertionTransition::Defer { rationale }
            }
            PrimaryAssertionTransition::Reject { review } => {
                AssertionTransition::Reject(review.into())
            }
            PrimaryAssertionTransition::Withdraw { review } => {
                AssertionTransition::Withdraw(review.into())
            }
            PrimaryAssertionTransition::NotApplicable { review } => {
                AssertionTransition::NotApplicable(review.into())
            }
            PrimaryAssertionTransition::Replace {
                decision,
                replacement_assertion_id,
            } => AssertionTransition::Replace {
                decision: decision.into(),
                replacement_assertion_id,
            },
            PrimaryAssertionTransition::Supersede {
                decision,
                replacement_assertion_id,
            } => AssertionTransition::Supersede {
                decision: decision.into(),
                replacement_assertion_id,
            },
        }
    }
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryArchitectureDecisionRequest {
    plan: arch_schema::ArchitectureMutationPlan,
    decision: arch_schema::ArchitectureDecisionDisposition,
    actor: arch_schema::V6Identity,
    reason: String,
    decided_at: arch_schema::V6Identity,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryArchitectureApplyRequest {
    plan: arch_schema::ArchitectureMutationPlan,
    actor: arch_schema::V6Identity,
    applied_at: arch_schema::V6Identity,
}

#[derive(Clone, Debug, Parser)]
#[command(
    name = "elements-rust",
    version,
    about = "Architecture engine for agents and automation"
)]
#[command(group(ArgGroup::new("robot_command").required(true).multiple(false).args([
    "robot_help", "robot_summary", "robot_node", "robot_graph", "robot_cycles",
    "robot_hotspots", "robot_layers", "robot_violations", "robot_search",
    "robot_topo_sort", "robot_shortest_path", "robot_diff", "robot_progress",
    "robot_rollup", "robot_context", "robot_impact", "robot_plan", "robot_plan_node", "robot_reconcile",
    "robot_v6_workflow"
])))]
#[allow(clippy::struct_excessive_bools)] // mirrors the established Go flag surface
struct Cli {
    /// Architecture JSONL dataset. Options may appear before or after this value.
    dataset: Option<PathBuf>,

    /// Git worktree for repository-aware commands such as impact analysis.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    #[arg(long, hide = true)]
    robot_help: bool,
    #[arg(long, hide = true)]
    robot_summary: bool,
    #[arg(long, value_name = "ID_OR_PATH", hide = true)]
    robot_node: Option<String>,
    #[arg(long, hide = true)]
    robot_graph: bool,
    #[arg(long, hide = true)]
    robot_cycles: bool,
    #[arg(long, hide = true)]
    robot_hotspots: bool,
    #[arg(long, hide = true)]
    robot_layers: bool,
    #[arg(long, hide = true)]
    robot_violations: bool,
    #[arg(long, value_name = "QUERY", hide = true)]
    robot_search: Option<String>,
    #[arg(long, hide = true)]
    robot_topo_sort: bool,
    #[arg(long, num_args = 2, value_names = ["FROM", "TO"], hide = true)]
    robot_shortest_path: Option<Vec<String>>,
    #[arg(long, hide = true)]
    robot_diff: bool,
    #[arg(long, hide = true)]
    robot_progress: bool,
    #[arg(long, hide = true)]
    robot_rollup: bool,
    /// Retrieve ranked architecture context for a task query, element ID, or path.
    #[arg(long, value_name = "QUERY_OR_ELEMENT", hide = true)]
    robot_context: Option<String>,
    #[arg(long, hide = true)]
    robot_impact: bool,
    #[arg(long, hide = true)]
    robot_plan: bool,
    #[arg(long, value_name = "PLANNED_ID", hide = true)]
    robot_plan_node: Option<String>,
    #[arg(long, hide = true)]
    robot_reconcile: bool,
    /// Execute one typed Specification 6 workflow request from this JSON file.
    #[arg(long, value_name = "REQUEST_JSON", hide = true)]
    robot_v6_workflow: Option<PathBuf>,
    /// Mixed retained/native v6 architecture JSONL used by --robot-v6-workflow.
    #[arg(long, default_value = arch_app::change_provider::DEFAULT_V6_RECORDS)]
    v6_records: PathBuf,
    /// Immutable Element-change ledger used by --robot-v6-workflow.
    #[arg(
        long = "change-ledger",
        default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER
    )]
    workflow_change_ledger: PathBuf,

    #[arg(long, value_enum, default_value_t = Scope::All)]
    scope: Scope,
    #[arg(long, default_value = "all")]
    kinds: KindSet,
    #[arg(long, value_parser = clap::value_parser!(usize))]
    limit: Option<usize>,
    #[arg(long)]
    compact: bool,
    /// Hard maximum for serialized graph and rollup output, including the trailing newline.
    #[arg(long, value_parser = clap::value_parser!(usize))]
    byte_budget: Option<usize>,
    /// Hard maximum used only when context resolution selects no graph anchors.
    #[arg(long, value_parser = clap::value_parser!(usize))]
    resolution_byte_budget: Option<usize>,
    /// Approximate token budget, conservatively enforced as four UTF-8 bytes per token.
    #[arg(long, value_parser = clap::value_parser!(usize), conflicts_with = "byte_budget")]
    token_budget: Option<usize>,
    /// Opaque continuation returned by a budget-truncated graph or rollup response.
    #[arg(long)]
    continuation_token: Option<String>,
    /// Dependency traversal direction for --robot-context.
    #[arg(long, value_enum, default_value_t)]
    direction: Direction,
    /// Dependency traversal depth for --robot-context.
    #[arg(long, default_value_t = 2)]
    depth: usize,
    #[arg(long, default_value = "")]
    path_prefix: String,
    #[arg(long, default_value = "")]
    language: String,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    is_test: Option<bool>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    is_generated: Option<bool>,
    #[arg(long, default_value = "")]
    layer: String,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    in_cycle: Option<bool>,
    #[arg(long, default_value = "")]
    package: String,
    #[arg(long = "tag", value_delimiter = ',')]
    tags: Vec<String>,
    #[arg(long, value_enum, default_value_t = ScaffoldCheck::Warn)]
    scaffold_check: ScaffoldCheck,
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    #[arg(long)]
    old: Option<PathBuf>,
    #[arg(long)]
    new: Option<PathBuf>,
    #[arg(long)]
    staged: bool,
    #[arg(long)]
    base_ref: Option<String>,
    #[arg(long)]
    head_ref: Option<String>,
    #[arg(long)]
    max_depth: Option<usize>,
    #[arg(long = "plan-parent-id")]
    plan_parent_id: Option<String>,
    #[arg(long = "lifecycle", value_delimiter = ',')]
    lifecycle: Vec<String>,
    #[arg(long = "specificity", value_delimiter = ',')]
    specificity: Vec<String>,
    #[arg(long)]
    mismatches_only: bool,
    #[arg(long)]
    actionable_only: bool,
    #[arg(long = "intent-repository", default_value = "")]
    intent_repository: String,
    #[arg(long, default_value = "")]
    branch: String,
    #[arg(long, default_value = "")]
    profile: String,
    #[arg(long, default_value = "")]
    environment: String,
    #[arg(long = "changed-id")]
    changed_ids: Vec<String>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)] // Diff paths are consumed by the separate streaming dispatch.
enum RobotCommand {
    Help,
    Summary,
    Node(String),
    Graph,
    GraphAnchor(String),
    Cycles,
    Hotspots,
    Layers,
    Violations,
    Search(String),
    TopoSort,
    ShortestPath {
        from: String,
        to: String,
    },
    Diff {
        old: PathBuf,
        new: PathBuf,
    },
    Progress,
    Rollup,
    Context(String),
    Plan {
        options: PlanOptions,
        evaluation: IntentEvaluationOptions,
    },
    PlanNode {
        id: String,
        evaluation: IntentEvaluationOptions,
    },
    Reconcile(IntentEvaluationOptions),
    V6Workflow {
        request: PathBuf,
        records: PathBuf,
        change_ledger: PathBuf,
    },
    Impact {
        mode: ChangeMode,
        max_depth: Option<usize>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CommonOptions {
    scope: Scope,
    kinds: KindSet,
    limit: Option<usize>,
    compact: bool,
    format: OutputFormat,
    path_prefix: String,
    language: String,
    is_test: Option<bool>,
    is_generated: Option<bool>,
    layer: String,
    in_cycle: Option<bool>,
    package: String,
    tags: Vec<String>,
    byte_budget: Option<usize>,
    resolution_byte_budget: Option<usize>,
    continuation_token: Option<String>,
    direction: Direction,
    depth: usize,
}

struct Invocation {
    command: RobotCommand,
    options: CommonOptions,
    dataset: Option<DatasetContext>,
}

impl Cli {
    fn command(&self) -> Result<RobotCommand, MachineError> {
        let command = if self.robot_help {
            RobotCommand::Help
        } else if self.robot_summary {
            RobotCommand::Summary
        } else if let Some(value) = &self.robot_node {
            RobotCommand::Node(value.clone())
        } else if self.robot_graph {
            RobotCommand::Graph
        } else if self.robot_cycles {
            RobotCommand::Cycles
        } else if self.robot_hotspots {
            RobotCommand::Hotspots
        } else if self.robot_layers {
            RobotCommand::Layers
        } else if self.robot_violations {
            RobotCommand::Violations
        } else if let Some(value) = &self.robot_search {
            RobotCommand::Search(value.clone())
        } else if self.robot_topo_sort {
            RobotCommand::TopoSort
        } else if let Some(values) = &self.robot_shortest_path {
            RobotCommand::ShortestPath {
                from: values[0].clone(),
                to: values[1].clone(),
            }
        } else if self.robot_diff {
            let old = self
                .old
                .clone()
                .ok_or_else(|| invalid("--robot-diff requires --old"))?;
            let new = self
                .new
                .clone()
                .ok_or_else(|| invalid("--robot-diff requires --new"))?;
            RobotCommand::Diff { old, new }
        } else if self.robot_progress {
            RobotCommand::Progress
        } else if self.robot_rollup {
            RobotCommand::Rollup
        } else if let Some(focus) = &self.robot_context {
            RobotCommand::Context(focus.clone())
        } else if self.robot_plan {
            RobotCommand::Plan {
                options: PlanOptions {
                    limit: self
                        .limit
                        .unwrap_or(arch_app::robot_plan::DEFAULT_PLAN_LIMIT),
                    parent_id: self.plan_parent_id.clone(),
                    lifecycle: parse_intent_filter(&self.lifecycle, "lifecycle")?,
                    specificity: parse_intent_filter(&self.specificity, "specificity")?,
                    mismatches_only: self.mismatches_only,
                    actionable_only: self.actionable_only,
                    ..PlanOptions::default()
                },
                evaluation: self.intent_evaluation(),
            }
        } else if let Some(id) = &self.robot_plan_node {
            RobotCommand::PlanNode {
                id: id.clone(),
                evaluation: self.intent_evaluation(),
            }
        } else if self.robot_reconcile {
            RobotCommand::Reconcile(self.intent_evaluation())
        } else if let Some(request) = &self.robot_v6_workflow {
            RobotCommand::V6Workflow {
                request: request.clone(),
                records: self.v6_records.clone(),
                change_ledger: self.workflow_change_ledger.clone(),
            }
        } else {
            if self.staged && self.base_ref.is_some() {
                return Err(invalid("--staged conflicts with --base-ref"));
            }
            if self.head_ref.is_some() && self.base_ref.is_none() {
                return Err(invalid("--head-ref requires --base-ref"));
            }
            let mode = if self.staged {
                ChangeMode::Staged
            } else if let Some(base) = &self.base_ref {
                ChangeMode::RefPair {
                    base: base.clone(),
                    head: self.head_ref.clone().unwrap_or_else(|| "HEAD".into()),
                }
            } else {
                ChangeMode::Worktree
            };
            RobotCommand::Impact {
                mode,
                max_depth: self.max_depth,
            }
        };
        Ok(command)
    }

    fn intent_evaluation(&self) -> IntentEvaluationOptions {
        IntentEvaluationOptions {
            repository: self.intent_repository.clone(),
            branch: self.branch.clone(),
            profile: self.profile.clone(),
            environment: self.environment.clone(),
            changed_ids: self.changed_ids.iter().cloned().collect(),
        }
    }
}

fn parse_intent_filter<T>(values: &[String], name: &str) -> Result<BTreeSet<T>, MachineError>
where
    T: serde::de::DeserializeOwned + Ord,
{
    values
        .iter()
        .map(|value| {
            serde_json::from_value(serde_json::Value::String(value.clone()))
                .map_err(|_| invalid(&format!("unknown {name} {value:?}")))
        })
        .collect()
}

fn invalid(message: &str) -> MachineError {
    MachineError::new(arch_app::ErrorKind::InvalidInput, message, true)
}

fn initialize(cli: Cli, working_directory: &std::path::Path) -> Result<Invocation, MachineError> {
    let mut command = cli.command()?;
    if let RobotCommand::V6Workflow {
        request,
        records,
        change_ledger,
    } = &mut command
    {
        *request = resolve_cli_path(request, working_directory);
        *records = resolve_cli_path(records, working_directory);
        *change_ledger = resolve_cli_path(change_ledger, working_directory);
    }
    if (cli.byte_budget.is_some() || cli.token_budget.is_some() || cli.continuation_token.is_some())
        && !matches!(
            command,
            RobotCommand::Graph | RobotCommand::Rollup | RobotCommand::Context(_)
        )
    {
        return Err(invalid(
            "--byte-budget and --continuation-token apply only to --robot-graph, --robot-rollup, and --robot-context",
        ));
    }
    if cli.resolution_byte_budget.is_some() && !matches!(command, RobotCommand::Context(_)) {
        return Err(invalid(
            "--resolution-byte-budget applies only to --robot-context",
        ));
    }
    let dataset = match command {
        RobotCommand::Help | RobotCommand::Diff { .. } | RobotCommand::V6Workflow { .. } => None,
        _ => Some(DatasetContext::load_with_repository(
            cli.dataset.as_deref(),
            working_directory,
            cli.repo.as_deref(),
        )?),
    };
    Ok(Invocation {
        command,
        options: CommonOptions {
            scope: cli.scope,
            kinds: cli.kinds,
            limit: cli.limit,
            compact: cli.compact,
            format: cli.format,
            path_prefix: cli.path_prefix,
            language: cli.language,
            is_test: cli.is_test,
            is_generated: cli.is_generated,
            layer: cli.layer,
            in_cycle: cli.in_cycle,
            package: cli.package,
            byte_budget: cli
                .byte_budget
                .or_else(|| cli.token_budget.map(|tokens| tokens.saturating_mul(4))),
            resolution_byte_budget: cli.resolution_byte_budget,
            continuation_token: cli.continuation_token,
            direction: cli.direction,
            depth: cli.depth,
            tags: cli.tags,
        },
        dataset,
    })
}

/// Execute one typed structural invocation without transport projection.
#[allow(clippy::too_many_lines)] // exhaustive robot command routing stays in one transport boundary
fn execute(invocation: &Invocation) -> Result<Option<serde_json::Value>, MachineError> {
    let context = invocation.dataset.as_ref();
    let filter = graph_filter(&invocation.options, context);
    let value = match invocation.command {
        RobotCommand::Help => Some(Ok(capability_manifest())),
        RobotCommand::Summary => Some(serde_json::to_value(summary(
            context.expect("dataset initialized"),
            &read_filter(&invocation.options),
        ))),
        RobotCommand::Node(ref query) => Some(serde_json::to_value(node(
            context.expect("dataset initialized"),
            query,
            &read_filter(&invocation.options),
        )?)),
        RobotCommand::Search(ref query) => Some(serde_json::to_value(search(
            context.expect("dataset initialized"),
            query,
            &read_filter(&invocation.options),
        ))),
        RobotCommand::Graph => Some(if let Some(budget) = invocation.options.byte_budget {
            serde_json::to_value(
                budgeted_graph_response(
                    &context.expect("dataset initialized").model,
                    &filter,
                    budget,
                    invocation.options.continuation_token.as_deref(),
                )
                .map_err(|message| invalid(&message))?,
            )
        } else {
            if invocation.options.continuation_token.is_some() {
                return Err(invalid("--continuation-token requires --byte-budget"));
            }
            serde_json::to_value(graph_response(
                &context.expect("dataset initialized").model,
                &filter,
            ))
        }),
        RobotCommand::GraphAnchor(ref query) => {
            if invocation.options.continuation_token.is_some() {
                return Err(invalid(
                    "--continuation-token is reserved for the canonical structural response envelope",
                ));
            }
            let mut anchored_filter =
                graph_anchor_filter(context.expect("dataset initialized"), query, &filter)?;
            if invocation.options.kinds.0.is_empty() {
                anchored_filter.kinds.clear();
            }
            Some(serde_json::to_value(graph_response(
                &context.expect("dataset initialized").model,
                &anchored_filter,
            )))
        }
        RobotCommand::Cycles => Some(serde_json::to_value(cycles_response(
            &context.expect("dataset initialized").model,
            &filter,
        ))),
        RobotCommand::Hotspots => Some(serde_json::to_value(hotspots_response(
            &context.expect("dataset initialized").model,
            &filter,
        ))),
        RobotCommand::Layers => Some(serde_json::to_value(layers_response(
            context.expect("dataset initialized"),
            &LayersOptions {
                scope: scope_name(invocation.options.scope).into(),
                kind_names: invocation.options.kinds.0.clone(),
                kinds: filter.kinds.clone(),
                limit: invocation.options.limit,
                compact: invocation.options.compact,
                allowed_ids: Some(filtered_ids(
                    context.expect("dataset initialized"),
                    &read_filter(&invocation.options),
                )),
            },
        ))),
        RobotCommand::Rollup => Some({
            let value = serde_json::to_value(rollup_response(
                context.expect("dataset initialized"),
                &RollupOptions {
                    scope: scope_name(invocation.options.scope).into(),
                    kinds: explicit_kinds(&invocation.options.kinds),
                    limit: invocation.options.limit,
                    compact: invocation.options.compact,
                    allowed_ids: Some(filtered_ids(
                        context.expect("dataset initialized"),
                        &read_filter(&invocation.options),
                    )),
                },
            ));
            match (value, invocation.options.byte_budget) {
                (Ok(value), Some(budget)) => Ok(budget_rollup(
                    &value,
                    budget,
                    invocation.options.continuation_token.as_deref(),
                )?),
                (Ok(value), None) => {
                    if invocation.options.continuation_token.is_some() {
                        return Err(invalid("--continuation-token requires --byte-budget"));
                    }
                    Ok(value)
                }
                (Err(error), _) => Err(error),
            }
        }),
        RobotCommand::Context(ref focus) => Some(serde_json::to_value(context_response(
            context.expect("dataset initialized"),
            &ContextOptions {
                focus: focus.clone(),
                direction: match invocation.options.direction {
                    Direction::Dependencies => ContextDirection::Dependencies,
                    Direction::Reverse => ContextDirection::Reverse,
                    Direction::Both => ContextDirection::Both,
                },
                depth: invocation.options.depth,
                byte_budget: invocation.options.byte_budget.unwrap_or(16_000),
                resolution_byte_budget: invocation.options.resolution_byte_budget,
                continuation_token: invocation.options.continuation_token.clone(),
                filter: read_filter(&invocation.options),
            },
        )?)),
        RobotCommand::Plan {
            ref options,
            ref evaluation,
        } => Some(serde_json::to_value(plan_response(
            context.expect("dataset initialized"),
            evaluation,
            options,
        )?)),
        RobotCommand::PlanNode {
            ref id,
            ref evaluation,
        } => Some(serde_json::to_value(plan_node_response(
            context.expect("dataset initialized"),
            evaluation,
            id,
        )?)),
        RobotCommand::Reconcile(ref evaluation) => {
            let mut response = reconciliation(context.expect("dataset initialized"), evaluation)?;
            if let Some(limit) = invocation.options.limit {
                response.result.findings.truncate(limit);
            }
            Some(serde_json::to_value(response))
        }
        RobotCommand::V6Workflow {
            ref request,
            ref records,
            ref change_ledger,
        } => {
            let request = read_v6_workflow_request(request)?;
            let dataset =
                arch_app::change_provider::load_v6_workflow_dataset(records, change_ledger)?;
            Some(serde_json::to_value(
                arch_app::workflow_v6::execute_dataset(
                    arch_app::workflow_v6::WorkflowDataset {
                        v6_records: &dataset.v6_records,
                        change_records: &dataset.change_records,
                    },
                    &request,
                )?,
            ))
        }
        RobotCommand::Impact {
            ref mode,
            max_depth,
        } => Some(serde_json::to_value(ImpactService::default().analyze(
            context.expect("dataset initialized"),
            mode,
            max_depth,
        )?)),
        RobotCommand::ShortestPath { ref from, ref to } => Some(serde_json::to_value(
            shortest_path_response(context.expect("dataset initialized"), from, to),
        )),
        RobotCommand::TopoSort => Some(serde_json::to_value(topological_sort_response(
            context.expect("dataset initialized"),
        ))),
        RobotCommand::Violations => Some(serde_json::to_value(violations_response(
            context.expect("dataset initialized"),
        )?)),
        RobotCommand::Progress => Some(serde_json::to_value(robot_progress(
            context.expect("dataset initialized"),
        ))),
        RobotCommand::Diff { .. } => None,
    };
    value
        .map(|value| {
            value.map_err(|e| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("serialize robot response: {e}"),
                    false,
                )
            })
        })
        .transpose()
}

/// Retained robot transport: preserve the historical unwrapped output shape.
fn dispatch(
    invocation: &Invocation,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> Result<(), MachineError> {
    if let Some(value) = execute(invocation)? {
        write_output(&value, invocation.options.format, stdout, stderr)?;
    }
    Ok(())
}

fn graph_anchor_filter(
    context: &DatasetContext,
    query: &str,
    base: &GraphFilter,
) -> Result<GraphFilter, MachineError> {
    let resolved = node(context, query, &RobotFilter::default())?;
    let mut neighborhood = BTreeSet::from([resolved.id]);
    neighborhood.extend(
        resolved
            .dependencies
            .into_iter()
            .map(|dependency| dependency.target_id),
    );
    neighborhood.extend(
        resolved
            .reverse_dependencies
            .into_iter()
            .map(|dependency| dependency.target_id),
    );
    neighborhood.extend(resolved.parents.into_iter().map(|parent| parent.related_id));
    neighborhood.extend(resolved.children.into_iter().map(|child| child.related_id));
    if let Some(allowed) = &base.allowed_ids {
        neighborhood.retain(|id| allowed.contains(id));
    }
    Ok(GraphFilter {
        production_only: base.production_only,
        tests_only: base.tests_only,
        kinds: base.kinds.clone(),
        limit: base.limit,
        allowed_ids: Some(neighborhood),
    })
}

fn resolve_cli_path(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

fn read_v6_workflow_request(
    path: &Path,
) -> Result<arch_app::workflow_v6::WorkflowRequest, MachineError> {
    let bytes = fs::read(path).map_err(|error| {
        MachineError::new(
            if error.kind() == io::ErrorKind::NotFound {
                arch_app::ErrorKind::NotFound
            } else {
                arch_app::ErrorKind::Internal
            },
            format!("read v6 workflow request {}: {error}", path.display()),
            error.kind() != io::ErrorKind::InvalidData,
        )
        .with_detail("path", path.display().to_string())
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            format!("invalid v6 workflow request {}: {error}", path.display()),
            false,
        )
        .with_detail("path", path.display().to_string())
    })
}

fn write_output(
    value: &serde_json::Value,
    format: OutputFormat,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> Result<(), MachineError> {
    let json = serde_json::to_vec_pretty(value).map_err(|e| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize robot response: {e}"),
            false,
        )
    })?;
    if format == OutputFormat::Toon {
        let mut command = Command::new("tru");
        command
            .arg("--encode")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(value) = std::env::var("TOON_KEY_FOLDING") {
            command.args(["--key-folding", &value]);
        }
        if let Ok(value) = std::env::var("TOON_INDENT")
            && let Ok(indent) = value.parse::<u8>()
        {
            command.args(["--indent", &indent.min(16).to_string()]);
        }
        match command.spawn() {
            Ok(mut child) => {
                if let Some(mut input) = child.stdin.take() {
                    io::Write::write_all(&mut input, &json).map_err(|e| output_error(&e))?;
                }
                let output = child.wait_with_output().map_err(|e| output_error(&e))?;
                if output.status.success() {
                    stdout
                        .write_all(&output.stdout)
                        .map_err(|e| output_error(&e))?;
                    if !output.stdout.ends_with(b"\n") {
                        writeln!(stdout).map_err(|e| output_error(&e))?;
                    }
                    return Ok(());
                }
                writeln!(
                    stderr,
                    "elements-rust: tru encoding failed; falling back to JSON"
                )
                .map_err(|e| output_error(&e))?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                writeln!(stderr, "elements-rust: tru not found; falling back to JSON")
                    .map_err(|e| output_error(&e))?;
            }
            Err(error) => {
                return Err(MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("start tru: {error}"),
                    true,
                ));
            }
        }
    }
    stdout.write_all(&json).map_err(|e| output_error(&e))?;
    writeln!(stdout).map_err(|e| output_error(&e))?;
    Ok(())
}

fn budget_rollup(
    complete: &serde_json::Value,
    byte_budget: usize,
    continuation_token: Option<&str>,
) -> Result<serde_json::Value, MachineError> {
    const SECTIONS: [&str; 5] = [
        "hierarchy",
        "subsystems",
        "entrypoints",
        "bridges",
        "inspection_order",
    ];
    let offset = match continuation_token {
        None => 0,
        Some(token) => token
            .strip_prefix("rollup-budget-v1:")
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or_else(|| invalid("invalid rollup continuation token"))?,
    };
    let mut flat = Vec::new();
    let mut totals = serde_json::Map::new();
    for section in SECTIONS {
        let values = complete
            .get(section)
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        totals.insert(section.into(), serde_json::json!(values.len()));
        flat.extend(values.into_iter().map(|value| (section, value)));
    }
    if offset > flat.len() {
        return Err(invalid(
            "rollup continuation token is beyond the available orientation entries",
        ));
    }
    let mut best = None;
    for count in 0..=flat.len() - offset {
        let mut candidate = complete.clone();
        for section in SECTIONS {
            candidate[section] = serde_json::json!([]);
        }
        let mut returned = serde_json::Map::new();
        for section in SECTIONS {
            returned.insert(section.into(), serde_json::json!(0));
        }
        for (section, value) in flat.iter().skip(offset).take(count) {
            candidate[*section]
                .as_array_mut()
                .expect("rollup section initialized as array")
                .push(value.clone());
            returned[*section] = serde_json::json!(returned[*section].as_u64().unwrap_or(0) + 1);
        }
        let end = offset + count;
        let truncated = end < flat.len();
        let omitted = SECTIONS
            .into_iter()
            .filter(|section| {
                returned[*section].as_u64().unwrap_or(0) < totals[*section].as_u64().unwrap_or(0)
            })
            .collect::<Vec<_>>();
        candidate["budget"] = serde_json::json!({
            "byte_budget": byte_budget,
            "total_entries": flat.len(),
            "section_totals": totals,
            "returned_entries": count,
            "returned_by_section": returned,
            "omitted_sections": omitted,
        });
        candidate["continuation_token"] = if truncated {
            serde_json::json!(format!("rollup-budget-v1:{end}"))
        } else {
            serde_json::Value::Null
        };
        candidate["truncated"] = serde_json::json!(truncated);
        let size = serde_json::to_vec_pretty(&candidate)
            .map_err(|error| invalid(&format!("serialize rollup budget response: {error}")))?
            .len()
            + 1;
        if size > byte_budget {
            break;
        }
        if count > 0 || offset == flat.len() {
            best = Some(candidate);
        }
    }
    best.ok_or_else(|| {
        invalid(&format!(
            "byte budget {byte_budget} is too small for rollup response metadata"
        ))
    })
}

fn output_error(error: &io::Error) -> MachineError {
    MachineError::new(
        arch_app::ErrorKind::Internal,
        format!("write robot response: {error}"),
        true,
    )
}

#[allow(clippy::too_many_lines)] // one stable public discovery document remains reviewable together
fn capability_manifest() -> serde_json::Value {
    let commands = robot_commands();
    serde_json::json!({
        "manifest_version":"1", "engine":{"name":"elements-rust","version":env!("CARGO_PKG_VERSION")},
        "discovery_command":"elements-rust --robot-help",
        "filter_semantics":"conjunctive",
        "robot_shared_filters":[
            {"name":"--scope","type":"string","values":["all","production","tests"]},
            {"name":"--kinds","type":"string","values":["file,package,symbol,module,crate_target"]},
            {"name":"--limit","type":"integer"}, {"name":"--compact","type":"boolean"},
            {"name":"--byte-budget","type":"integer","commands":["--robot-graph","--robot-rollup","--robot-context"]},
            {"name":"--resolution-byte-budget","type":"integer","commands":["--robot-context"]},
            {"name":"--token-budget","type":"integer","commands":["--robot-graph","--robot-rollup","--robot-context"]},
            {"name":"--continuation-token","type":"string","commands":["--robot-graph","--robot-rollup","--robot-context"]},
            {"name":"--direction","type":"string","values":["dependencies","reverse","both"],"commands":["--robot-context"]},
            {"name":"--depth","type":"integer","commands":["--robot-context"]},
            {"name":"--format","type":"string","values":["json","toon"]}
            ,{"name":"--path-prefix","type":"string"}
            ,{"name":"--language","type":"string"}
            ,{"name":"--is-test","type":"boolean"}
            ,{"name":"--is-generated","type":"boolean"}
            ,{"name":"--layer","type":"string"}
            ,{"name":"--in-cycle","type":"boolean"}
            ,{"name":"--package","type":"string"}
            ,{"name":"--tag","type":"string","repeatable":true}
        ],
        "intent_filters":[
            {"name":"--plan-parent-id","type":"string"},
            {"name":"--lifecycle","type":"string"},
            {"name":"--specificity","type":"string"},
            {"name":"--mismatches-only","type":"boolean"},
            {"name":"--actionable-only","type":"boolean"},
            {"name":"--intent-repository","type":"string"},
            {"name":"--branch","type":"string"},
            {"name":"--profile","type":"string"},
            {"name":"--environment","type":"string"},
            {"name":"--changed-id","type":"string","repeatable":true}
        ],
        "schemas":{
            "robot.context":context_response_schema(),
            "elements.workflow":arch_app::workflow_v6::WORKFLOW_SCHEMA_VERSION,
            "elements.capabilities.v6":arch_schema::V6_CAPABILITIES_SCHEMA_VERSION,
            "elements.operation_registry":arch_app::operation_registry::REGISTRY_SCHEMA_VERSION
        },
        "structural_operation_registry":{
            "schema_version":arch_app::operation_registry::REGISTRY_SCHEMA_VERSION,
            "operations":arch_app::operation_registry::operations()
        },
        "robot_context_capabilities":{
            "query_normalization":{"supported":true,"version":"1.1"},
            "weighted_resolution":{"supported":true,"version":"1.2","decision_evidence":true},
            "ambiguity_classes":["strong","ambiguous","weak"],
            "selected_anchor_cardinality":{"minimum":0,"maximum":3},
            "multi_anchor":{"supported":true,"policy":"evidence_distinct_union_coverage"},
            "cursor":{"version":3,"prefix":"context-budget-v3"},
            "resolution_only_budget":true
        },
        "planned_architecture_capabilities":{
            "legacy_projection":{"supported":true,"schema_versions":["1.1","elements.intent/2.0"]},
            "v5_projection":{
                "supported":true,
                "schema_version":"elements.intent/3.0",
                "current_revision":true,
                "singular_primary_realization":true,
                "reverse_primary_uniqueness":true,
                "supporting_evidence_is_non_primary":true,
                "lifecycle_decisions":true,
                "realization_work_refs":true,
                "freshness_states":["current","stale","indeterminate"],
                "resolution_states":["missing","realized","ambiguous","overlap","composed","stale","indeterminate","not_applicable"]
            }
        },
        "native_v6_capabilities":{
            "discovery":{"command":"elements-rust capabilities --contract-version 6.0","schema_version":arch_schema::V6_CAPABILITIES_SCHEMA_VERSION},
            "workflow_adapter":{"command":"elements-rust --robot-v6-workflow <request.json> --v6-records <records.jsonl> --change-ledger <changes.jsonl>","contract_version":arch_app::workflow_v6::WORKFLOW_SCHEMA_VERSION},
            "migration_audit":{"command":"elements-rust intent migration-v6-audit","read_only":true},
            "migration_apply":{"command":"elements-rust intent migration-v6-apply","append_only":true},
            "reference_version":"4.0",
            "legacy_default_unchanged":true
        },
        "governed_automation": arch_app::automation_machine::capabilities(),
        "migration_capabilities":{
            "specification_5_audit":{
                "supported":true,
                "read_only":true,
                "command":"elements-rust intent migration-audit-v5",
                "source_schema_versions":["1.1","elements.intent/2.0"],
                "target_schema_version":"elements.intent/3.0",
                "invents_decomposition":false,
                "dispositions":[
                    "concrete_one_to_one_candidate",
                    "missing_candidate",
                    "multi_match_needing_decomposition",
                    "overlap_needing_resolution",
                    "unmapped_conceptual_record",
                    "explicit_lifecycle_decision_needed",
                    "composed_compatible"
                ]
            }
        },
        "commands":commands.into_iter().map(|(name,schema)| serde_json::json!({
            "name":format!("elements-rust {name}"),"category":"robot","schema":schema,"formats":["json","toon"],
            "capabilities": if name == "--robot-cycles" {
                vec!["cycle_relation_kinds", "cycle_granularity", "cycle_interpretation"]
            } else if matches!(name, "--robot-plan" | "--robot-plan-node" | "--robot-reconcile") {
                vec!["planned_architecture_v5", "singular_primary_realization", "current_planned_revision"]
            } else { Vec::<&str>::new() }
        })).collect::<Vec<_>>()
    })
}

fn robot_commands() -> [(&'static str, &'static str); 19] {
    [
        ("--robot-help", "capability.manifest"),
        ("--robot-summary", "robot.summary"),
        ("--robot-node", "robot.node"),
        ("--robot-search", "robot.search"),
        ("--robot-graph", "robot.graph"),
        ("--robot-cycles", "robot.cycles"),
        ("--robot-hotspots", "robot.hotspots"),
        ("--robot-layers", "robot.layers"),
        ("--robot-rollup", "robot.rollup"),
        ("--robot-context", "robot.context"),
        ("--robot-impact", "robot.impact"),
        ("--robot-shortest-path", "robot.shortest_path"),
        ("--robot-topo-sort", "robot.topo_sort"),
        ("--robot-violations", "robot.violations"),
        ("--robot-progress", "robot.progress"),
        ("--robot-plan", "robot.plan"),
        ("--robot-plan-node", "robot.plan_node"),
        ("--robot-reconcile", "robot.reconciliation"),
        (
            "--robot-v6-workflow",
            arch_app::workflow_v6::WORKFLOW_SCHEMA_VERSION,
        ),
    ]
}

#[allow(clippy::too_many_lines)] // complete public JSON Schema remains auditable in one value
fn context_response_schema() -> serde_json::Value {
    serde_json::json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "$id":"https://elements-rust.dev/schemas/robot.context/1.2",
        "title":"robot.context response",
        "type":"object",
        "additionalProperties":false,
        "required":["schema","schema_version","focus","original_query","normalization","resolution","matched_nodes","context_nodes","boundaries","budget","continuation_token","truncated"],
        "properties":{
            "schema":{"const":"robot.context"},
            "schema_version":{"const":"1.2"},
            "focus":{"type":"string"},
            "original_query":{"type":"string"},
            "normalization":{"$ref":"#/$defs/normalization"},
            "resolution":{"$ref":"#/$defs/resolution"},
            "matched_nodes":{"type":"array","items":{"$ref":"#/$defs/context_node"}},
            "context_nodes":{"type":"array","items":{"$ref":"#/$defs/context_node"}},
            "boundaries":{"type":"array","items":{"$ref":"#/$defs/boundary"}},
            "budget":{"$ref":"#/$defs/budget"},
            "continuation_token":{
                "type":["string","null"],
                "description":"Opaque v3 cursor bound to input artifacts, normalization/resolver versions, candidate witnesses, conjunctive filters, direction, depth, and ranked witnesses."
            },
            "truncated":{"type":"boolean"}
        },
        "$defs":{
            "ignored_term":{
                "type":"object","additionalProperties":false,"required":["value","reason"],
                "properties":{"value":{"type":"string"},"reason":{"type":"string"}}
            },
            "protected_term":{
                "type":"object","additionalProperties":false,"required":["value","kind"],
                "properties":{"value":{"type":"string"},"kind":{"enum":["exact_id","path","locator","namespaced_tag"]}}
            },
            "normalization":{
                "type":"object","additionalProperties":false,
                "required":["version","original","terms","phrases","protected_terms","ignored_terms","downweighted_terms"],
                "properties":{
                    "version":{"const":"1.1"},"original":{"type":"string"},
                    "terms":{"type":"array","items":{"type":"string"}},
                    "phrases":{"type":"array","items":{"type":"string"}},
                    "protected_terms":{"type":"array","items":{"$ref":"#/$defs/protected_term"}},
                    "ignored_terms":{"type":"array","items":{"$ref":"#/$defs/ignored_term"}},
                    "downweighted_terms":{"type":"array","items":{"$ref":"#/$defs/ignored_term"}}
                }
            },
            "anchor_evidence":{
                "type":"object","additionalProperties":false,
                "required":["total_score","matched_terms","unmatched_terms","matched_fields","exact_matches","protected_matches","term_rarity","tie_break_reason"],
                "properties":{
                    "total_score":{"type":"integer"},
                    "matched_terms":{"type":"array","items":{"type":"string"}},
                    "unmatched_terms":{"type":"array","items":{"type":"string"}},
                    "matched_fields":{"type":"array","items":{"type":"string"}},
                    "exact_matches":{"type":"array","items":{"type":"string"}},
                    "protected_matches":{"type":"array","items":{"type":"string"}},
                    "term_rarity":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["term","document_frequency","score_multiplier"],"properties":{"term":{"type":"string"},"document_frequency":{"type":"integer","minimum":1},"score_multiplier":{"type":"integer","minimum":1}}}},
                    "tie_break_reason":{"type":"string"}
                }
            },
            "resolution_candidate":{
                "type":"object","additionalProperties":false,"required":["id","kind","path","summary","layer","evidence"],
                "properties":{"id":{"type":"string"},"kind":{"type":"string"},"path":{"type":"string"},"summary":{"type":"string","maxLength":240},"layer":{"type":"string"},"evidence":{"$ref":"#/$defs/anchor_evidence"}}
            },
            "resolution":{
                "type":"object","additionalProperties":false,
                "required":["resolver_version","confidence","ambiguous","selection_mode","selected_anchor_ids","candidates","decision_evidence","follow_up_guidance"],
                "properties":{
                    "resolver_version":{"const":"1.2"},
                    "confidence":{"enum":["strong","ambiguous","weak"]},
                    "ambiguous":{"type":"boolean"},
                    "selection_mode":{"enum":["none","single","multi"]},
                    "selected_anchor_ids":{"type":"array","maxItems":3,"items":{"type":"string"}},
                    "candidates":{"type":"array","maxItems":3,"items":{"$ref":"#/$defs/resolution_candidate"}},
                    "decision_evidence":{"type":"object","additionalProperties":false,"required":["matched_salient_terms","total_salient_terms","coverage_basis_points","top_score","runner_up_score","separation_basis_points","exact_locator_match","high_specificity_field","rare_specific_match","multi_anchor_union_coverage_basis_points","thresholds_met","thresholds_missed"],"properties":{"matched_salient_terms":{"type":"integer"},"total_salient_terms":{"type":"integer"},"coverage_basis_points":{"type":"integer","minimum":0,"maximum":10000},"top_score":{"type":"integer"},"runner_up_score":{"type":["integer","null"]},"separation_basis_points":{"type":"integer","minimum":0,"maximum":10000},"exact_locator_match":{"type":"boolean"},"high_specificity_field":{"type":"boolean"},"rare_specific_match":{"type":"boolean"},"multi_anchor_union_coverage_basis_points":{"type":"integer","minimum":0,"maximum":10000},"thresholds_met":{"type":"array","items":{"type":"string"}},"thresholds_missed":{"type":"array","items":{"type":"string"}}}},
                    "follow_up_guidance":{"type":"array","items":{"type":"string"}}
                }
            },
            "annotation_provenance":{
                "type":"object",
                "description":"Direct and structurally inherited annotation fields and their inheritance paths.",
                "properties":{
                    "direct_fields":{"type":"array","items":{"type":"string"}},
                    "inherited_fields":{"type":"object","additionalProperties":{"type":"array","items":{"type":"string"}}},
                    "inheritance_paths":{"type":"object","additionalProperties":{"type":"array","items":{"type":"array","items":{"type":"string"}}}}
                },
                "additionalProperties":false
            },
            "dependency":{
                "type":"object",
                "additionalProperties":false,
                "required":["id","path","kind","confidence"],
                "properties":{
                    "id":{"type":"string"},"path":{"type":"string"},"kind":{"type":"string"},
                    "confidence":{"type":"number","minimum":0,"maximum":1}
                }
            },
            "context_node":{
                "type":"object",
                "additionalProperties":false,
                "required":["id","kind","path","display_name","tags","annotation_provenance","graph_distance","score","inclusion_reasons","anchor_evidence","strongest_dependencies","strongest_reverse_dependencies"],
                "properties":{
                    "id":{"type":"string"},"kind":{"type":"string"},"path":{"type":"string"},"display_name":{"type":"string"},
                    "summary":{"type":"string"},"layer":{"type":"string"},"tags":{"type":"array","items":{"type":"string"}},
                    "annotation_provenance":{"$ref":"#/$defs/annotation_provenance"},
                    "graph_distance":{"type":"integer","minimum":0},"score":{"type":"integer"},
                    "inclusion_reasons":{"type":"array","items":{"type":"string"}},
                    "anchor_evidence":{"oneOf":[{"$ref":"#/$defs/anchor_evidence"},{"type":"null"}]},
                    "strongest_dependencies":{"type":"array","maxItems":3,"items":{"$ref":"#/$defs/dependency"}},
                    "strongest_reverse_dependencies":{"type":"array","maxItems":3,"items":{"$ref":"#/$defs/dependency"}}
                }
            },
            "boundary":{
                "type":"object","additionalProperties":false,"required":["id","kind","path","reason"],
                "properties":{"id":{"type":"string"},"kind":{"type":"string"},"path":{"type":"string"},"reason":{"type":"string"}}
            },
            "budget":{
                "type":"object","additionalProperties":false,"required":["byte_budget","total_ranked_nodes","returned_nodes"],
                "properties":{
                    "byte_budget":{"type":"integer","minimum":1},
                    "total_ranked_nodes":{"type":"integer","minimum":0},
                    "returned_nodes":{"type":"integer","minimum":0}
                }
            }
        }
    })
}

fn read_filter(options: &CommonOptions) -> RobotFilter {
    RobotFilter {
        scope: match options.scope {
            Scope::All => "all",
            Scope::Production => "production",
            Scope::Tests => "tests",
        }
        .into(),
        kinds: options.kinds.0.clone(),
        limit: options.limit,
        compact: options.compact,
        path_prefix: options.path_prefix.clone(),
        language: options.language.clone(),
        is_test: options.is_test,
        is_generated: options.is_generated,
        layer: options.layer.clone(),
        in_cycle: options.in_cycle,
        package: options.package.clone(),
        tags: options.tags.clone(),
    }
}

fn graph_filter(options: &CommonOptions, context: Option<&DatasetContext>) -> GraphFilter {
    let mut kinds = explicit_kinds(&options.kinds);
    if kinds.is_empty() {
        kinds.extend([ElementKind::File, ElementKind::Package]);
    }
    GraphFilter {
        production_only: options.scope == Scope::Production,
        tests_only: options.scope == Scope::Tests,
        kinds,
        limit: options.limit,
        allowed_ids: context.map(|ctx| filtered_ids(ctx, &read_filter(options))),
    }
}

const fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::All => "all",
        Scope::Production => "production",
        Scope::Tests => "tests",
    }
}

fn explicit_kinds(kinds: &KindSet) -> BTreeSet<ElementKind> {
    let mut expanded = BTreeSet::new();
    for value in &kinds.0 {
        match value.as_str() {
            "file" => {
                expanded.insert(ElementKind::File);
            }
            "package" => {
                expanded.insert(ElementKind::Package);
            }
            "symbol" => expanded.extend([
                ElementKind::Type,
                ElementKind::Interface,
                ElementKind::Class,
                ElementKind::Function,
                ElementKind::Const,
                ElementKind::Var,
                ElementKind::Method,
                ElementKind::Field,
            ]),
            "module" => {
                expanded.insert(ElementKind::Module);
            }
            "crate_target" => {
                expanded.insert(ElementKind::CrateTarget);
            }
            _ => {}
        }
    }
    expanded
}

#[derive(Clone, Debug)]
struct PrimaryProjection {
    operation_id: &'static str,
    evidence: bool,
    maximum_bytes: Option<usize>,
    continuation: Option<String>,
}

fn primary_common(read: &PrimaryReadCli) -> CommonOptions {
    CommonOptions {
        scope: read.scope,
        kinds: read.kinds.clone(),
        limit: read.limit,
        compact: read.compact,
        format: read.format,
        path_prefix: read.path_prefix.clone(),
        language: read.language.clone(),
        is_test: read.is_test,
        is_generated: read.is_generated,
        layer: read.layer.clone(),
        in_cycle: read.in_cycle,
        package: read.package.clone(),
        tags: read.tags.clone(),
        // These are canonical projection controls, not legacy handler budgets.
        byte_budget: None,
        resolution_byte_budget: None,
        continuation_token: None,
        direction: Direction::Both,
        depth: 1,
    }
}

fn primary_projection(operation_id: &'static str, read: &PrimaryReadCli) -> PrimaryProjection {
    PrimaryProjection {
        operation_id,
        evidence: read.evidence,
        maximum_bytes: read.byte_budget,
        continuation: read.continuation_token.clone(),
    }
}

fn primary_invocation(
    command: RobotCommand,
    operation_id: &'static str,
    read: &PrimaryReadCli,
    working_directory: &Path,
) -> Result<(Invocation, PrimaryProjection), MachineError> {
    let dataset = DatasetContext::load_with_repository(
        read.dataset.as_deref(),
        working_directory,
        read.repo.as_deref(),
    )?;
    Ok((
        Invocation {
            command,
            options: primary_common(read),
            dataset: Some(dataset),
        },
        primary_projection(operation_id, read),
    ))
}

fn primary_dispatch(
    invocation: &Invocation,
    projection: &PrimaryProjection,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> Result<(), MachineError> {
    let Some(value) = execute(invocation)? else {
        return Ok(());
    };
    let context = invocation
        .dataset
        .as_ref()
        .ok_or_else(|| invalid("canonical structural operation requires a loaded dataset"))?;
    let response = arch_app::structural_output::project_structural_result(
        projection.operation_id,
        &value,
        &context.structural_freshness,
        &arch_app::structural_output::StructuralProjectionRequest {
            detail: if projection.evidence {
                arch_app::structural_output::StructuralDetail::Evidence
            } else {
                arch_app::structural_output::StructuralDetail::Concise
            },
            maximum_bytes: projection
                .maximum_bytes
                .unwrap_or(arch_app::structural_output::DEFAULT_STRUCTURAL_OUTPUT_BYTES),
            continuation: projection.continuation.clone(),
        },
    )?;
    let response = serde_json::to_value(response).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize canonical structural response: {error}"),
            false,
        )
    })?;
    write_output(&response, invocation.options.format, stdout, stderr)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PrimaryWorkflowOperation {
    Reconcile,
    ExplainViolation,
}

impl PrimaryWorkflowOperation {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reconcile => "reconcile",
            Self::ExplainViolation => "explain_violation",
        }
    }
}

fn read_primary_workflow_request(
    options: &PrimaryWorkflowCli,
    working_directory: &Path,
) -> Result<arch_app::workflow_v6::WorkflowRequest, MachineError> {
    let maximum = arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES;
    let mut bytes = Vec::new();
    if options.stdin {
        io::stdin()
            .take((maximum + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("read primary v6 workflow request from stdin: {error}"),
                    true,
                )
            })?;
    } else {
        let path = options
            .input
            .as_deref()
            .ok_or_else(|| invalid("primary v6 workflow requires --input or --stdin"))?;
        let path = resolve_cli_path(path, working_directory);
        fs::File::open(&path)
            .and_then(|file| file.take((maximum + 1) as u64).read_to_end(&mut bytes))
            .map_err(|error| {
                MachineError::new(
                    if error.kind() == io::ErrorKind::NotFound {
                        arch_app::ErrorKind::NotFound
                    } else {
                        arch_app::ErrorKind::Internal
                    },
                    format!(
                        "read primary v6 workflow request {}: {error}",
                        path.display()
                    ),
                    true,
                )
                .with_detail("path", path.display().to_string())
            })?;
    }
    if bytes.len() > maximum {
        return Err(
            invalid("primary v6 workflow request exceeds the input bound")
                .with_detail("maximum_bytes", maximum.to_string()),
        );
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            format!("invalid primary v6 workflow request: {error}"),
            false,
        )
    })
}

fn run_primary_workflow(
    options: &PrimaryWorkflowCli,
    expected: PrimaryWorkflowOperation,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request = read_primary_workflow_request(options, working_directory)?;
    let actual = match &request.operation {
        arch_app::workflow_v6::WorkflowOperationRequest::Reconcile { .. } => {
            PrimaryWorkflowOperation::Reconcile
        }
        arch_app::workflow_v6::WorkflowOperationRequest::ExplainViolation { .. } => {
            PrimaryWorkflowOperation::ExplainViolation
        }
        _ => {
            return Err(invalid(
                "primary reconciliation commands accept only reconcile or explain_violation workflows",
            )
            .with_detail("expected_operation", expected.as_str()));
        }
    };
    if actual != expected {
        return Err(
            invalid("workflow operation does not match the primary command")
                .with_detail("expected_operation", expected.as_str())
                .with_detail("actual_operation", actual.as_str()),
        );
    }
    let records = resolve_cli_path(&options.v6_records, working_directory);
    let change_ledger = resolve_cli_path(&options.change_ledger, working_directory);
    let dataset = arch_app::change_provider::load_v6_workflow_dataset(&records, &change_ledger)?;
    let response = arch_app::workflow_v6::execute_dataset(
        arch_app::workflow_v6::WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        },
        &request,
    )?;
    serde_json::to_writer(&mut *stdout, &response).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize primary v6 workflow response: {error}"),
            false,
        )
    })?;
    writeln!(stdout).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("write primary v6 workflow response: {error}"),
            true,
        )
    })
}

fn read_primary_gate_request<T: serde::de::DeserializeOwned>(
    options: &PrimaryGateCli,
    working_directory: &Path,
) -> Result<T, MachineError> {
    let mut bytes = Vec::new();
    if options.stdin {
        io::stdin().read_to_end(&mut bytes).map_err(|error| {
            MachineError::new(
                arch_app::ErrorKind::Internal,
                format!("read architecture gate request from stdin: {error}"),
                true,
            )
        })?;
    } else {
        let path = options
            .input
            .as_deref()
            .ok_or_else(|| invalid("architecture gate request requires --input or --stdin"))?;
        let path = resolve_cli_path(path, working_directory);
        bytes = fs::read(&path).map_err(|error| {
            MachineError::new(
                if error.kind() == io::ErrorKind::NotFound {
                    arch_app::ErrorKind::NotFound
                } else {
                    arch_app::ErrorKind::Internal
                },
                format!("read architecture gate request {}: {error}", path.display()),
                true,
            )
            .with_detail("path", path.display().to_string())
        })?;
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            format!("invalid canonical architecture gate request: {error}"),
            false,
        )
    })
}

fn primary_gate_root(options: &PrimaryGateCli, working_directory: &Path) -> PathBuf {
    resolve_cli_path(&options.repo, working_directory)
}

fn write_primary_json(
    value: &impl serde::Serialize,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    serde_json::to_writer(&mut *stdout, value).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize canonical architecture gate response: {error}"),
            false,
        )
    })?;
    writeln!(stdout).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("write canonical architecture gate response: {error}"),
            true,
        )
    })
}

fn run_primary_plan(
    options: &PrimaryGateCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request: PrimaryArchitecturePlanRequest =
        read_primary_gate_request(options, working_directory)?;
    let root = primary_gate_root(options, working_directory);
    let plan = match request {
        PrimaryArchitecturePlanRequest::Proposal {
            attribution,
            proposal,
        } => arch_app::architecture_decision_gate::plan_proposal(
            &root,
            attribution.into(),
            (*proposal).into(),
        )?,
        PrimaryArchitecturePlanRequest::Transition {
            assertion_id,
            attribution,
            transition,
        } => arch_app::architecture_decision_gate::plan_transition(
            &root,
            &assertion_id,
            attribution.into(),
            transition.into(),
        )?,
    };
    write_primary_json(&plan, stdout)
}

fn run_primary_approve(
    options: &PrimaryGateCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request: PrimaryArchitectureDecisionRequest =
        read_primary_gate_request(options, working_directory)?;
    let response = arch_app::architecture_decision_gate::record_decision(
        &primary_gate_root(options, working_directory),
        &request.plan,
        arch_app::architecture_decision_gate::ArchitectureDecisionInput {
            decision: request.decision,
            actor: request.actor,
            reason: request.reason,
            decided_at: request.decided_at,
        },
    )?;
    write_primary_json(&response, stdout)
}

fn run_primary_apply(
    options: &PrimaryGateCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request: PrimaryArchitectureApplyRequest =
        read_primary_gate_request(options, working_directory)?;
    let response = arch_app::architecture_decision_gate::apply_approved(
        &primary_gate_root(options, working_directory),
        &request.plan,
        &arch_app::architecture_decision_gate::ArchitectureApplyInput {
            actor: request.actor,
            applied_at: request.applied_at,
        },
    )?;
    write_primary_json(&response, stdout)
}

#[allow(clippy::too_many_lines)]
fn run_primary(
    arguments: Vec<OsString>,
    working_directory: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match PrimaryCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    match &cli.command {
        PrimaryCommand::Plan(options) => {
            return match run_primary_plan(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Approve(options) => {
            return match run_primary_approve(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Apply(options) => {
            return match run_primary_apply(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Reconcile(options) => {
            return match run_primary_workflow(
                options,
                PrimaryWorkflowOperation::Reconcile,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Explain(options) => {
            return match run_primary_workflow(
                options,
                PrimaryWorkflowOperation::ExplainViolation,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        _ => {}
    }
    let command = match cli.command {
        PrimaryCommand::Scaffold(cli) => {
            let mut scaffold_arguments = vec![OsString::from("elements-rust")];
            scaffold_arguments.extend([
                OsString::from("--repo"),
                cli.repo.into_os_string(),
                OsString::from("--out"),
                cli.out.into_os_string(),
                OsString::from("--registry"),
                cli.registry.into_os_string(),
            ]);
            for language in cli.language {
                scaffold_arguments.extend([OsString::from("--language"), OsString::from(language)]);
            }
            if cli.check {
                scaffold_arguments.push(OsString::from("--check"));
            }
            scaffold_arguments.insert(1, OsString::from("scaffold"));
            return run_scaffold(scaffold_arguments, working_directory, stdout, stderr);
        }
        command => command,
    };
    let initialized = match command {
        PrimaryCommand::Summary(read) => primary_invocation(
            RobotCommand::Summary,
            "structural.summary",
            &read,
            working_directory,
        ),
        PrimaryCommand::Node(options) => primary_invocation(
            RobotCommand::Node(options.id_or_path),
            "structural.node",
            &options.read,
            working_directory,
        ),
        PrimaryCommand::Search(mut options) => {
            if options.literal.is_empty() {
                return machine_failure(stderr, invalid("search literal must not be empty"));
            }
            options
                .read
                .limit
                .get_or_insert(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
            primary_invocation(
                RobotCommand::Search(options.literal),
                "structural.search",
                &options.read,
                working_directory,
            )
        }
        PrimaryCommand::Graph(options) => primary_invocation(
            RobotCommand::GraphAnchor(options.id_or_path),
            "structural.graph",
            &options.read,
            working_directory,
        ),
        PrimaryCommand::Cycles(mut read) => {
            read.limit
                .get_or_insert(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
            primary_invocation(
                RobotCommand::Cycles,
                "structural.cycles",
                &read,
                working_directory,
            )
        }
        PrimaryCommand::Layers(mut read) => {
            read.limit
                .get_or_insert(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
            primary_invocation(
                RobotCommand::Layers,
                "structural.layers",
                &read,
                working_directory,
            )
        }
        PrimaryCommand::Impact(options) => {
            let mode = if options.staged {
                ChangeMode::Staged
            } else if let Some(base) = options.base_ref {
                ChangeMode::RefPair {
                    base,
                    head: options.head_ref.unwrap_or_else(|| "HEAD".into()),
                }
            } else {
                ChangeMode::Worktree
            };
            primary_invocation(
                RobotCommand::Impact {
                    mode,
                    max_depth: options.max_depth,
                },
                "structural.impact",
                &options.read,
                working_directory,
            )
        }
        PrimaryCommand::Plan(_)
        | PrimaryCommand::Approve(_)
        | PrimaryCommand::Apply(_)
        | PrimaryCommand::Reconcile(_)
        | PrimaryCommand::Explain(_) => {
            unreachable!("architecture gate commands handled before structural dispatch")
        }
        PrimaryCommand::Scaffold(_) => unreachable!("scaffold handled before structural dispatch"),
    };
    match initialized.and_then(|(invocation, projection)| {
        primary_dispatch(&invocation, &projection, stdout, stderr)
    }) {
        Ok(()) => ExitStatus::Success,
        Err(error) => machine_failure(stderr, error),
    }
}

#[allow(clippy::needless_pass_by_value)] // Own the error at the terminal rendering boundary.
fn machine_failure(stderr: &mut impl io::Write, error: MachineError) -> ExitStatus {
    let value = serde_json::json!({
        "error":{
            "kind":error.kind.as_str(),
            "code":error.code,
            "message":error.message,
            "recoverable":error.recoverable,
            "details":error.details,
        }
    });
    let _ = serde_json::to_writer(&mut *stderr, &value);
    let _ = writeln!(stderr);
    ExitStatus::Failure
}

fn run_from<I, T>(
    arguments: I,
    working_directory: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let arguments: Vec<OsString> = arguments.into_iter().map(Into::into).collect();
    let first = arguments.get(1).and_then(|value| value.to_str());
    let robot_compat = arguments.iter().skip(1).any(|value| {
        value
            .to_str()
            .is_some_and(|value| value.starts_with("--robot-"))
    });
    if !robot_compat {
        match first {
            Some("merge") => return run_merge(arguments, working_directory, stdout, stderr),
            Some("automation") => {
                return run_automation(arguments, working_directory, stdout, stderr);
            }
            Some("change") => return run_change(arguments, working_directory, stdout, stderr),
            Some("capabilities") => {
                return run_capabilities(arguments, working_directory, stdout, stderr);
            }
            Some("intent") => return run_intent(arguments, working_directory, stdout, stderr),
            Some("enrich") => {
                return run_enrich_compat(arguments, working_directory, stdout, stderr);
            }
            Some(_) | None => return run_primary(arguments, working_directory, stdout, stderr),
        }
    }
    run_robot_compat(arguments, working_directory, stdout, stderr)
}

fn run_enrich_compat(
    arguments: Vec<OsString>,
    working_directory: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    match arguments.get(2).and_then(|value| value.to_str()) {
        Some("request") => run_enrich_request(arguments, working_directory, stdout, stderr),
        Some("pending") => run_enrich_pending(arguments, working_directory, stdout, stderr),
        Some("audit") => run_enrich_audit(arguments, working_directory, stdout, stderr),
        Some("import") => run_enrich_import(arguments, working_directory, stderr),
        Some("upsert") => run_enrich_upsert(arguments, working_directory, stdout, stderr),
        Some("progress" | "reconciliation" | "policy" | "freshness") => {
            run_enrich_view(arguments, working_directory, stdout, stderr)
        }
        _ => mutation_error(stderr, "unknown enrich compatibility command"),
    }
}

fn run_robot_compat(
    arguments: Vec<OsString>,
    working_directory: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let failed = error.use_stderr();
            if failed {
                let _ = write!(stderr, "{error}");
            } else {
                let _ = write!(stdout, "{error}");
            }
            return if failed {
                ExitStatus::Failure
            } else {
                ExitStatus::Success
            };
        }
    };
    if let Err(error) = prepare_scaffold(&cli, working_directory, stderr) {
        let _ = writeln!(stderr, "elements-rust: {error}");
        return ExitStatus::Failure;
    }
    match initialize(cli, working_directory).and_then(|value| dispatch(&value, stdout, stderr)) {
        Ok(()) => ExitStatus::Success,
        Err(error) => machine_failure(stderr, error),
    }
}

fn run_automation(
    mut arguments: Vec<OsString>,
    cwd: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    arguments.remove(1);
    let cli = match AutomationCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    match cli.command {
        AutomationCommand::Capabilities => write_json_stdout(
            stdout,
            stderr,
            &arch_app::automation_machine::capabilities(),
        ),
        AutomationCommand::Execute(cli) => {
            let bytes = if cli.stdin {
                let mut bytes = Vec::new();
                match io::stdin()
                    .take((arch_app::automation_machine::MAX_AUTOMATION_REQUEST_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                {
                    Ok(_) => bytes,
                    Err(error) => {
                        return automation_error(
                            stderr,
                            &MachineError::new(
                                arch_app::ErrorKind::Internal,
                                format!("read automation request from stdin: {error}"),
                                true,
                            ),
                        );
                    }
                }
            } else {
                let path = resolve_cli_path(
                    cli.input
                        .as_deref()
                        .expect("clap requires one automation input"),
                    cwd,
                );
                match fs::File::open(&path).and_then(|file| {
                    let mut bytes = Vec::new();
                    file.take(
                        (arch_app::automation_machine::MAX_AUTOMATION_REQUEST_BYTES + 1) as u64,
                    )
                    .read_to_end(&mut bytes)?;
                    Ok(bytes)
                }) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        return automation_error(
                            stderr,
                            &MachineError::new(
                                if error.kind() == io::ErrorKind::NotFound {
                                    arch_app::ErrorKind::NotFound
                                } else {
                                    arch_app::ErrorKind::Internal
                                },
                                format!("read automation request {}: {error}", path.display()),
                                true,
                            )
                            .with_detail("path", path.display().to_string()),
                        );
                    }
                }
            };
            let request = match arch_app::automation_machine::decode_request(&bytes) {
                Ok(request) => request,
                Err(error) => return automation_error(stderr, &error),
            };
            let repository = resolve_cli_path(&cli.repo, cwd);
            let repository = match fs::canonicalize(&repository) {
                Ok(repository) if repository.is_dir() => repository,
                Ok(repository) => {
                    return automation_error(
                        stderr,
                        &MachineError::new(
                            arch_app::ErrorKind::InvalidInput,
                            "automation repository is not a directory",
                            false,
                        )
                        .with_detail("path", repository.display().to_string()),
                    );
                }
                Err(error) => {
                    return automation_error(
                        stderr,
                        &MachineError::new(
                            arch_app::ErrorKind::NotFound,
                            format!("resolve automation repository: {error}"),
                            true,
                        )
                        .with_detail("path", repository.display().to_string()),
                    );
                }
            };
            match arch_app::automation_machine::execute(&repository, &request) {
                Ok(response) => write_json_stdout(stdout, stderr, &response),
                Err(error) => automation_error(stderr, &error),
            }
        }
    }
}

fn automation_error(stderr: &mut impl io::Write, error: &MachineError) -> ExitStatus {
    let value = serde_json::json!({
        "response_version": arch_app::automation_machine::AUTOMATION_MACHINE_RESPONSE_VERSION,
        "contract_version": arch_app::automation_machine::AUTOMATION_MACHINE_CONTRACT_VERSION,
        "error": {
            "kind": error.kind.as_str(),
            "code": error.code,
            "message": error.message,
            "recoverable": error.recoverable,
            "details": error.details,
        }
    });
    let _ = serde_json::to_writer(&mut *stderr, &value);
    let _ = writeln!(stderr);
    ExitStatus::Failure
}

fn run_intent(
    mut arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let command = arguments
        .get(2)
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned();
    if arguments.len() < 3
        || arguments
            .get(2)
            .is_some_and(|argument| argument == "--help" || argument == "-h")
    {
        let _ = write!(stdout, "{}", intent_help());
        return ExitStatus::Success;
    }
    arguments.drain(1..=2);
    match command.as_str() {
        "validate" => run_intent_validate(arguments, cwd, stdout, stderr),
        "resolve" => run_intent_resolve(arguments, cwd, stdout, stderr),
        "view" => run_intent_view(arguments, cwd, stdout, stderr),
        "import" => run_intent_import(arguments, cwd, stdout, stderr),
        "upsert" => run_intent_upsert(arguments, cwd, stdout, stderr),
        "mapping" => run_intent_mapping(arguments, cwd, stdout, stderr),
        "promotion" => run_intent_promotion(arguments, cwd, stdout, stderr),
        "promote" => run_intent_promote(arguments, cwd, stdout, stderr),
        "migrate-v4" => run_intent_migrate_v4(arguments, cwd, stdout, stderr),
        "migration-check" => run_intent_migration_check(arguments, cwd, stdout, stderr),
        "migration-audit-v5" => run_intent_migration_audit_v5(arguments, cwd, stdout, stderr),
        "migration-v6-audit" => run_intent_migration_v6_audit(arguments, cwd, stdout, stderr),
        "migration-v6-apply" => run_intent_migration_v6_apply(arguments, cwd, stdout, stderr),
        _ => mutation_error(stderr, &format!("unknown intent command {command:?}")),
    }
}

const fn change_help() -> &'static str {
    "Manage the append-only Element change ledger\n\nUsage: elements-rust change <COMMAND> [OPTIONS]\n\nCommands:\n  inspect     Inspect immutable and effective change history\n  resolve     Emit a read-only elements.change-resolution/1.0 snapshot\n  append      Append one immutable element_change record\n  correct     Append a correction amendment\n  invalidate  Append an invalidation amendment\n  supersede   Append a supersession amendment\n\nMutation input is one canonical JSON object supplied with --input or --stdin.\nLocal writes validate v4 bead_refs without contacting Beads.\n\nOptions:\n  -h, --help  Print help\n"
}

fn run_change(
    mut arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let command = arguments
        .get(2)
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned();
    if arguments.len() < 3
        || arguments
            .get(2)
            .is_some_and(|argument| argument == "--help" || argument == "-h")
    {
        let _ = write!(stdout, "{}", change_help());
        return ExitStatus::Success;
    }
    arguments.drain(1..=2);
    match command.as_str() {
        "inspect" => run_change_inspect(arguments, cwd, stdout, stderr),
        "resolve" => run_change_resolve(arguments, cwd, stdout, stderr),
        "append" | "correct" | "invalidate" | "supersede" => {
            run_change_mutation(&command, arguments, cwd, stdout, stderr)
        }
        _ => mutation_error(stderr, &format!("unknown change command {command:?}")),
    }
}

fn run_capabilities(
    mut arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    arguments.remove(1);
    let cli = match CapabilitiesCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let metadata = intent_path(&cli.project_metadata, cwd);
    let ledger = intent_path(&cli.change_ledger, cwd);
    match cli.contract_version.as_str() {
        "1.0" => match arch_app::change_provider::capabilities(&metadata, &ledger) {
            Ok(response) => write_json_stdout(stdout, stderr, &response),
            Err(error) => mutation_error(stderr, &error.message),
        },
        "6.0" => match arch_app::change_provider::native_v6_capabilities(&metadata, &ledger) {
            Ok(response) => write_json_stdout(stdout, stderr, &response),
            Err(error) => mutation_error(stderr, &error.message),
        },
        version => mutation_error(
            stderr,
            &format!("unsupported Elements capabilities contract version {version:?}"),
        ),
    }
}

fn run_change_resolve(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match ChangeResolveCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let freshness = match cli.freshness {
        ChangeFreshnessCli::Current => arch_schema::ChangeResolutionFreshness::Current,
        ChangeFreshnessCli::Stale => arch_schema::ChangeResolutionFreshness::Stale,
        ChangeFreshnessCli::Indeterminate => arch_schema::ChangeResolutionFreshness::Indeterminate,
    };
    match arch_app::change_provider::resolution_document(
        &intent_path(&cli.project_metadata, cwd),
        &intent_path(&cli.file, cwd),
        freshness,
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_change_inspect(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match ChangeInspectCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let change_id = match cli.id.map(arch_schema::ElementChangeId::new).transpose() {
        Ok(id) => id,
        Err(error) => return mutation_error(stderr, &format!("invalid change id: {error}")),
    };
    let element_id = match cli.element_id.map(arch_schema::ElementId::new).transpose() {
        Ok(id) => id,
        Err(error) => return mutation_error(stderr, &format!("invalid Element id: {error}")),
    };
    match arch_app::change_ledger::inspect(
        &intent_path(&cli.file, cwd),
        change_id.as_ref(),
        element_id.as_ref(),
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_change_mutation(
    command: &str,
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match ChangeMutationCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let stdin_path = std::path::Path::new("-");
    let bytes = match read_mutation_input(
        if cli.stdin {
            Some(stdin_path)
        } else {
            cli.input.as_deref()
        },
        cwd,
    ) {
        Ok(bytes) => bytes,
        Err(error) => return mutation_error(stderr, &error),
    };
    let record = match arch_app::change_ledger::parse_record(&bytes) {
        Ok(record) => record,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let path = intent_path(&cli.file, cwd);
    let response = match command {
        "append" => arch_app::change_ledger::append_change(&path, record, cli.dry_run),
        "correct" => arch_app::change_ledger::correct(&path, record, cli.dry_run),
        "invalidate" => arch_app::change_ledger::invalidate(&path, record, cli.dry_run),
        "supersede" => arch_app::change_ledger::supersede(&path, record, cli.dry_run),
        _ => unreachable!("change command was validated by dispatcher"),
    };
    match response {
        Ok(response) => write_change_mutation_response(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn write_change_mutation_response(
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
    response: &arch_app::change_ledger::AppendResponse,
) -> ExitStatus {
    let status = write_json_stdout(stdout, stderr, response);
    if status == ExitStatus::Success && !response.advisories.is_empty() {
        let _ = writeln!(
            stderr,
            "Note: If this change advances a Goal, cite the resulting Element change in Goals evidence."
        );
    }
    status
}

const fn intent_help() -> &'static str {
    "Manage canonical planned architecture intent\n\nUsage: elements-rust intent <COMMAND> [OPTIONS]\n\nCommands:\n  validate             Validate an intent file or input stream\n  resolve              Resolve one stable planned Element through the read-only provider contract\n  view                 Inspect filtered intent records\n  import               Atomically merge an intent batch\n  upsert               Atomically insert or replace one intent record\n  mapping              Suggest a deterministic mapping from an observed element\n  promotion            Generate a read-only proposed-to-accepted review proposal\n  promote              Apply an explicitly approved, digest-bound proposal\n  migrate-v4           Validate and migrate legacy intent with retained recovery bytes\n  migration-check      Verify the deterministic v4 migration and report\n  migration-audit-v5   Classify legacy plans for reviewed Spec 5.0 migration (read-only)\n  migration-v6-audit   Audit exact retained v5 sources against explicit v6 destinations\n  migration-v6-apply   Apply one exact reviewed audit to append-only v6 destinations\n\nOptions:\n  -h, --help  Print help\n"
}

fn run_intent_resolve(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentResolveCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let requested_project_id = match cli.project_id.map(arch_schema::ProjectId::new).transpose() {
        Ok(project_id) => project_id,
        Err(error) => {
            return mutation_error(stderr, &format!("invalid requested project id: {error}"));
        }
    };
    let scaffold = intent_path(&cli.scaffold, cwd);
    let context = match DatasetContext::load(Some(&scaffold), cwd) {
        Ok(context) => context,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let evaluation = IntentEvaluationOptions {
        repository: cli.repository,
        branch: cli.branch,
        profile: cli.profile,
        environment: cli.environment,
        changed_ids: BTreeSet::new(),
    };
    let freshness = match cli.freshness {
        ChangeFreshnessCli::Current => arch_schema::PlannedElementFreshness::Current,
        ChangeFreshnessCli::Stale => arch_schema::PlannedElementFreshness::Stale,
        ChangeFreshnessCli::Indeterminate => arch_schema::PlannedElementFreshness::Indeterminate,
    };
    match arch_app::change_provider::planned_element_resolution_document(
        &context,
        &intent_path(&cli.project_metadata, cwd),
        &cli.id,
        requested_project_id.as_ref(),
        &evaluation,
        freshness,
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn intent_path(path: &std::path::Path, cwd: &std::path::Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

fn write_json_stdout(
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
    value: &impl serde::Serialize,
) -> ExitStatus {
    match serde_json::to_writer_pretty(&mut *stdout, value)
        .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
    {
        Ok(()) => ExitStatus::Success,
        Err(error) => mutation_error(stderr, &format!("write intent output: {error}")),
    }
}

fn intent_input(
    input: Option<&std::path::Path>,
    stdin: bool,
    cwd: &std::path::Path,
) -> Result<Vec<arch_schema::IntentRecord>, String> {
    let stdin_path = std::path::Path::new("-");
    read_mutation_input(if stdin { Some(stdin_path) } else { input }, cwd).and_then(|bytes| {
        arch_app::intent_mutation::parse_intent_input(&bytes).map_err(|error| error.message)
    })
}

fn run_intent_validate(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentValidateCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let response = if cli.input.is_some() || cli.stdin {
        intent_input(cli.input.as_deref(), cli.stdin, cwd)
            .map(|records| arch_app::intent_mutation::validate(&records))
    } else {
        arch_app::intent_mutation::validate_file(&intent_path(&cli.file, cwd))
            .map_err(|error| error.message)
    };
    match response {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error),
    }
}

fn run_intent_view(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentViewCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    match arch_app::intent_mutation::view_intent(
        &intent_path(&cli.file, cwd),
        &arch_app::intent_mutation::ViewOptions {
            ids: cli.ids.into_iter().collect(),
            record_types: cli.record_types.into_iter().collect(),
            limit: cli.limit,
        },
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_import(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentImportCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let records = match intent_input(cli.input.as_deref(), cli.stdin, cwd) {
        Ok(records) => records,
        Err(error) => return mutation_error(stderr, &error),
    };
    match arch_app::intent_mutation::import_intent(
        &intent_path(&cli.file, cwd),
        records,
        &arch_app::intent_mutation::MutationOptions {
            dry_run: cli.dry_run,
        },
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_upsert(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentUpsertCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let mut records = match intent_input(cli.input.as_deref(), cli.stdin, cwd) {
        Ok(records) => records,
        Err(error) => return mutation_error(stderr, &error),
    };
    if records.len() != 1 {
        return mutation_error(
            stderr,
            &format!(
                "intent upsert expects exactly 1 record, got {}",
                records.len()
            ),
        );
    }
    match arch_app::intent_mutation::upsert_intent(
        &intent_path(&cli.file, cwd),
        records.remove(0),
        &arch_app::intent_mutation::MutationOptions {
            dry_run: cli.dry_run,
        },
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_mapping(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentMappingCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let context = match DatasetContext::load(Some(&intent_path(&cli.scaffold, cwd)), cwd) {
        Ok(context) => context,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    match arch_app::intent_mutation::suggest_mapping(&context, &cli.id, &cli.mapping_id) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn promotion_options(
    ids: Vec<String>,
    parent_id: Option<String>,
    all_proposed: bool,
    limit: usize,
) -> arch_app::intent_mutation::PromotionOptions {
    arch_app::intent_mutation::PromotionOptions {
        ids: ids.into_iter().collect(),
        parent_id,
        all_proposed,
        limit,
    }
}

fn run_intent_promotion(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentPromotionCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let options = promotion_options(cli.ids, cli.parent_id, cli.all_proposed, cli.limit);
    match arch_app::intent_mutation::propose_promotion(&intent_path(&cli.file, cwd), &options) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_promote(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentPromoteCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let options = promotion_options(cli.ids, cli.parent_id, cli.all_proposed, cli.limit);
    match arch_app::intent_mutation::apply_promotion(
        &intent_path(&cli.file, cwd),
        &options,
        cli.confirm_proposal.as_deref().unwrap_or_default(),
        &arch_app::intent_mutation::MutationOptions {
            dry_run: cli.dry_run,
        },
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_migrate_v4(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentMigrateV4Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let source = intent_path(&cli.source, cwd);
    let target = intent_path(&cli.out, cwd);
    let retained_source = intent_path(&cli.retained_source, cwd);
    let report = intent_path(&cli.report, cwd);
    let project_metadata = intent_path(&cli.project_metadata, cwd);
    let change_ledger = intent_path(&cli.change_ledger, cwd);
    let scaffold = intent_path(&cli.scaffold, cwd);
    let paths = arch_app::intent_migration::MigrationPaths {
        source: &source,
        target: &target,
        retained_source: &retained_source,
        report: &report,
        project_metadata: &project_metadata,
        change_ledger: &change_ledger,
        scaffold: &scaffold,
        repository_root: cwd,
    };
    match arch_app::intent_migration::migrate(&paths, cli.dry_run) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_migration_check(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentMigrationCheckCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let source = intent_path(&cli.source, cwd);
    let target = intent_path(&cli.target, cwd);
    let retained_source = intent_path(&cli.retained_source, cwd);
    let report = intent_path(&cli.report, cwd);
    let project_metadata = intent_path(&cli.project_metadata, cwd);
    let change_ledger = intent_path(&cli.change_ledger, cwd);
    let scaffold = intent_path(&cli.scaffold, cwd);
    let paths = arch_app::intent_migration::MigrationPaths {
        source: &source,
        target: &target,
        retained_source: &retained_source,
        report: &report,
        project_metadata: &project_metadata,
        change_ledger: &change_ledger,
        scaffold: &scaffold,
        repository_root: cwd,
    };
    match arch_app::intent_migration::check(&paths) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_migration_audit_v5(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match IntentMigrationAuditV5Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let source = intent_path(&cli.source, cwd);
    let scaffold = intent_path(&cli.scaffold, cwd);
    let records = match std::fs::read(&source)
        .map_err(|error| {
            format!(
                "read v5 migration audit source {}: {error}",
                source.display()
            )
        })
        .and_then(|bytes| {
            arch_app::intent_mutation::parse_intent_input(&bytes).map_err(|error| error.message)
        }) {
        Ok(records) => records,
        Err(error) => return mutation_error(stderr, &error),
    };
    let context = match DatasetContext::load(Some(&scaffold), cwd) {
        Ok(context) => context,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    match arch_app::intent_migration::audit_v5(&context.model, &records) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

struct OwnedMigrationSource {
    name: String,
    kind: arch_app::v6_migration::MigrationSourceKind,
    bytes: Vec<u8>,
}

fn read_migration_sources(
    cli: &MigrationV6InputsCli,
    cwd: &Path,
) -> Result<Vec<OwnedMigrationSource>, String> {
    let groups = [
        (
            &cli.intent_sources,
            arch_app::v6_migration::MigrationSourceKind::Intent,
        ),
        (
            &cli.change_sources,
            arch_app::v6_migration::MigrationSourceKind::ElementChange,
        ),
        (
            &cli.goal_sources,
            arch_app::v6_migration::MigrationSourceKind::GoalReference,
        ),
        (
            &cli.consumer_capability_sources,
            arch_app::v6_migration::MigrationSourceKind::ConsumerCapability,
        ),
    ];
    let mut sources = Vec::new();
    for (paths, kind) in groups {
        for path in paths {
            let path = resolve_cli_path(path, cwd);
            let bytes = fs::read(&path)
                .map_err(|error| format!("read migration source {}: {error}", path.display()))?;
            sources.push(OwnedMigrationSource {
                name: path.display().to_string(),
                kind,
                bytes,
            });
        }
    }
    Ok(sources)
}

fn migration_source_views(
    sources: &[OwnedMigrationSource],
) -> Vec<arch_app::v6_migration::MigrationSource<'_>> {
    sources
        .iter()
        .map(|source| arch_app::v6_migration::MigrationSource {
            source_name: &source.name,
            kind: source.kind,
            bytes: &source.bytes,
        })
        .collect()
}

fn read_optional_bytes(path: &Path) -> Result<Vec<u8>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!(
            "read migration destination {}: {error}",
            path.display()
        )),
    }
}

fn read_review_decisions(
    path: Option<&PathBuf>,
    cwd: &Path,
) -> Result<arch_app::v6_migration::MigrationReviewDecisions, String> {
    let Some(path) = path else {
        return Ok(arch_app::v6_migration::MigrationReviewDecisions::default());
    };
    let path = resolve_cli_path(path, cwd);
    let bytes = fs::read(&path).map_err(|error| {
        format!(
            "read migration review decisions {}: {error}",
            path.display()
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "invalid migration review decisions {}: {error}",
            path.display()
        )
    })
}

fn run_intent_migration_v6_audit(
    arguments: Vec<OsString>,
    cwd: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match MigrationV6AuditCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let sources = match read_migration_sources(&cli.inputs, cwd) {
        Ok(sources) => sources,
        Err(error) => return mutation_error(stderr, &error),
    };
    let decisions = match read_review_decisions(cli.inputs.review_decisions.as_ref(), cwd) {
        Ok(decisions) => decisions,
        Err(error) => return mutation_error(stderr, &error),
    };
    let target = resolve_cli_path(&cli.inputs.target, cwd);
    let ledger = resolve_cli_path(&cli.inputs.migration_ledger, cwd);
    let target_bytes = match read_optional_bytes(&target) {
        Ok(bytes) => bytes,
        Err(error) => return mutation_error(stderr, &error),
    };
    let ledger_bytes = match read_optional_bytes(&ledger) {
        Ok(bytes) => bytes,
        Err(error) => return mutation_error(stderr, &error),
    };
    let provider = match arch_app::change_provider::native_v6_migration_provider_contract() {
        Ok(provider) => provider,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    match arch_app::v6_migration::audit_v5_to_v6(
        &migration_source_views(&sources),
        &provider,
        &decisions,
        &target_bytes,
        &ledger_bytes,
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_intent_migration_v6_apply(
    arguments: Vec<OsString>,
    cwd: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match MigrationV6ApplyCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let audit_path = resolve_cli_path(&cli.reviewed_audit, cwd);
    let audit_bytes = match fs::read(&audit_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return mutation_error(
                stderr,
                &format!(
                    "read reviewed migration audit {}: {error}",
                    audit_path.display()
                ),
            );
        }
    };
    let reviewed: arch_app::v6_migration::MigrationAudit =
        match serde_json::from_slice(&audit_bytes) {
            Ok(reviewed) => reviewed,
            Err(error) => {
                return mutation_error(
                    stderr,
                    &format!(
                        "invalid reviewed migration audit {}: {error}",
                        audit_path.display()
                    ),
                );
            }
        };
    let sources = match read_migration_sources(&cli.inputs, cwd) {
        Ok(sources) => sources,
        Err(error) => return mutation_error(stderr, &error),
    };
    let decisions = if cli.inputs.review_decisions.is_some() {
        match read_review_decisions(cli.inputs.review_decisions.as_ref(), cwd) {
            Ok(decisions) => decisions,
            Err(error) => return mutation_error(stderr, &error),
        }
    } else {
        reviewed.review_decisions.clone()
    };
    let provider = match arch_app::change_provider::native_v6_migration_provider_contract() {
        Ok(provider) => provider,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let target = resolve_cli_path(&cli.inputs.target, cwd);
    let ledger = resolve_cli_path(&cli.inputs.migration_ledger, cwd);
    match arch_app::v6_migration::apply_v5_to_v6(
        &migration_source_views(&sources),
        &provider,
        &decisions,
        &reviewed,
        &cli.audit_witness,
        &target,
        &ledger,
    ) {
        Ok(response) => write_json_stdout(stdout, stderr, &response),
        Err(error) => mutation_error(stderr, &error.message),
    }
}

const fn enrichment_scope(scope: EnrichScopeCli) -> arch_app::enrich_selection::EnrichmentScope {
    match scope {
        EnrichScopeCli::Production => arch_app::enrich_selection::EnrichmentScope::Production,
        EnrichScopeCli::Files => arch_app::enrich_selection::EnrichmentScope::Files,
        EnrichScopeCli::Packages => arch_app::enrich_selection::EnrichmentScope::Packages,
        EnrichScopeCli::ProductionPackages => {
            arch_app::enrich_selection::EnrichmentScope::ProductionPackages
        }
        EnrichScopeCli::All => arch_app::enrich_selection::EnrichmentScope::All,
    }
}

fn run_enrich_pending(
    mut arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    arguments.drain(1..=2);
    let cli = match EnrichPendingCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let kind = match cli.kind.as_deref().map(parse_element_kind).transpose() {
        Ok(kind) => kind,
        Err(error) => return mutation_error(stderr, &error),
    };
    let context = match mutation_context(&cli.scaffold, cli.annotations.as_deref(), cwd) {
        Ok(context) => context,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let response = arch_app::enrich_selection::pending(
        &context,
        &arch_app::enrich_selection::PendingOptions {
            scope: enrichment_scope(cli.scope),
            status: match cli.status {
                Some(CoverageCli::Missing) => arch_app::enrich_selection::CoverageFilter::Missing,
                Some(CoverageCli::Partial) => arch_app::enrich_selection::CoverageFilter::Partial,
                None => arch_app::enrich_selection::CoverageFilter::Pending,
            },
            ids: cli.ids.into_iter().collect(),
            path_prefix: cli.path_prefix,
            language: cli.language,
            kind,
            limit: cli.limit,
            summary_only: cli.summary,
        },
    );
    let result = if cli.jsonl && !cli.summary {
        arch_app::enrich_selection::pending_jsonl(&response).and_then(|lines| {
            lines.into_iter().try_for_each(|line| {
                writeln!(stdout, "{line}").map_err(|error| {
                    MachineError::new(
                        arch_app::ErrorKind::Internal,
                        format!("write pending output: {error}"),
                        true,
                    )
                })
            })
        })
    } else {
        let value = if cli.summary {
            serde_json::to_value(response.summary)
        } else {
            serde_json::to_value(response)
        };
        value
            .map_err(|error| {
                MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false)
            })
            .and_then(|value| {
                serde_json::to_writer_pretty(&mut *stdout, &value)
                    .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
                    .map_err(|error| {
                        MachineError::new(
                            arch_app::ErrorKind::Internal,
                            format!("write pending output: {error}"),
                            true,
                        )
                    })
            })
    };
    match result {
        Ok(()) => ExitStatus::Success,
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_enrich_audit(
    mut arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    arguments.drain(1..=2);
    let cli = match EnrichAuditCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    let paths = if let Some(path) = cli.scaffold {
        vec![if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        }]
    } else {
        match arch_app::enrich_audit::discover_scaffolds(cwd) {
            Ok(paths) => paths,
            Err(error) => return mutation_error(stderr, &error.message),
        }
    };
    let mut rows = Vec::new();
    for path in paths {
        let annotations = cli.annotations.as_deref().filter(|_| rows.is_empty());
        let context =
            match DatasetContext::load_with_annotation_path(Some(&path), cwd, None, annotations) {
                Ok(context) => context,
                Err(error) => return mutation_error(stderr, &error.message),
            };
        rows.push(arch_app::enrich_audit::audit_context(&context));
    }
    match serde_json::to_writer_pretty(&mut *stdout, &rows)
        .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
    {
        Ok(()) => ExitStatus::Success,
        Err(error) => mutation_error(stderr, &format!("write audit output: {error}")),
    }
}

fn clap_status(
    error: &clap::Error,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let failed = error.use_stderr();
    let _ = if failed {
        write!(stderr, "{error}")
    } else {
        write!(stdout, "{error}")
    };
    if failed {
        ExitStatus::Failure
    } else {
        ExitStatus::Success
    }
}

fn run_enrich_request(
    mut arguments: Vec<OsString>,
    working_directory: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    arguments.drain(1..=2);
    let cli = match EnrichRequestCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let failed = error.use_stderr();
            let _ = if failed {
                write!(stderr, "{error}")
            } else {
                write!(stdout, "{error}")
            };
            return if failed {
                ExitStatus::Failure
            } else {
                ExitStatus::Success
            };
        }
    };
    let kind = match cli.kind.as_deref().map(parse_element_kind).transpose() {
        Ok(kind) => kind,
        Err(message) => {
            let _ = writeln!(stderr, "elements-rust: {message}");
            return ExitStatus::Failure;
        }
    };
    let dataset = if cli.scaffold.is_absolute() {
        cli.scaffold.clone()
    } else {
        working_directory.join(&cli.scaffold)
    };
    let context = match DatasetContext::load_with_annotation_path(
        Some(&dataset),
        working_directory,
        cli.repo.as_deref(),
        cli.annotations.as_deref(),
    ) {
        Ok(context) => context,
        Err(error) => {
            let _ = writeln!(stderr, "elements-rust: {}", error.message);
            return ExitStatus::Failure;
        }
    };
    let status = match cli.status {
        Some(CoverageCli::Missing) => arch_app::enrich_selection::CoverageFilter::Missing,
        Some(CoverageCli::Partial) => arch_app::enrich_selection::CoverageFilter::Partial,
        None if cli.pending => arch_app::enrich_selection::CoverageFilter::Pending,
        None => arch_app::enrich_selection::CoverageFilter::All,
    };
    let options = arch_app::enrich_request::RequestOptions {
        selection: arch_app::enrich_selection::PendingOptions {
            scope: match cli.scope {
                EnrichScopeCli::Production => {
                    arch_app::enrich_selection::EnrichmentScope::Production
                }
                EnrichScopeCli::Files => arch_app::enrich_selection::EnrichmentScope::Files,
                EnrichScopeCli::Packages => arch_app::enrich_selection::EnrichmentScope::Packages,
                EnrichScopeCli::ProductionPackages => {
                    arch_app::enrich_selection::EnrichmentScope::ProductionPackages
                }
                EnrichScopeCli::All => arch_app::enrich_selection::EnrichmentScope::All,
            },
            status,
            ids: cli.ids.into_iter().collect(),
            path_prefix: cli.path_prefix,
            language: cli.language,
            kind,
            limit: cli.limit,
            summary_only: false,
        },
        source: match cli.source.unwrap_or_default() {
            SourceModeCli::None => arch_app::enrich_request::SourceMode::None,
            SourceModeCli::Docstring => arch_app::enrich_request::SourceMode::Docstring,
            SourceModeCli::Excerpt => arch_app::enrich_request::SourceMode::Excerpt,
            SourceModeCli::Full => arch_app::enrich_request::SourceMode::Full,
        },
        source_explicit: cli.source.is_some(),
        excerpt_lines: cli.excerpt_lines,
        max_dependencies: cli.max_deps,
        max_reverse_dependencies: cli.max_reverse_deps,
        token_budget: cli.token_budget,
        compact: cli.compact,
    };
    let bundles = arch_app::enrich_request::request(&context, &options);
    let result = match cli.format {
        RequestFormat::Json => serde_json::to_writer_pretty(&mut *stdout, &bundles)
            .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io)),
        RequestFormat::Jsonl => bundles.iter().try_for_each(|bundle| {
            serde_json::to_writer(&mut *stdout, bundle)
                .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
        }),
    };
    if let Err(error) = result {
        let _ = writeln!(
            stderr,
            "elements-rust: serialize enrichment request: {error}"
        );
        ExitStatus::Failure
    } else {
        ExitStatus::Success
    }
}

fn parse_element_kind(value: &str) -> Result<ElementKind, String> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .map_err(|_| format!("unknown enrichment kind {value:?}"))
}

fn mutation_args(mut arguments: Vec<OsString>) -> Vec<OsString> {
    arguments.drain(1..=2);
    arguments
}

fn mutation_context(
    cli_scaffold: &std::path::Path,
    annotations: Option<&std::path::Path>,
    cwd: &std::path::Path,
) -> Result<DatasetContext, MachineError> {
    let scaffold = if cli_scaffold.is_absolute() {
        cli_scaffold.to_path_buf()
    } else {
        cwd.join(cli_scaffold)
    };
    DatasetContext::load_with_annotation_path(Some(&scaffold), cwd, None, annotations)
}

fn read_mutation_input(
    path: Option<&std::path::Path>,
    cwd: &std::path::Path,
) -> Result<Vec<u8>, String> {
    if let Some(path) = path.filter(|path| *path != std::path::Path::new("-")) {
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        };
        std::fs::read(&path)
            .map_err(|error| format!("read annotation input {}: {error}", path.display()))
    } else {
        let mut value = Vec::new();
        io::stdin()
            .read_to_end(&mut value)
            .map_err(|error| format!("read annotation stdin: {error}"))?;
        Ok(value)
    }
}

fn run_enrich_import(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match EnrichImportCli::try_parse_from(mutation_args(arguments)) {
        Ok(cli) => cli,
        Err(error) => {
            let failed = error.use_stderr();
            let _ = write!(stderr, "{error}");
            return if failed {
                ExitStatus::Failure
            } else {
                ExitStatus::Success
            };
        }
    };
    let context = match mutation_context(&cli.scaffold, cli.annotations.as_deref(), cwd) {
        Ok(value) => value,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let stdin_path = std::path::Path::new("-");
    let records = match read_mutation_input(
        if cli.stdin {
            Some(stdin_path)
        } else {
            cli.input.as_deref()
        },
        cwd,
    )
    .and_then(|value| {
        arch_app::enrich_mutation::parse_annotation_input(&value).map_err(|error| error.message)
    }) {
        Ok(value) => value,
        Err(error) => return mutation_error(stderr, &error),
    };
    match arch_app::enrich_mutation::import_annotations(
        &context,
        records,
        &arch_app::enrich_mutation::MutationOptions {
            strict: cli.strict,
            dry_run: cli.dry_run,
        },
    ) {
        Ok(summary) => {
            let _ = serde_json::to_writer(&mut *stderr, &summary);
            let _ = writeln!(stderr);
            ExitStatus::Success
        }
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_enrich_upsert(
    arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match EnrichUpsertCli::try_parse_from(mutation_args(arguments)) {
        Ok(cli) => cli,
        Err(error) => {
            let failed = error.use_stderr();
            let _ = write!(stderr, "{error}");
            return if failed {
                ExitStatus::Failure
            } else {
                ExitStatus::Success
            };
        }
    };
    let context = match mutation_context(&cli.scaffold, cli.annotations.as_deref(), cwd) {
        Ok(value) => value,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let options = arch_app::enrich_mutation::MutationOptions {
        strict: cli.strict,
        dry_run: cli.dry_run,
    };
    let stdin_path = std::path::Path::new("-");
    let full_input = if cli.stdin {
        Some(stdin_path)
    } else {
        cli.input.as_deref()
    };
    let result = if let Some(input) = full_input {
        read_mutation_input(Some(input), cwd)
            .and_then(|value| {
                arch_app::enrich_mutation::parse_annotation_input(&value)
                    .map_err(|error| error.message)
            })
            .and_then(|mut values| {
                if values.len() == 1 {
                    Ok(values.remove(0))
                } else {
                    Err(format!(
                        "enrich upsert input expects exactly 1 record, got {}",
                        values.len()
                    ))
                }
            })
            .and_then(|annotation| {
                arch_app::enrich_mutation::import_annotations(
                    &context,
                    vec![annotation.clone()],
                    &options,
                )
                .map(|summary| (annotation, summary))
                .map_err(|error| error.message)
            })
    } else if let Some(id) = cli.id {
        let patch = arch_app::enrich_mutation::AnnotationPatch {
            id,
            summary: cli.summary,
            responsibilities: cli.responsibilities,
            layer: cli.layer,
            confidence: cli.confidence,
            notes: cli.notes,
            tags: cli.tags,
            owners: cli.owners,
            clear_summary: cli.clear_summary,
            clear_responsibilities: cli.clear_responsibilities,
            clear_layer: cli.clear_layer,
            clear_confidence: cli.clear_confidence,
            clear_notes: cli.clear_notes,
            clear_tags: cli.clear_tags,
            clear_owners: cli.clear_owners,
            ..arch_app::enrich_mutation::AnnotationPatch::default()
        };
        arch_app::enrich_mutation::upsert_patch(&context, &patch, &options)
            .map_err(|error| error.message)
    } else {
        Err("annotation record requires an id (use --id)".into())
    };
    match result {
        Ok((annotation, summary)) => {
            if cli.dry_run {
                let _ = serde_json::to_writer_pretty(&mut *stdout, &annotation);
                let _ = writeln!(stdout);
            }
            let _ = serde_json::to_writer(&mut *stderr, &summary);
            let _ = writeln!(stderr);
            ExitStatus::Success
        }
        Err(error) => mutation_error(stderr, &error),
    }
}

fn mutation_error(stderr: &mut impl io::Write, message: &str) -> ExitStatus {
    let _ = writeln!(stderr, "elements-rust: {message}");
    ExitStatus::Failure
}

#[allow(clippy::too_many_lines)] // one parser-to-service mapping for related view commands
fn run_enrich_view(
    mut arguments: Vec<OsString>,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let command = arguments
        .get(2)
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned();
    arguments.drain(1..=2);
    let cli = match EnrichViewCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let failed = error.use_stderr();
            let _ = if failed {
                write!(stderr, "{error}")
            } else {
                write!(stdout, "{error}")
            };
            return if failed {
                ExitStatus::Failure
            } else {
                ExitStatus::Success
            };
        }
    };
    let context = match mutation_context(&cli.scaffold, cli.annotations.as_deref(), cwd) {
        Ok(value) => value,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let value = if command == "progress" {
        let options = arch_app::enrich_selection::PendingOptions {
            scope: match cli.scope {
                EnrichScopeCli::Production => {
                    arch_app::enrich_selection::EnrichmentScope::Production
                }
                EnrichScopeCli::Files => arch_app::enrich_selection::EnrichmentScope::Files,
                EnrichScopeCli::Packages => arch_app::enrich_selection::EnrichmentScope::Packages,
                EnrichScopeCli::ProductionPackages => {
                    arch_app::enrich_selection::EnrichmentScope::ProductionPackages
                }
                EnrichScopeCli::All => arch_app::enrich_selection::EnrichmentScope::All,
            },
            status: match cli.status {
                Some(CoverageCli::Missing) => arch_app::enrich_selection::CoverageFilter::Missing,
                Some(CoverageCli::Partial) => arch_app::enrich_selection::CoverageFilter::Partial,
                None => arch_app::enrich_selection::CoverageFilter::Pending,
            },
            limit: cli.limit,
            ..arch_app::enrich_selection::PendingOptions::default()
        };
        serde_json::to_value(arch_app::enrich_views::progress(&context, &options)).map_err(
            |error| MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false),
        )
    } else if command == "freshness" {
        let intent = arch_app::enrich_views::intent_options(
            cli.repository,
            cli.branch,
            cli.profile,
            cli.environment,
            cli.changed_ids.into_iter().collect(),
        );
        serde_json::to_value(arch_app::freshness::assess(
            &context,
            &arch_app::freshness::FreshnessOptions {
                intent,
                assessment_path: cli.assessments,
                derived_outputs: cli.derived_outputs,
            },
        ))
        .map_err(|error| MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false))
    } else {
        let intent = arch_app::enrich_views::intent_options(
            cli.repository,
            cli.branch,
            cli.profile,
            cli.environment,
            cli.changed_ids.into_iter().collect(),
        );
        if command == "policy" {
            arch_app::enrich_views::policy(&context, &intent).and_then(|value| {
                serde_json::to_value(value).map_err(|error| {
                    MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false)
                })
            })
        } else {
            arch_app::enrich_views::reconciliation(&context, &intent).and_then(|value| {
                serde_json::to_value(value).map_err(|error| {
                    MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false)
                })
            })
        }
    };
    match value {
        Ok(value) => {
            let serialized = if cli.compact {
                serde_json::to_writer(&mut *stdout, &value)
            } else {
                serde_json::to_writer_pretty(&mut *stdout, &value)
            };
            if serialized
                .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
                .is_ok()
            {
                ExitStatus::Success
            } else {
                mutation_error(stderr, "serialize enrichment view")
            }
        }
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn prepare_scaffold(
    cli: &Cli,
    working_directory: &std::path::Path,
    stderr: &mut impl io::Write,
) -> Result<(), String> {
    if cli.scaffold_check == ScaffoldCheck::Off
        || cli.robot_help
        || cli.robot_diff
        || cli.robot_impact
        || cli.robot_v6_workflow.is_some()
    {
        return Ok(());
    }
    let artifact = if let Some(dataset) = &cli.dataset {
        let path = if dataset.is_absolute() {
            dataset.clone()
        } else {
            working_directory.join(dataset)
        };
        (path
            .file_name()
            .is_some_and(|name| name == "elements.scaffold.jsonl"))
        .then_some(path)
    } else {
        working_directory
            .ancestors()
            .map(|directory| directory.join(arch_app::DEFAULT_SCAFFOLD))
            .find(|path| path.is_file())
    };
    let Some(artifact) = artifact else {
        return Ok(());
    };
    let repo = if let Some(repo) = &cli.repo {
        if repo.is_absolute() {
            repo.clone()
        } else {
            working_directory.join(repo)
        }
    } else {
        let Ok(repo) = arch_app::scaffold::repository_root(&artifact) else {
            return Ok(());
        };
        repo
    };
    if arch_app::scaffold::freshness_status(Some(&repo), &artifact) != "stale" {
        return Ok(());
    }
    match cli.scaffold_check {
        ScaffoldCheck::Warn => writeln!(
            stderr,
            "elements-rust: warning: scaffold {} is stale; run `elements-rust scaffold --repo {}` explicitly to refresh",
            artifact.display(),
            repo.display()
        )
        .map_err(|error| error.to_string()),
        ScaffoldCheck::Refresh => Err(format!(
            "--scaffold-check=refresh is no longer available on read commands; run `elements-rust scaffold --repo {}` explicitly",
            repo.display()
        )),
        ScaffoldCheck::Off => Ok(()),
    }
}

fn run_scaffold(
    mut arguments: Vec<OsString>,
    working_directory: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    arguments.remove(1);
    let cli = match ScaffoldCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let failed = error.use_stderr();
            let _ = if failed {
                write!(stderr, "{error}")
            } else {
                write!(stdout, "{error}")
            };
            return if failed {
                ExitStatus::Failure
            } else {
                ExitStatus::Success
            };
        }
    };
    let resolve = |path: PathBuf, root: &std::path::Path| {
        if path.is_absolute() {
            path
        } else {
            root.join(path)
        }
    };
    let repo = resolve(cli.repo, working_directory);
    let out = resolve(cli.out, &repo);
    let registry = resolve(cli.registry, &repo);
    let options = arch_app::scaffold::ScaffoldOptions {
        languages: cli.language.into_iter().collect(),
    };
    match arch_app::scaffold::generate_with_registry(&repo, &options, &registry) {
        Ok(output) if cli.check => match arch_app::scaffold::is_fresh(&output, &out) {
            Ok(true) => {
                let _ = writeln!(stdout, "scaffold is fresh");
                ExitStatus::Success
            }
            Ok(false) => {
                let _ = writeln!(
                    stderr,
                    "elements-rust: scaffold is stale: {}",
                    out.display()
                );
                ExitStatus::Failure
            }
            Err(error) => {
                let _ = writeln!(stderr, "elements-rust: {error}");
                ExitStatus::Failure
            }
        },
        Ok(output) => match arch_app::scaffold::write_artifact(&output, &out) {
            Ok(()) => {
                let _ = writeln!(stdout, "{}", out.display());
                ExitStatus::Success
            }
            Err(error) => {
                let _ = writeln!(stderr, "elements-rust: {error}");
                ExitStatus::Failure
            }
        },
        Err(error) => {
            let _ = writeln!(stderr, "elements-rust: {error}");
            ExitStatus::Failure
        }
    }
}

fn run_merge(
    mut arguments: Vec<OsString>,
    working_directory: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    arguments.remove(1);
    let cli = match MergeCli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let failed = error.use_stderr();
            let _ = if failed {
                write!(stderr, "{error}")
            } else {
                write!(stdout, "{error}")
            };
            return if failed {
                ExitStatus::Failure
            } else {
                ExitStatus::Success
            };
        }
    };
    let resolve = |path: PathBuf| {
        if path.is_absolute() {
            path
        } else {
            working_directory.join(path)
        }
    };
    let scaffold = resolve(cli.scaffold);
    let annotations = cli.annotations.map(resolve);
    let output_is_stdout = cli.out.as_os_str() == "-";
    let output = (!output_is_stdout).then(|| resolve(cli.out));
    let _ = writeln!(
        stderr,
        "elements-rust: warning: `elements-rust merge` exports a presentation artifact only; it is not a canonical dataset"
    );
    let (bytes, result) = match arch_app::merge::export(&scaffold, annotations.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            let _ = writeln!(stderr, "elements-rust merge: {}", error.message);
            return ExitStatus::Failure;
        }
    };
    let write_result = if let Some(path) = &output {
        arch_app::merge::write_file(path, &bytes)
    } else {
        stdout.write_all(&bytes).map_err(|error| {
            MachineError::new(
                arch_app::ErrorKind::Internal,
                format!("write presentation export: {error}"),
                false,
            )
        })
    };
    if let Err(error) = write_result {
        let _ = writeln!(stderr, "elements-rust merge: {}", error.message);
        return ExitStatus::Failure;
    }
    for warning in result.warnings {
        let _ = writeln!(stderr, "elements-rust merge: warning: {warning}");
    }
    if let Some(path) = output {
        let _ = writeln!(
            stderr,
            "exported {} presentation record(s) to {}",
            result.record_count,
            path.display()
        );
    }
    ExitStatus::Success
}

fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "session")
    {
        let working_directory = match std::env::current_dir() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("elements-rust: determine current directory: {error}");
                return ExitCode::FAILURE;
            }
        };
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut server = arch_session_server::Server::new(stdout.lock(), working_directory);
        return match server.run(&mut io::BufReader::new(stdin)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("elements-rust session: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let working_directory = match std::env::current_dir() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("elements-rust: determine current directory: {error}");
            return ExitCode::FAILURE;
        }
    };
    let status = run_from(
        std::env::args_os(),
        &working_directory,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(u8::try_from(status.code()).expect("exit status is in the u8 range"))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn change_record(id: &str) -> String {
        format!(
            r#"{{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"{id}","revision":1,"action":"modify","reason":"CLI fixture","element_ids":["el:api"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{{}},"outcome":"completed"}}"#
        )
    }

    #[test]
    fn robot_manifest_advertises_versioned_v5_planning_semantics() {
        let manifest = capability_manifest();
        let v5 = &manifest["planned_architecture_capabilities"]["v5_projection"];
        assert_eq!(v5["schema_version"], "elements.intent/3.0");
        assert_eq!(v5["singular_primary_realization"], true);
        assert_eq!(v5["reverse_primary_uniqueness"], true);
        assert!(
            v5["resolution_states"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("overlap"))
        );
        let plan = manifest["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|command| command["name"] == "elements-rust --robot-plan")
            .unwrap();
        assert!(
            plan["capabilities"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("planned_architecture_v5"))
        );
        assert_eq!(
            manifest["migration_capabilities"]["specification_5_audit"]["read_only"],
            true
        );
        assert_eq!(
            manifest["migration_capabilities"]["specification_5_audit"]["invents_decomposition"],
            false
        );
    }

    #[test]
    fn robot_manifest_projects_the_canonical_structural_registry() {
        let manifest = capability_manifest();
        let registry = &manifest["structural_operation_registry"];
        assert_eq!(
            registry["schema_version"],
            arch_app::operation_registry::REGISTRY_SCHEMA_VERSION
        );
        assert_eq!(
            registry["operations"],
            serde_json::to_value(arch_app::operation_registry::operations()).unwrap()
        );
        let operations = registry["operations"].as_array().unwrap();
        assert_eq!(
            operations.len(),
            arch_app::operation_registry::operations().len()
        );
        assert!(operations.iter().all(|operation| {
            let id = operation["id"].as_str().unwrap();
            !id.contains("context")
                && !id.contains("task")
                && !id.contains("automation")
                && operation["compatibility_aliases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|alias| alias["hidden"] == true && alias["deprecated"] == true)
        }));
    }

    #[test]
    fn v5_migration_audit_cli_is_read_only_and_machine_readable() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("scaffold.jsonl"),
            "{\"record_type\":\"element\",\"id\":\"file:api\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/api.rs\"}}\n",
        )
        .unwrap();
        fs::write(
            root.path().join("legacy.jsonl"),
            "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:api\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"primary\",\"element_ids\":[\"file:api\"]}]}\n",
        )
        .unwrap();
        let source_before = fs::read(root.path().join("legacy.jsonl")).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "elements-rust",
                    "intent",
                    "migration-audit-v5",
                    "--source",
                    "legacy.jsonl",
                    "--scaffold",
                    "scaffold.jsonl",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let audit: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(audit["read_only"], true);
        assert_eq!(
            audit["items"][0]["category"],
            "concrete_one_to_one_candidate"
        );
        assert_eq!(
            fs::read(root.path().join("legacy.jsonl")).unwrap(),
            source_before
        );
    }

    #[test]
    fn change_commands_append_amend_and_inspect_without_erasing_history() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("change.json"), change_record("change:a")).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "change", "append", "--input", "change.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let appended: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(appended["native_id"], "change:a");
        assert_eq!(appended["sequence"], 1);
        assert_eq!(appended["advisories"][0]["code"], "goals_evidence_review");
        assert_eq!(appended["advisories"][0]["change_id"], "change:a");
        assert_eq!(
            String::from_utf8(stderr.clone()).unwrap(),
            "Note: If this change advances a Goal, cite the resulting Element change in Goals evidence.\n"
        );
        fs::write(
            root.path().join("correction.json"),
            r#"{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"amendment:a","target_change_id":"change:a","revision":1,"action":{"kind":"correction","fields":{"outcome":"partial"}},"reason":"Correct scope","producer":"test","recorded_at":"2026-07-20T01:00:00Z"}"#,
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "change", "correct", "--input", "correction.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let corrected: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(corrected["advisories"][0]["change_id"], "change:a");
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "change", "inspect", "--id", "change:a"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let inspected: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert!(inspected.get("advisories").is_none());
        assert_eq!(inspected["records"].as_array().unwrap().len(), 2);
        assert_eq!(
            inspected["effective_changes"][0]["original"]["outcome"],
            "completed"
        );
        assert_eq!(
            inspected["effective_changes"][0]["effective"]["outcome"],
            "partial"
        );
        assert!(stderr.is_empty());
        assert_eq!(
            fs::read_to_string(
                root.path()
                    .join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)
            )
            .unwrap()
            .lines()
            .count(),
            2
        );
    }

    #[test]
    fn change_command_dry_run_and_wrong_operation_do_not_write() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("change.json"), change_record("change:a")).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "change",
                    "append",
                    "--input",
                    "change.json",
                    "--dry-run",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let dry_run: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert!(dry_run.get("advisories").is_none());
        assert!(stderr.is_empty());
        assert!(
            !root
                .path()
                .join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)
                .exists()
        );
        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "change", "invalidate", "--input", "change.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        assert!(
            !String::from_utf8(stderr)
                .unwrap()
                .contains("Goals evidence")
        );
        assert!(
            !root
                .path()
                .join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)
                .exists()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // legacy and native discovery compatibility are one matrix
    fn capabilities_discover_the_exact_read_command_and_resolution_is_write_free() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path()
                .join(arch_app::change_provider::DEFAULT_PROJECT_METADATA),
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:cli-fixture"}"#,
        )
        .unwrap();
        fs::write(
            root.path().join("change.json"),
            change_record("element-change:cli:active"),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "change", "append", "--input", "change.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let ledger_path = root
            .path()
            .join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER);
        let original = fs::read(&ledger_path).unwrap();

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(["x", "capabilities"], root.path(), &mut stdout, &mut stderr,),
            ExitStatus::Success
        );
        let capabilities: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(capabilities["provider"], "elements");
        assert_eq!(
            capabilities["reference_versions"],
            serde_json::json!(["4.0"])
        );
        assert_eq!(
            capabilities["capabilities"][0]["command"],
            serde_json::json!(["change", "resolve"])
        );
        assert_eq!(capabilities["capabilities"][0]["read_only"], true);
        assert_eq!(
            capabilities["capabilities"][1]["command"],
            serde_json::json!(["intent", "resolve"])
        );
        assert_eq!(
            capabilities["capabilities"][1]["operation"],
            "planned_element.resolve"
        );
        assert_eq!(
            capabilities["capabilities"][1]["contract_version"],
            "elements.planned-element-resolution/1.0"
        );
        assert_eq!(capabilities["capabilities"][1]["read_only"], true);
        for schema in ["elements.change/2.0", "elements.intent/3.0"] {
            assert!(
                capabilities["record_schema_versions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|value| value == schema),
                "missing live schema {schema}"
            );
        }

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "capabilities", "--contract-version", "6.0"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let native: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(native["schema_version"], "elements.capabilities/2.0");
        assert_eq!(native["reference_versions"], serde_json::json!(["4.0"]));
        let operations = native["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|capability| capability["operation"].as_str().unwrap())
            .collect::<BTreeSet<_>>();
        for operation in [
            "planned_assertion.records",
            "relationship_registry.records",
            "observation_coverage.records",
            "correspondence.records",
            "reconciliation.records",
            "migration.audit",
            "migration.apply",
            "change_anchor.records",
            "lens_registry.records",
            "workflow.orient",
            "workflow.get_change_contract",
        ] {
            assert!(operations.contains(operation), "missing {operation}");
        }
        assert_eq!(
            native["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .find(|capability| capability["operation"] == "migration.apply")
                .unwrap()["command"],
            serde_json::json!(["intent", "migration-v6-apply"])
        );

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "change", "resolve", "--freshness", "stale"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let document: arch_schema::ElementChangeResolutionDocument =
            serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document.project_id().as_str(), "project:cli-fixture");
        assert_eq!(document.changes().len(), 1);
        assert_eq!(
            document.changes()[0].native_id.as_str(),
            "element-change:cli:active"
        );
        assert_eq!(
            document.freshness(),
            arch_schema::ChangeResolutionFreshness::Stale
        );
        assert_eq!(fs::read(ledger_path).unwrap(), original);
        assert!(stderr.is_empty());
    }

    #[test]
    #[allow(clippy::too_many_lines)] // complete typed pagination and authority-boundary proof
    fn robot_v6_workflow_is_typed_deterministic_bounded_and_foreign_write_free() {
        let root = tempfile::tempdir().unwrap();
        let records = root.path().join("records.jsonl");
        let changes = root.path().join("changes.jsonl");
        let request = root.path().join("request.json");
        let goals = root.path().join("goals.jsonl");
        let beads = root.path().join("beads.jsonl");
        fs::write(
            &records,
            include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl"),
        )
        .unwrap();
        fs::write(
            &changes,
            include_bytes!("../../../testdata/specification-v6/change-anchors.jsonl"),
        )
        .unwrap();
        fs::write(&goals, b"foreign-goals-authority\n").unwrap();
        fs::write(&beads, b"foreign-beads-authority\n").unwrap();
        fs::write(
            &request,
            br#"{"schema_version":"elements.workflow/1.0","role":"planner","detail":"expert","page":{"limit":1,"max_bytes":32768,"max_tokens":8192},"operation":"orient","focus_element_ids":[]}"#,
        )
        .unwrap();
        let before = [
            fs::read(&records).unwrap(),
            fs::read(&changes).unwrap(),
            fs::read(&goals).unwrap(),
            fs::read(&beads).unwrap(),
        ];
        let run = || {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let status = run_from(
                [
                    "x",
                    "--robot-v6-workflow",
                    "request.json",
                    "--v6-records",
                    "records.jsonl",
                    "--change-ledger",
                    "changes.jsonl",
                    "--scaffold-check",
                    "off",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(
                status,
                ExitStatus::Success,
                "{}",
                String::from_utf8_lossy(&stderr)
            );
            assert!(stderr.is_empty());
            stdout
        };
        let first = run();
        let second = run();
        assert_eq!(first, second);
        let response: serde_json::Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(response["schema_version"], "elements.workflow/1.0");
        assert_eq!(response["operation"], "orient");
        assert_eq!(response["page"]["returned"], 1);
        assert_eq!(response["page"]["has_more"], true);
        assert!(response["page"]["continuation"].is_string());
        let continuation = response["page"]["continuation"].as_str().unwrap();
        let mut next_request = serde_json::json!({
            "schema_version": "elements.workflow/1.0",
            "role": "planner",
            "detail": "expert",
            "page": {
                "continuation": continuation,
                "limit": 1,
                "max_bytes": 32768,
                "max_tokens": 8192
            },
            "operation": "orient",
            "focus_element_ids": []
        });
        fs::write(&request, serde_json::to_vec(&next_request).unwrap()).unwrap();
        let next = run();
        let next_response: serde_json::Value = serde_json::from_slice(&next).unwrap();
        assert_eq!(next_response["page"]["offset"], 1);
        assert_eq!(
            next_response["source_content_witness"],
            response["source_content_witness"]
        );
        assert_eq!(next_response["authority"], response["authority"]);
        assert_eq!(fs::read(records).unwrap(), before[0]);
        assert_eq!(fs::read(changes).unwrap(), before[1]);
        assert_eq!(fs::read(&goals).unwrap(), before[2]);
        assert_eq!(fs::read(&beads).unwrap(), before[3]);

        next_request["schema_version"] = serde_json::json!("elements.workflow/99.0");
        next_request["page"]["continuation"] = serde_json::Value::Null;
        fs::write(&request, serde_json::to_vec(&next_request).unwrap()).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "--robot-v6-workflow",
                    "request.json",
                    "--v6-records",
                    "records.jsonl",
                    "--change-ledger",
                    "changes.jsonl",
                    "--scaffold-check",
                    "off",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(error["error"]["kind"], "invalid_input");
        assert_eq!(fs::read(&goals).unwrap(), before[2]);
        assert_eq!(fs::read(&beads).unwrap(), before[3]);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // complete audit/apply/idempotency transport proof
    fn v6_migration_cli_requires_reviewed_witness_and_only_appends_explicit_targets() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source.jsonl");
        let target = root.path().join("target.jsonl");
        let links = root.path().join("links.jsonl");
        let audit_path = root.path().join("audit.json");
        let goals = root.path().join("goals.jsonl");
        let beads = root.path().join("beads.jsonl");
        let retained =
            include_bytes!("../../../testdata/specification-v6/migration-v5-intent.jsonl");
        fs::write(&source, retained).unwrap();
        fs::write(&target, retained).unwrap();
        fs::write(&goals, b"foreign-goals-authority\n").unwrap();
        fs::write(&beads, b"foreign-beads-authority\n").unwrap();
        let original_source = fs::read(&source).unwrap();
        let original_goals = fs::read(&goals).unwrap();
        let original_beads = fs::read(&beads).unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "migration-v6-audit",
                    "--intent-source",
                    "source.jsonl",
                    "--target",
                    "target.jsonl",
                    "--migration-ledger",
                    "links.jsonl",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        let audit: arch_app::v6_migration::MigrationAudit =
            serde_json::from_slice(&stdout).unwrap();
        assert!(!audit.blocked);
        assert_eq!(audit.total_source_records, audit.accounted_source_records);
        fs::write(&audit_path, &stdout).unwrap();
        assert_eq!(fs::read(&source).unwrap(), original_source);
        assert_eq!(fs::read(&target).unwrap(), retained);
        assert!(!links.exists());

        let apply = |witness: &str| {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let status = run_from(
                [
                    "x",
                    "intent",
                    "migration-v6-apply",
                    "--intent-source",
                    "source.jsonl",
                    "--target",
                    "target.jsonl",
                    "--migration-ledger",
                    "links.jsonl",
                    "--reviewed-audit",
                    "audit.json",
                    "--audit-witness",
                    witness,
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            );
            (status, stdout, stderr)
        };
        let (status, bad_stdout, _bad_stderr) = apply(&format!("sha256:{}", "0".repeat(64)));
        assert_eq!(status, ExitStatus::Failure);
        assert!(bad_stdout.is_empty());
        assert_eq!(fs::read(&target).unwrap(), retained);
        assert!(!links.exists());

        let (status, stdout, stderr) = apply(&audit.audit_witness);
        assert_eq!(
            status,
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let applied: arch_app::v6_migration::MigrationApplyResult =
            serde_json::from_slice(&stdout).unwrap();
        assert_eq!(applied.status, "applied");
        assert!(fs::read(&target).unwrap().starts_with(retained));
        assert!(links.exists());

        let (status, stdout, stderr) = apply(&audit.audit_witness);
        assert_eq!(
            status,
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let retried: arch_app::v6_migration::MigrationApplyResult =
            serde_json::from_slice(&stdout).unwrap();
        assert_eq!(retried.status, "already_applied");
        assert_eq!(fs::read(source).unwrap(), original_source);
        assert_eq!(fs::read(goals).unwrap(), original_goals);
        assert_eq!(fs::read(beads).unwrap(), original_beads);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one matrix proves the complete public degradation contract
    fn planned_element_provider_cli_resolves_exactly_and_never_mutates_inputs() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir(&elements).unwrap();
        let metadata = elements.join("elements.project.json");
        let scaffold = elements.join("elements.scaffold.jsonl");
        let intent = elements.join("elements.intent.jsonl");
        let ledger = elements.join("elements.changes.jsonl");
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:cli-fixture"}"#,
        )
        .unwrap();
        fs::write(
            &scaffold,
            "{\"record_type\":\"element\",\"id\":\"el:api\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/api.rs\"}}\n",
        )
        .unwrap();
        fs::write(
            &intent,
            concat!(
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:1\",\"planned_element_id\":\"plan:api\",\"revision\":1,\"content_witness\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:cli-fixture\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"proposed\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"el:api\"},\"realization_binding_revision_id\":\"binding:api:1\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:2\",\"planned_element_id\":\"plan:api\",\"revision\":2,\"content_witness\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"recorded_at\":\"2026-07-23T01:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:cli-fixture\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"el:api\"},\"realization_binding_revision_id\":\"binding:api:2\"}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:legacy\",\"provenance\":\"declared\",\"project_id\":\"project:cli-fixture\",\"name\":\"Legacy\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"legacy\",\"element_ids\":[\"el:api\"]}]}\n",
            ),
        )
        .unwrap();
        fs::write(&ledger, "").unwrap();
        let original_scaffold = fs::read(&scaffold).unwrap();
        let original_intent = fs::read(&intent).unwrap();
        let original_ledger = fs::read(&ledger).unwrap();
        let resolve = |arguments: &[&str]| {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut command = vec!["x", "intent", "resolve"];
            command.extend_from_slice(arguments);
            assert_eq!(
                run_from(command, root.path(), &mut stdout, &mut stderr),
                ExitStatus::Success,
                "{}",
                String::from_utf8_lossy(&stderr)
            );
            assert!(stderr.is_empty());
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap()
        };

        let current = resolve(&["--id", "plan:api", "--project-id", "project:cli-fixture"]);
        assert_eq!(
            current["contract_version"],
            "elements.planned-element-resolution/1.0"
        );
        assert_eq!(current["provider"], "elements");
        assert_eq!(current["availability"], "available");
        assert_eq!(current["freshness"], "current");
        assert_eq!(current["resolution"], "resolved");
        assert_eq!(
            current["planned_element"]["current_revision"]["id"],
            "plan-revision:api:2"
        );
        assert_eq!(
            current["planned_element"]["current_revision"]["revision"],
            2
        );
        assert_eq!(
            current["planned_element"]["current_revision"]["content_witness"],
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(current["planned_element"]["lifecycle"], "accepted");
        assert_eq!(current["planned_element"]["applicability"], "applicable");
        assert_eq!(current["planned_element"]["realization_state"], "realized");
        assert_eq!(current["planned_element"]["observed_element_id"], "el:api");

        let stale = resolve(&["--id", "plan:api", "--freshness", "stale"]);
        assert_eq!(stale["freshness"], "stale");
        assert_eq!(stale["planned_element"]["realization_state"], "stale");
        assert!(
            stale["planned_element"]
                .get("observed_element_id")
                .is_none()
        );

        for (arguments, expected) in [
            (
                vec!["--id", "plan:missing"],
                arch_schema::PlannedElementResolutionStatus::Missing,
            ),
            (
                vec!["--id", ""],
                arch_schema::PlannedElementResolutionStatus::Malformed,
            ),
            (
                vec!["--id", "plan:legacy"],
                arch_schema::PlannedElementResolutionStatus::Incompatible,
            ),
            (
                vec!["--id", "plan:api", "--project-id", "project:other"],
                arch_schema::PlannedElementResolutionStatus::Incompatible,
            ),
        ] {
            let value = resolve(&arguments);
            let document: arch_schema::PlannedElementResolutionDocument =
                serde_json::from_value(value).unwrap();
            assert_eq!(document.resolution(), expected, "{arguments:?}");
            assert!(document.planned_element().is_none());
        }

        assert_eq!(fs::read(&scaffold).unwrap(), original_scaffold);
        assert_eq!(fs::read(&intent).unwrap(), original_intent);
        assert_eq!(fs::read(&ledger).unwrap(), original_ledger);

        let unavailable_root = tempfile::tempdir().unwrap();
        let unavailable_elements = unavailable_root.path().join(".elements");
        fs::create_dir(&unavailable_elements).unwrap();
        fs::write(
            unavailable_elements.join("elements.project.json"),
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:cli-fixture"}"#,
        )
        .unwrap();
        let unavailable_scaffold = unavailable_elements.join("elements.scaffold.jsonl");
        fs::write(&unavailable_scaffold, "").unwrap();
        let before = fs::read(&unavailable_scaffold).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "intent", "resolve", "--id", "plan:api"],
                unavailable_root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let unavailable: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(unavailable["availability"], "unavailable");
        assert_eq!(unavailable["freshness"], "indeterminate");
        assert_eq!(unavailable["resolution"], "unavailable");
        assert_eq!(fs::read(unavailable_scaffold).unwrap(), before);
        assert!(stderr.is_empty());
    }

    fn intent_layer(id: &str, rank: i32) -> String {
        format!(
            r#"{{"schema_version":"1.0","record_type":"layer","id":"{id}","provenance":"declared","name":"{id}","rank":{rank},"members":{{"path_globs":["src/**"]}}}}"#
        )
    }

    #[test]
    fn intent_dry_run_emits_json_without_writing() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(root.path().join("input.json"), intent_layer("one", 1)).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "import",
                    "--input",
                    "input.json",
                    "--dry-run",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let response: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["summary"]["created"], 1);
        assert_eq!(response["summary"]["dry_run"], true);
        assert!(!root.path().join(DEFAULT_INTENT).exists());
        assert!(stderr.is_empty());
    }

    #[test]
    fn intent_import_and_upsert_preserve_unrelated_records() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join("import.json"),
            format!("[{},{}]", intent_layer("one", 1), intent_layer("two", 2)),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "intent", "import", "--input", "import.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        fs::write(root.path().join("update.json"), intent_layer("one", 9)).unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "intent", "upsert", "--input", "update.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let response: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["summary"]["updated"], 1);
        assert_eq!(response["records"][0]["id"], "one");
        assert_eq!(response["records"][0]["rank"], 9);
        assert_eq!(response["records"][1]["id"], "two");

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "intent", "validate"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let validation: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(validation["valid"], true);

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "intent", "view", "--id", "two", "--limit", "1"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let view: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(view["records"][0]["id"], "two");
        assert_eq!(view["total_matches"], 1);
    }

    #[test]
    fn intent_promotion_requires_reviewed_digest_and_is_atomic() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(".elements/elements.intent.jsonl"),
            concat!(
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:a\",\"provenance\":\"declared\",\"name\":\"A\",\"specificity\":\"file\",\"lifecycle\":\"proposed\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:b\",\"provenance\":\"declared\",\"name\":\"B\",\"specificity\":\"file\",\"lifecycle\":\"proposed\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_relationship\",\"id\":\"plan-rel:a-b\",\"provenance\":\"declared\",\"source_id\":\"plan:a\",\"target_id\":\"plan:b\",\"kind\":\"depends_on\",\"lifecycle\":\"proposed\"}\n"
            ),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "intent", "promotion", "--all-proposed"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        let proposal: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(proposal["status"], "awaiting_human_approval");
        assert_eq!(proposal["items"].as_array().unwrap().len(), 3);
        assert_eq!(proposal["review_required"], true);
        let digest = proposal["proposal_digest"].as_str().unwrap();

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "intent", "promote", "--all-proposed"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        assert!(String::from_utf8_lossy(&stderr).contains("human approval"));

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "promote",
                    "--all-proposed",
                    "--confirm-proposal",
                    digest,
                    "--dry-run",
                ],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap()["status"],
            "dry_run"
        );
        assert!(
            fs::read_to_string(root.path().join(".elements/elements.intent.jsonl"))
                .unwrap()
                .contains("\"lifecycle\":\"proposed\"")
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "promote",
                    "--all-proposed",
                    "--confirm-proposal",
                    digest,
                ],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        assert_eq!(
            fs::read_to_string(root.path().join(".elements/elements.intent.jsonl"))
                .unwrap()
                .matches("\"lifecycle\":\"accepted\"")
                .count(),
            3
        );
    }

    #[test]
    fn proposed_plan_review_state_is_independent_of_enrichment_progress() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(".elements/elements.scaffold.jsonl"),
            "{\"record_type\":\"element\",\"id\":\"file:a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/a.rs\"}}\n",
        )
        .unwrap();
        fs::write(
            root.path().join(".elements/elements.intent.jsonl"),
            "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:a\",\"provenance\":\"declared\",\"name\":\"A\",\"specificity\":\"file\",\"lifecycle\":\"proposed\"}\n",
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(["x", "--robot-plan"], root.path(), &mut stdout, &mut stderr),
            ExitStatus::Success
        );
        let plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(plan["status"], "not_evaluated");
        assert_eq!(plan["awaiting_review_count"], 1);

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "--robot-progress"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let progress: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(progress["total"], 1);
        assert_eq!(progress["missing"], 1);
    }

    #[test]
    fn invalid_intent_upsert_is_atomic_and_input_conflict_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(DEFAULT_INTENT),
            format!("{}\n", intent_layer("one", 1)),
        )
        .unwrap();
        fs::write(
            root.path().join("invalid.json"),
            r#"{"schema_version":"1.0","record_type":"applicability","id":"apply","provenance":"declared","intent_ids":["missing"]}"#,
        )
        .unwrap();
        let before = fs::read(root.path().join(DEFAULT_INTENT)).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "intent", "upsert", "--input", "invalid.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        assert!(String::from_utf8_lossy(&stderr).contains("unknown intent"));
        assert_eq!(fs::read(root.path().join(DEFAULT_INTENT)).unwrap(), before);

        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "import",
                    "--input",
                    "invalid.json",
                    "--stdin",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(String::from_utf8_lossy(&stderr).contains("cannot be used with"));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one end-to-end fixture covers the shared plan command surface
    fn planned_architecture_robot_commands_share_context_and_filters() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(".elements/elements.scaffold.jsonl"),
            "{\"record_type\":\"element\",\"id\":\"file:core\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/core.rs\"}}\n",
        )
        .unwrap();
        fs::write(
            root.path().join(DEFAULT_INTENT),
            concat!(
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:root\",\"provenance\":\"declared\",\"name\":\"Root\",\"specificity\":\"conceptual\",\"lifecycle\":\"accepted\",\"realization\":\"unspecified\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:core\",\"provenance\":\"declared\",\"name\":\"Core\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:root\",\"mappings\":[{\"id\":\"core\",\"element_ids\":[\"file:core\"],\"cardinality\":\"one\"}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:future\",\"provenance\":\"declared\",\"name\":\"Future\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:root\",\"mappings\":[{\"id\":\"future\",\"element_ids\":[\"file:future\"],\"cardinality\":\"one\"}]}\n"
            ),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "--robot-plan",
                    "--plan-parent-id",
                    "plan:root",
                    "--lifecycle",
                    "accepted",
                    "--specificity",
                    "file",
                    "--limit",
                    "1",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(plan["nodes"][0]["id"], "plan:core");
        assert_eq!(plan["nodes"][0]["observed_ids"][0], "file:core");
        assert_eq!(plan["nodes"][0]["conformance"], "conforming");

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "--robot-plan", "--actionable-only", "--compact"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let gaps: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(gaps["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(gaps["nodes"][0]["id"], "plan:future");
        assert_eq!(gaps["nodes"][0]["actionable"], true);
        assert_eq!(gaps["advisories"].as_array().unwrap().len(), 1);
        assert_eq!(
            gaps["advisories"][0]["code"],
            "preserve_bead_for_managed_change"
        );
        assert_eq!(
            gaps["advisories"][0]["message"],
            "If a Bead is created and this gap is implemented, cite its ID in the resulting managed Element change bead_refs."
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "mapping",
                    "--id",
                    "src/core.rs",
                    "--mapping-id",
                    "core-file",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let mapping: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(mapping["observed_id"], "file:core");
        assert_eq!(mapping["recommended"]["mapping"]["id"], "core-file");
        assert_eq!(
            mapping["alternatives"][1]["mapping"]["selector"]["kinds"][0],
            "file"
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "--robot-plan-node", "plan:core", "--compact"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let node: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(node["node"]["parent_id"], "plan:root");
        assert!(node.get("advisories").is_none());

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "--robot-plan-node", "plan:future", "--compact"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let actionable_node: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(actionable_node["advisories"].as_array().unwrap().len(), 1);
        assert_eq!(
            actionable_node["advisories"][0]["code"],
            "preserve_bead_for_managed_change"
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "--robot-reconcile",
                    "--intent-repository",
                    "example",
                    "--branch",
                    "main",
                    "--limit",
                    "1",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let reconciliation: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(reconciliation["status"], "evaluated");
        assert!(reconciliation["result"]["findings"].is_array());
    }

    #[test]
    fn symbol_kind_expands_to_every_declaration_and_member_kind() {
        let kinds = explicit_kinds(&KindSet(vec!["symbol".into()]));
        assert_eq!(
            kinds,
            BTreeSet::from([
                ElementKind::Type,
                ElementKind::Interface,
                ElementKind::Class,
                ElementKind::Function,
                ElementKind::Const,
                ElementKind::Var,
                ElementKind::Method,
                ElementKind::Field,
            ])
        );
    }

    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(".elements/elements.scaffold.jsonl"),
            format!(
                "{{\"record_type\":\"model\",\"id\":\"model\",\"name\":\"test\",\"version\":\"{}\"}}\n",
                arch_app::schema_crate_name().replace("elements-schema", "0.1.0")
            ),
        )
        .unwrap();
        root
    }

    #[test]
    fn merge_stdout_is_only_jsonl_and_file_output_is_atomic() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("data")).unwrap();
        fs::copy(
            "../../testdata/ccsm/minimal.jsonl",
            root.path().join("data/scaffold.jsonl"),
        )
        .unwrap();
        fs::copy(
            "../../testdata/merge/annotations.jsonl",
            root.path().join("data/annotations.jsonl"),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "elements-rust",
                    "merge",
                    "--scaffold",
                    "data/scaffold.jsonl",
                    "--annotations",
                    "data/annotations.jsonl",
                    "--out",
                    "-",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert_eq!(
            stdout,
            include_bytes!("../../../testdata/merge/expected.jsonl")
        );
        assert!(String::from_utf8_lossy(&stderr).contains("presentation artifact only"));

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "elements-rust",
                    "merge",
                    "--scaffold",
                    "data/scaffold.jsonl",
                    "--out",
                    "out/merged.jsonl",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert!(stdout.is_empty());
        assert_eq!(
            fs::read(root.path().join("out/merged.jsonl")).unwrap(),
            arch_app::merge::export(&root.path().join("data/scaffold.jsonl"), None)
                .unwrap()
                .0
        );
    }

    #[test]
    fn accepts_dataset_before_or_after_robot_flag_and_common_options() {
        for args in [
            vec![
                "elements-rust",
                "data.jsonl",
                "--robot-summary",
                "--scope=production",
            ],
            vec![
                "elements-rust",
                "--robot-summary",
                "--scope",
                "production",
                "data.jsonl",
            ],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.dataset, Some(PathBuf::from("data.jsonl")));
            assert_eq!(cli.scope, Scope::Production);
        }
    }

    #[test]
    fn parses_all_typed_command_shapes() {
        assert!(matches!(
            Cli::try_parse_from(["x", "--robot-node", "file:x"])
                .unwrap()
                .command()
                .unwrap(),
            RobotCommand::Node(_)
        ));
        assert!(matches!(
            Cli::try_parse_from(["x", "--robot-search=q"])
                .unwrap()
                .command()
                .unwrap(),
            RobotCommand::Search(_)
        ));
        assert!(matches!(
            Cli::try_parse_from(["x", "--robot-shortest-path", "a", "b"])
                .unwrap()
                .command()
                .unwrap(),
            RobotCommand::ShortestPath { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["x", "--robot-diff", "--old=a", "--new", "b"])
                .unwrap()
                .command()
                .unwrap(),
            RobotCommand::Diff { .. }
        ));
    }

    #[test]
    fn rejects_conflicting_commands_and_invalid_shared_values() {
        assert!(Cli::try_parse_from(["x", "--robot-summary", "--robot-graph"]).is_err());
        assert!(Cli::try_parse_from(["x", "--robot-summary", "--scope", "other"]).is_err());
        assert!(Cli::try_parse_from(["x", "--robot-summary", "--kinds", "file,bogus"]).is_err());
        assert!(Cli::try_parse_from(["x", "--robot-summary", "--limit", "-1"]).is_err());
    }

    #[test]
    fn canonical_commands_use_subcommands_and_named_dataset_input() {
        assert!(matches!(
            PrimaryCli::try_parse_from([
                "elements-rust",
                "node",
                "file:src/lib.rs",
                "--dataset",
                "data.jsonl"
            ])
            .unwrap()
            .command,
            PrimaryCommand::Node(PrimaryExactCli { id_or_path, .. })
                if id_or_path == "file:src/lib.rs"
        ));
        assert!(matches!(
            PrimaryCli::try_parse_from(["elements-rust", "search", "literal"])
                .unwrap()
                .command,
            PrimaryCommand::Search(_)
        ));
        assert!(
            PrimaryCli::try_parse_from(["elements-rust", "summary", "data.jsonl"]).is_err(),
            "canonical commands must not accept a positional scaffold"
        );
    }

    #[test]
    fn canonical_collection_bounds_are_enforced_by_clap() {
        assert!(
            PrimaryCli::try_parse_from(["elements-rust", "search", "literal", "--limit", "0"])
                .is_err()
        );
        assert!(
            PrimaryCli::try_parse_from(["elements-rust", "search", "literal", "--limit", "129"])
                .is_err()
        );
    }

    #[test]
    fn canonical_reconcile_uses_only_the_strict_v6_evaluator_workflow() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("records.jsonl"),
            include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl"),
        )
        .unwrap();
        fs::write(
            root.path().join("changes.jsonl"),
            include_bytes!("../../../testdata/specification-v6/change-anchors.jsonl"),
        )
        .unwrap();
        fs::write(
            root.path().join("request.json"),
            br#"{
                "schema_version":"elements.workflow/1.0",
                "role":"reviewer",
                "detail":"expert",
                "page":{"limit":32,"max_bytes":65536,"max_tokens":16384},
                "operation":"reconcile",
                "applicability":{"project_id":"project:test","semantic_plane":"semantic","scope_element_ids":["el:api"]},
                "snapshot":{"snapshot_id":"snapshot:test","content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","observed_at":"2026-07-27T12:05:00Z","provider_id":"elements","input_witnesses":["sha256:2222222222222222222222222222222222222222222222222222222222222222"]},
                "producer_version":"elements.reconciliation/2.0",
                "evaluated_at":"2026-07-29T12:00:00Z"
            }"#,
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "reconcile",
                    "--input",
                    "request.json",
                    "--v6-records",
                    "records.jsonl",
                    "--change-ledger",
                    "changes.jsonl",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let response: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["schema_version"], "elements.workflow/1.0");
        assert_eq!(response["operation"], "reconcile");
        assert!(response["items"].is_array());
        assert!(stderr.is_empty());

        fs::write(
            root.path().join("request.json"),
            br#"{"schema_version":"elements.workflow/1.0","operation":"orient","focus_element_ids":[]}"#,
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "reconcile",
                    "--input",
                    "request.json",
                    "--v6-records",
                    "missing-records.jsonl",
                    "--change-ledger",
                    "missing-changes.jsonl",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(error["error"]["kind"], "invalid_input");
        assert_eq!(error["error"]["details"]["expected_operation"], "reconcile");
    }

    #[test]
    fn canonical_reads_use_the_common_concise_freshness_envelope() {
        let root = fixture();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "summary", "--byte-budget", "4096"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let concise: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            concise["schema_version"],
            arch_app::structural_output::STRUCTURAL_RESPONSE_SCHEMA_VERSION
        );
        assert_eq!(concise["operation_id"], "structural.summary");
        assert_eq!(concise["detail"], "concise");
        assert!(concise["freshness"]["state"].is_string());
        assert_eq!(concise["authority"], "elements_architecture");
        assert!(stderr.is_empty());

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "summary", "--evidence", "--byte-budget", "4096"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let evidence: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(evidence["detail"], "evidence");
        assert_eq!(evidence["result_witness"], concise["result_witness"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn canonical_architecture_gate_plans_approves_applies_and_retries_exactly() {
        let root = tempfile::tempdir().unwrap();
        let request_path = root.path().join("plan.json");
        fs::write(
            &request_path,
            serde_json::to_vec(&serde_json::json!({
                "operation": "proposal",
                "attribution": {
                    "revision_id": "assertion-revision:cli-gate:1",
                    "recorded_at": "2026-07-29T17:00:00Z",
                    "provenance": {
                        "kind": "declared",
                        "actor": "user:local"
                    }
                },
                "proposal": {
                    "assertion_id": "assertion:cli-gate",
                    "project_id": "project:test",
                    "applicability": {
                        "project_id": "project:test",
                        "semantic_plane": "semantic"
                    },
                    "rationale": "Keep the canonical CLI exact and structural",
                    "target": {
                        "kind": "node",
                        "name": "Canonical CLI",
                        "element_kind": "semantic/package",
                        "direct_realization": "required"
                    },
                    "realization_work_refs": [{
                        "bead_ref": {
                            "reference_version": "4.0",
                            "provider": "beads",
                            "record_kind": "issue",
                            "native_id": "work:cli-gate"
                        },
                        "role": "realize",
                        "rationale": "Implement the reviewed assertion",
                        "provenance": {
                            "kind": "declared",
                            "actor": "user:local"
                        },
                        "recorded_at": "2026-07-29T16:59:00Z"
                    }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "plan", "--input", "plan.json", "--repo", "."],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        let plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(plan["scope"], "planned_architecture_assertions");
        assert!(!root.path().join(".elements").exists());

        let approval_path = root.path().join("approval.json");
        fs::write(
            &approval_path,
            serde_json::to_vec(&serde_json::json!({
                "plan": plan,
                "decision": "accept",
                "actor": "user:local",
                "reason": "Reviewed the complete exact plan",
                "decided_at": "2026-07-29T17:01:00Z"
            }))
            .unwrap(),
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "approve", "--input", "approval.json", "--repo", "."],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap()["status"],
            "recorded"
        );

        let application_path = root.path().join("application.json");
        let plan = serde_json::from_slice::<serde_json::Value>(&fs::read(&approval_path).unwrap())
            .unwrap()["plan"]
            .clone();
        fs::write(
            &application_path,
            serde_json::to_vec(&serde_json::json!({
                "plan": plan,
                "actor": "user:local",
                "applied_at": "2026-07-29T17:02:00Z"
            }))
            .unwrap(),
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "apply", "--input", "application.json", "--repo", "."],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let first = stdout.clone();
        let response: serde_json::Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(response["status"], "applied");

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "apply", "--input", "application.json", "--repo", "."],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap()["status"],
            "already_applied"
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn discovers_default_from_subdirectory_and_loads_adjacent_annotations() {
        let root = fixture();
        let nested = root.path().join("a/b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.path().join(".elements/elements.annotations.jsonl"), "").unwrap();
        let cli = Cli::try_parse_from(["x", "--robot-summary"]).unwrap();
        let invocation = initialize(cli, &nested).unwrap();
        let context = invocation.dataset.unwrap();
        assert_eq!(context.artifact_root, root.path());
        assert_eq!(
            context.annotation_path,
            root.path().join(".elements/elements.annotations.jsonl")
        );
    }

    #[test]
    fn parse_and_load_failures_never_pollute_stdout() {
        let root = tempfile::tempdir().unwrap();
        for args in [
            vec!["x", "--robot-summary", "--scope", "wrong"],
            vec!["x", "--robot-summary", "missing.jsonl"],
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                run_from(args, root.path(), &mut stdout, &mut stderr),
                ExitStatus::Failure
            );
            assert!(stdout.is_empty());
            assert!(!stderr.is_empty());
        }
    }

    #[test]
    fn help_uses_stdout_and_success_without_loading_a_dataset() {
        let root = tempfile::tempdir().unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(["x", "--help"], root.path(), &mut stdout, &mut stderr),
            ExitStatus::Success
        );
        let help = String::from_utf8(stdout).unwrap();
        for command in [
            "summary",
            "node",
            "search",
            "graph",
            "cycles",
            "layers",
            "impact",
            "plan",
            "reconcile",
            "explain",
            "scaffold",
            "approve",
            "apply",
        ] {
            assert!(help.contains(command), "top-level help omitted {command}");
        }
        for retired in ["--robot-", "context", "hotspots", "rollup", "enrich"] {
            assert!(
                !help.contains(retired),
                "primary help exposed compatibility surface {retired}"
            );
        }
        assert!(stderr.is_empty());

        let mut stdout = Vec::new();
        assert_eq!(
            run_from(
                ["x", "intent", "--help"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let help = String::from_utf8(stdout).unwrap();
        for command in ["validate", "view", "import", "upsert", "mapping"] {
            assert!(help.contains(command), "intent help omitted {command}");
        }
        assert!(stderr.is_empty());
    }

    #[test]
    fn scaffold_writes_artifact_and_check_detects_staleness() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("go.mod"), "module example.com/app\n").unwrap();
        fs::write(
            root.path().join("main.go"),
            "package main\nfunc main() {}\n",
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "scaffold", "--repo", root.path().to_str().unwrap()],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert!(
            root.path()
                .join(".elements/elements.scaffold.jsonl")
                .is_file()
        );
        assert!(
            root.path()
                .join(".elements/elements.registry.jsonl")
                .is_file()
        );
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "scaffold",
                    "--repo",
                    root.path().to_str().unwrap(),
                    "--check"
                ],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        fs::write(
            root.path().join("main.go"),
            "package main\nfunc main() {}\nfunc Added() {}\n",
        )
        .unwrap();
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "scaffold",
                    "--repo",
                    root.path().to_str().unwrap(),
                    "--check"
                ],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Failure
        );
        assert!(String::from_utf8(stderr).unwrap().contains("stale"));
    }

    #[test]
    fn scaffold_check_warn_refresh_and_off_keep_machine_output_clean() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".git")).unwrap();
        fs::write(root.path().join("go.mod"), "module example.com/check\n").unwrap();
        fs::write(
            root.path().join("main.go"),
            "package main\nfunc main() {}\n",
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "scaffold", "--repo", root.path().to_str().unwrap()],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
        fs::write(
            root.path().join("main.go"),
            "package main\nfunc main() {}\nfunc New() {}\n",
        )
        .unwrap();

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "--robot-summary", "--scaffold-check=warn"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let warning_summary: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(warning_summary["scaffold_status"], "stale");
        assert!(String::from_utf8_lossy(&stderr).contains("warning"));

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "--robot-summary", "--scaffold-check=off"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "--robot-summary", "--scaffold-check=refresh"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        assert!(String::from_utf8_lossy(&stderr).contains("no longer available"));
        assert_eq!(
            arch_app::scaffold::freshness_status(
                Some(root.path()),
                &root.path().join(arch_app::DEFAULT_SCAFFOLD)
            ),
            "stale"
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "scaffold", "--repo", root.path().to_str().unwrap()],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert_eq!(
            arch_app::scaffold::freshness_status(
                Some(root.path()),
                &root.path().join(arch_app::DEFAULT_SCAFFOLD)
            ),
            "fresh"
        );
    }

    #[test]
    fn enrich_request_cli_supports_pending_compact_and_jsonl() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        fs::write(
            root.path().join("src/lib.rs"),
            "// library\npub fn run() {}\n",
        )
        .unwrap();
        fs::write(
            root.path().join(".elements/elements.scaffold.jsonl"),
            "{\"record_type\":\"element\",\"id\":\"file:lib\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/lib.rs\"}}\n",
        ).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "enrich",
                    "request",
                    "--pending",
                    "--compact",
                    "--format",
                    "jsonl"
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        let value: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["scaffold_record"]["id"], "file:lib");
        assert_eq!(value["coverage_status"], "missing");
        assert_eq!(value["source_mode"], "none");
        assert_eq!(value["provenance"]["coverage_mode"], "direct_annotation");
        assert_eq!(value["instructions"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn enrich_import_and_patch_upsert_keep_stdout_disciplined() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(root.path().join(".elements/elements.scaffold.jsonl"), "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n").unwrap();
        fs::write(
            root.path().join("input.jsonl"),
            "{\"id\":\"a\",\"summary\":\"original\",\"tags\":[\"keep\"]}\n",
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "enrich",
                    "import",
                    "--input",
                    "input.jsonl",
                    "--strict"
                ],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert!(stdout.is_empty());
        let summary: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(summary["created"], 1);

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "enrich",
                    "upsert",
                    "--id",
                    "a",
                    "--layer",
                    "domain",
                    "--tags",
                    "new,keep",
                    "--dry-run"
                ],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let preview: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(preview["summary"], "original");
        assert_eq!(preview["tags"], serde_json::json!(["keep", "new"]));
        assert_eq!(preview["ai"]["architectural_layer"], "domain");
        assert!(
            !fs::read_to_string(root.path().join(".elements/elements.annotations.jsonl"))
                .unwrap()
                .contains("domain")
        );
        let summary: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(summary["dry_run"], true);
    }

    #[test]
    fn enrichment_views_match_robot_progress_and_shared_policy() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(root.path().join(".elements/elements.scaffold.jsonl"), concat!("{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n", "{\"record_type\":\"element\",\"id\":\"b\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"b.rs\"}}\n", "{\"record_type\":\"dependency\",\"id\":\"d\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"import\"}\n")).unwrap();
        fs::write(root.path().join(".elements/elements.annotations.jsonl"), "{\"id\":\"b\",\"summary\":\"done\",\"ai\":{\"architectural_layer\":\"domain\",\"confidence\":0.9}}\n").unwrap();
        fs::write(root.path().join(".elements/elements.intent.jsonl"), "{\"schema_version\":\"1.0\",\"record_type\":\"relationship_rule\",\"id\":\"deny\",\"provenance\":\"declared\",\"disposition\":\"forbidden\",\"sources\":{\"element_ids\":[\"a\"]},\"targets\":{\"element_ids\":[\"b\"]},\"relationship_kinds\":[\"import\"],\"enforcement\":\"error\"}\n").unwrap();
        let mut compact_progress = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "--robot-progress"],
                root.path(),
                &mut compact_progress,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let compact_progress: serde_json::Value =
            serde_json::from_slice(&compact_progress).unwrap();
        let mut rich = Vec::new();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "enrich", "progress"],
                root.path(),
                &mut rich,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let rich: serde_json::Value = serde_json::from_slice(&rich).unwrap();
        assert_eq!(compact_progress["total"], rich["coverage"]["total"]);
        assert_eq!(compact_progress["complete"], rich["coverage"]["complete"]);
        assert_eq!(rich["actionable"].as_array().unwrap().len(), 1);
        let mut policy = Vec::new();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "enrich", "policy", "--compact"],
                root.path(),
                &mut policy,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert!(!String::from_utf8_lossy(&policy).contains("\n  "));
        let policy: serde_json::Value = serde_json::from_slice(&policy).unwrap();
        assert_eq!(policy["summary"]["errors"], 1);
        assert_eq!(policy["violations"][0]["intent_id"], "deny");
        let mut reconciliation = Vec::new();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "enrich", "reconciliation", "--compact"],
                root.path(),
                &mut reconciliation,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&reconciliation).unwrap()["status"],
            "evaluated"
        );
        let mut freshness = Vec::new();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "enrich", "freshness"],
                root.path(),
                &mut freshness,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let freshness: serde_json::Value = serde_json::from_slice(&freshness).unwrap();
        assert_eq!(freshness["artifacts"][0]["kind"], "scaffold");
        assert_eq!(freshness["artifacts"][1]["kind"], "intent");
        assert!(
            freshness["artifacts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["reasons"].is_array() && item["refresh_actions"].is_array())
        );
    }

    #[test]
    fn enrichment_pending_and_audit_use_shared_coverage() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(".elements/elements.scaffold.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"b\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"b.rs\"}}\n"
            ),
        )
        .unwrap();
        fs::write(
            root.path().join(".elements/elements.annotations.jsonl"),
            "{\"id\":\"b\",\"summary\":\"done\",\"ai\":{\"architectural_layer\":\"domain\",\"confidence\":0.9}}\n",
        )
        .unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "enrich", "pending", "--summary"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let pending: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            (pending["total"].as_u64(), pending["complete"].as_u64()),
            (Some(2), Some(1))
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "enrich",
                    "audit",
                    "--scaffold",
                    ".elements/elements.scaffold.jsonl"
                ],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let audit: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(audit[0]["total"], pending["total"]);
        assert_eq!(audit[0]["complete"], pending["complete"]);
        assert_eq!(audit[0]["status"], "incomplete");
        assert!(stderr.is_empty());
    }
}
