use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use arch_app::review_packet::{
    ReviewPacketApplyInput, ReviewPacketDecisionInput, ReviewPacketProposal, ReviewPacketSelector,
    ReviewPacketService,
};
use arch_app::robot_graph::{
    GraphFilter, GraphResponse, cycles_response, graph_response, indexed_graph_response,
};
use arch_app::robot_impact::{ChangeMode, ChangeSource, GitChangeSource, ImpactService};
use arch_app::robot_layers::{LayersOptions, layers as layers_response};
use arch_app::robot_read::{RobotFilter, filtered_ids, indexed_search, node, search, summary};
use arch_app::robot_reconcile::IntentEvaluationOptions;
use arch_app::{DatasetContext, ExitStatus, LazyDatasetContext, MachineError};
use arch_schema::ElementKind;
use chrono::{SecondsFormat, Utc};
use clap::{ArgGroup, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use elements_app as arch_app;
use elements_schema as arch_schema;
use elements_session_protocol as arch_protocol;
use elements_session_server as arch_session_server;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Parser)]
#[command(name = "elr scaffold")]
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
    name = "elr merge",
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum EnrichKindCli {
    Codebase,
    Directory,
    Package,
    File,
    #[value(name = "crate_target")]
    CrateTarget,
    Module,
    Type,
    Interface,
    Class,
    Function,
    Const,
    Var,
    Method,
    Field,
}

impl From<EnrichKindCli> for ElementKind {
    fn from(value: EnrichKindCli) -> Self {
        match value {
            EnrichKindCli::Codebase => Self::Codebase,
            EnrichKindCli::Directory => Self::Directory,
            EnrichKindCli::Package => Self::Package,
            EnrichKindCli::File => Self::File,
            EnrichKindCli::CrateTarget => Self::CrateTarget,
            EnrichKindCli::Module => Self::Module,
            EnrichKindCli::Type => Self::Type,
            EnrichKindCli::Interface => Self::Interface,
            EnrichKindCli::Class => Self::Class,
            EnrichKindCli::Function => Self::Function,
            EnrichKindCli::Const => Self::Const,
            EnrichKindCli::Var => Self::Var,
            EnrichKindCli::Method => Self::Method,
            EnrichKindCli::Field => Self::Field,
        }
    }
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

#[derive(Clone, Debug, Args)]
struct EnrichRequestCli {
    /// Structural scaffold whose Element IDs will be enriched.
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    /// Annotation sidecar; defaults to the sidecar adjacent to the scaffold.
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    /// Repository root used for safe source capture.
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Select only annotations whose direct enrichment is incomplete.
    #[arg(long)]
    pending: bool,
    /// Select missing or partial annotations; omitted means all unless --pending.
    #[arg(long, value_enum)]
    status: Option<CoverageCli>,
    /// Element population considered for enrichment.
    #[arg(long, value_enum, default_value_t)]
    scope: EnrichScopeCli,
    /// Exact Element ID or repository-relative path; repeat to select several.
    #[arg(long = "id")]
    ids: Vec<String>,
    /// Select Elements whose repository-relative paths start with this prefix.
    #[arg(long, default_value = "")]
    path_prefix: String,
    /// Select Elements with this exact language.
    #[arg(long, default_value = "")]
    language: String,
    /// Select one exact CCSM Element kind.
    #[arg(long, value_enum)]
    kind: Option<EnrichKindCli>,
    /// Maximum number of request bundles to emit.
    #[arg(long)]
    limit: Option<usize>,
    /// Omit bulky scaffold fields and, unless explicit, source text.
    #[arg(long)]
    compact: bool,
    /// Source context per bundle; defaults to full, or none with implicit --compact.
    #[arg(long, value_enum)]
    source: Option<SourceModeCli>,
    /// Maximum source lines in excerpt mode.
    #[arg(long, default_value_t = 80)]
    excerpt_lines: usize,
    /// Maximum forward dependency IDs per bundle.
    #[arg(long)]
    max_deps: Option<usize>,
    /// Maximum reverse dependency IDs per bundle.
    #[arg(long)]
    max_reverse_deps: Option<usize>,
    /// Approximate total request-context token budget.
    #[arg(long)]
    token_budget: Option<usize>,
    /// Serialize the result as one JSON array or one JSON object per line.
    #[arg(long, value_enum, default_value_t)]
    format: RequestFormat,
}

#[derive(Clone, Debug, Args)]
struct EnrichImportCli {
    /// Structural scaffold whose IDs validate strict annotation imports.
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    /// Annotation sidecar to update; defaults adjacent to the scaffold.
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    /// JSON object, JSON array, or JSONL input; omit to read stdin.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Read annotation input from stdin.
    #[arg(long)]
    stdin: bool,
    /// Reject annotation IDs absent from the selected scaffold.
    #[arg(long)]
    strict: bool,
    /// Validate and report the batch without writing the sidecar.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct EnrichUpsertCli {
    /// Structural scaffold whose IDs validate strict annotation updates.
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    /// Annotation sidecar to update; defaults adjacent to the scaffold.
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    /// One complete annotation JSON object; when present, field setters are ignored.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Read one complete annotation from stdin; when present, field setters are ignored.
    #[arg(long)]
    stdin: bool,
    /// Canonical Element ID or exact resolvable repository-relative path.
    #[arg(long)]
    id: Option<String>,
    /// Replace the direct semantic summary.
    #[arg(long)]
    summary: Option<String>,
    /// Replace the direct architectural layer.
    #[arg(long)]
    layer: Option<String>,
    /// Replace AI confidence with a value from 0 through 1.
    #[arg(long)]
    confidence: Option<f64>,
    /// Replace direct enrichment notes.
    #[arg(long)]
    notes: Option<String>,
    /// Replace tags with a comma-delimited list.
    #[arg(long, value_delimiter = ',')]
    tags: Option<Vec<String>>,
    /// Replace owners with a comma-delimited list.
    #[arg(long, value_delimiter = ',')]
    owners: Option<Vec<String>>,
    /// Replace responsibilities with a comma-delimited list.
    #[arg(long, value_delimiter = ',')]
    responsibilities: Option<Vec<String>>,
    /// Clear the direct summary.
    #[arg(long)]
    clear_summary: bool,
    /// Clear the direct architectural layer.
    #[arg(long)]
    clear_layer: bool,
    /// Clear direct AI confidence.
    #[arg(long)]
    clear_confidence: bool,
    /// Clear direct enrichment notes.
    #[arg(long)]
    clear_notes: bool,
    /// Clear all direct tags.
    #[arg(long)]
    clear_tags: bool,
    /// Clear all direct owners.
    #[arg(long)]
    clear_owners: bool,
    /// Clear all direct responsibilities.
    #[arg(long)]
    clear_responsibilities: bool,
    /// Reject an annotation ID absent from the selected scaffold.
    #[arg(long)]
    strict: bool,
    /// Print the prospective annotation without writing the sidecar.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Args)]
struct EnrichDatasetCli {
    /// Structural scaffold paired with the annotation sidecar.
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    /// Annotation sidecar; defaults adjacent to the scaffold.
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
struct EnrichApplicabilityCli {
    /// Exact applicability repository.
    #[arg(long, default_value = "")]
    repository: String,
    /// Exact applicability branch.
    #[arg(long, default_value = "")]
    branch: String,
    /// Exact applicability profile.
    #[arg(long, default_value = "")]
    profile: String,
    /// Exact applicability environment.
    #[arg(long, default_value = "")]
    environment: String,
    /// Changed Element ID used for incremental evaluation; repeat as needed.
    #[arg(long = "changed-id")]
    changed_ids: Vec<String>,
}

#[derive(Clone, Debug, Args)]
struct EnrichProgressCli {
    #[command(flatten)]
    dataset: EnrichDatasetCli,
    /// Element population used by progress.
    #[arg(long, value_enum, default_value_t)]
    scope: EnrichScopeCli,
    /// Direct-annotation coverage selected by progress; omitted means pending.
    #[arg(long, value_enum)]
    status: Option<CoverageCli>,
    /// Maximum number of progress entries.
    #[arg(long)]
    limit: Option<usize>,
    /// Emit JSON without presentation whitespace.
    #[arg(long)]
    compact: bool,
}

#[derive(Clone, Debug, Args)]
struct EnrichReconciliationCli {
    #[command(flatten)]
    dataset: EnrichDatasetCli,
    #[command(flatten)]
    applicability: EnrichApplicabilityCli,
    /// Emit JSON without presentation whitespace.
    #[arg(long)]
    compact: bool,
}

#[derive(Clone, Debug, Args)]
struct EnrichFreshnessCli {
    #[command(flatten)]
    dataset: EnrichDatasetCli,
    #[command(flatten)]
    applicability: EnrichApplicabilityCli,
    /// Assessment JSONL consulted by freshness.
    #[arg(long)]
    assessments: Option<PathBuf>,
    /// Derived output inspected by freshness; repeat as needed.
    #[arg(long = "derived-output")]
    derived_outputs: Vec<PathBuf>,
    /// Emit JSON without presentation whitespace.
    #[arg(long)]
    compact: bool,
}

#[derive(Clone, Debug, Args)]
struct EnrichPendingCli {
    /// Structural scaffold paired with the annotation sidecar.
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    /// Annotation sidecar; defaults adjacent to the scaffold.
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
    /// Element population considered for enrichment.
    #[arg(long, value_enum, default_value_t)]
    scope: EnrichScopeCli,
    /// Select missing or partial direct annotations; omitted means pending.
    #[arg(long, value_enum)]
    status: Option<CoverageCli>,
    /// Exact Element ID or repository-relative path; repeat to select several.
    #[arg(long = "id")]
    ids: Vec<String>,
    /// Select Elements whose repository-relative paths start with this prefix.
    #[arg(long, default_value = "")]
    path_prefix: String,
    /// Select Elements with this exact language.
    #[arg(long, default_value = "")]
    language: String,
    /// Select one exact CCSM Element kind.
    #[arg(long, value_enum)]
    kind: Option<EnrichKindCli>,
    /// Maximum number of pending entries to emit.
    #[arg(long)]
    limit: Option<usize>,
    /// Emit only aggregate direct-enrichment coverage.
    #[arg(long)]
    summary: bool,
    /// Emit one pending entry per JSON line instead of a JSON document.
    #[arg(long)]
    jsonl: bool,
}

#[derive(Clone, Debug, Args)]
struct EnrichAuditCli {
    /// Audit one scaffold; omit to discover every repository scaffold.
    #[arg(long)]
    scaffold: Option<PathBuf>,
    /// Annotation sidecar override, valid only for a single scaffold audit.
    #[arg(long = "file")]
    annotations: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
#[command(
    after_help = "Enrichment is direct semantic evidence about observed Elements. It never creates or accepts planned architecture. Read commands write JSON to stdout; import and applied upsert write their mutation summary to stderr."
)]
struct EnrichCli {
    #[command(subcommand)]
    command: EnrichCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum EnrichCommand {
    /// Build bounded context bundles for authoring annotations.
    Request(EnrichRequestCli),
    /// List Elements with missing or partial direct enrichment.
    Pending(EnrichPendingCli),
    /// Audit enrichment coverage for one scaffold or a discovered repository.
    Audit(EnrichAuditCli),
    /// Validate and atomically import annotation records.
    Import(EnrichImportCli),
    /// Insert or patch one annotation record.
    Upsert(EnrichUpsertCli),
    /// Report direct enrichment coverage and prioritized pending entries.
    Progress(EnrichProgressCli),
    /// Reconcile observed Elements with applicable intent using enrichment context.
    Reconciliation(EnrichReconciliationCli),
    /// Assess structural, annotation, assessment, and derived-output freshness.
    Freshness(EnrichFreshnessCli),
}

const DEFAULT_INTENT: &str = ".elements/elements.intent.jsonl";

#[derive(Clone, Debug, Parser)]
#[command(name = "elr change inspect")]
struct ChangeInspectCli {
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER)]
    file: PathBuf,
    #[arg(long)]
    id: Option<String>,
    #[arg(long = "element-id")]
    element_id: Option<String>,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr change mutation")]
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
#[command(name = "elr change resolve")]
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
#[command(name = "elr intent migration-v6-audit")]
struct MigrationV6AuditCli {
    #[command(flatten)]
    inputs: MigrationV6InputsCli,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr intent migration-v6-apply")]
struct MigrationV6ApplyCli {
    #[command(flatten)]
    inputs: MigrationV6InputsCli,
    #[arg(long = "reviewed-audit")]
    reviewed_audit: PathBuf,
    #[arg(long = "audit-witness")]
    audit_witness: String,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr intent resolve")]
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
#[command(name = "elr intent view")]
struct IntentViewCli {
    #[arg(long, default_value = DEFAULT_INTENT)]
    file: PathBuf,
    #[arg(long = "id")]
    ids: Vec<String>,
    #[arg(long = "record-type")]
    record_types: Vec<String>,
    #[arg(long)]
    limit: Option<usize>,
    /// Select the Specification 8 working-intent view instead of legacy records.
    #[arg(long)]
    working_intent: bool,
    /// Typed Specification 8 view selector; valid with --working-intent.
    #[arg(
        long,
        value_name = "PATH",
        requires = "working_intent",
        conflicts_with = "stdin"
    )]
    input: Option<PathBuf>,
    /// Read a typed Specification 8 view selector from stdin.
    #[arg(long, requires = "working_intent", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr intent mapping")]
struct IntentMappingCli {
    #[arg(long, default_value = arch_app::DEFAULT_SCAFFOLD)]
    scaffold: PathBuf,
    #[arg(long)]
    id: String,
    #[arg(long, default_value = "observed")]
    mapping_id: String,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr intent promotion")]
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
#[command(name = "elr intent promote")]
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
#[command(name = "elr intent migrate-v4")]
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
#[command(name = "elr intent migration-check")]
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
#[command(name = "elr intent migration-audit-v5")]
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum CapabilityDetailCli {
    #[default]
    Concise,
    Targeted,
    Expert,
}

impl From<CapabilityDetailCli> for arch_app::operation_registry::CapabilityDetailMode {
    fn from(value: CapabilityDetailCli) -> Self {
        match value {
            CapabilityDetailCli::Concise => Self::Concise,
            CapabilityDetailCli::Targeted => Self::Targeted,
            CapabilityDetailCli::Expert => Self::Expert,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum PrimaryExplainDetailCli {
    Concise,
    #[default]
    Expert,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct KindSet(Vec<String>);

impl std::str::FromStr for KindSet {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const ALLOWED: &[&str] = &[
            "directory",
            "file",
            "package",
            "symbol",
            "module",
            "crate_target",
        ];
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
    name = "elr",
    version,
    about = "Inspect and govern canonical repository architecture",
    subcommand_required = true,
    arg_required_else_help = true
)]
struct PrimaryCli {
    #[command(subcommand)]
    command: PrimaryCommand,
}

#[derive(Clone, Debug, Args)]
struct PrimaryInitCli {
    /// Repository root where canonical `.elements` storage will be created.
    #[arg(long, default_value = ".", value_name = "PATH")]
    repo: PathBuf,
    /// Explicit stable logical Elements project identity; defaults to the target folder name.
    #[arg(long, value_name = "ID", conflicts_with = "generate_project_id")]
    project_id: Option<String>,
    /// Explicitly opt in to minting and reporting a new opaque project identity.
    #[arg(long, conflicts_with = "project_id")]
    generate_project_id: bool,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryCommand {
    /// Safely bootstrap canonical Elements storage and a local runtime ignore policy.
    Init(PrimaryInitCli),
    /// Discover the registry-derived Elements operation and contract surface.
    ///
    /// Request bodies use a 4 MiB default, intent-set transaction plans use an
    /// 8 MiB exception, and the outer viewer-session frame is limited to 16 MiB.
    Capabilities(PrimaryCapabilitiesCli),
    /// Migrate supported JSONL authorities into chunked snapshots and export them.
    Snapshot(PrimarySnapshotCli),
    /// Audit canonical Elements authorities without changing repository state.
    Doctor(PrimaryDoctorCli),
    /// Author, inspect, and validate semantic annotations for observed Elements.
    Enrich(EnrichCli),
    /// Inspect, derive, export, pin, and optionally accept Specification 8 working intent.
    Intent(PrimaryIntentCli),
    /// Summarize structure, dependency components, and statically declared packaging entry points.
    Summary(PrimaryReadCli),
    /// Resolve one exact Element ID or repository-relative path.
    Node(PrimaryExactCli),
    /// Find bounded literal matches without selecting a candidate.
    Search(PrimarySearchCli),
    /// Show the immediate structural neighborhood of one exact Element.
    Graph(PrimaryExactCli),
    /// Find direct type-use relationships for one exact Element.
    TypeUses(PrimaryTypeUsesCli),
    /// List structural dependency cycles.
    Cycles(PrimaryReadCli),
    /// Summarize architectural layers.
    Layers(PrimaryReadCli),
    /// Analyze structural impact from repository changes.
    Impact(PrimaryImpactCli),
    /// Evaluate current source through retained identity without writing a scaffold.
    Current(PrimaryCurrentCli),
    /// List and inspect retained architecture assertions.
    #[command(hide = true)]
    Assertion(PrimaryAssertionCli),
    /// List native relationship-type definitions.
    #[command(hide = true)]
    Relationship(PrimaryRelationshipCli),
    /// Resolve native Specification 8 working intent against current observations.
    ///
    /// The supported native commands are read-only `resolve` and `resolve-batch`.
    /// Author intent with `intent validate`, `intent import`, or `intent upsert`;
    /// retained planned-correspondence authoring routes are compatibility-only.
    Correspondence(PrimaryCorrespondenceCli),
    /// Propose, inspect, decide, and apply retained architecture review packets.
    ReviewPacket(PrimaryReviewPacketCli),
    /// Preview and retain one exact digest-addressable architecture mutation.
    Plan(PrimaryPlanCli),
    /// Preview and retain one bounded atomic proposed-assertion acceptance batch.
    BatchPlan(PrimaryPlanCli),
    /// Reconcile observed structure with accepted architecture intent.
    ///
    /// Bare reconcile is read-only. --explainable and --bundle each create only
    /// an ephemeral evidence write. --retain explicitly appends canonical repository history.
    Reconcile(PrimaryReconcileCli),
    /// Explain one exact reconciliation revision.
    ///
    /// The default authority is canonical retained checkpoint history. --from
    /// selects one isolated ephemeral bundle; authorities are never merged.
    #[command(hide = true)]
    Explain(PrimaryExplainCli),
    /// Preview a bounded atomic proposed-intent addition.
    ///
    /// Planning is write-free and is not authorization. This workflow has no
    /// Elements approval record; obtain required external authorization before apply.
    #[command(hide = true)]
    IntentAdditionPlan(PrimaryPlanCli),
    /// Apply one exact atomic proposed-intent addition plan.
    ///
    /// Applies only the exact digest-bound plan. Assertions remain proposed;
    /// lifecycle acceptance is a separate decision.
    #[command(hide = true)]
    IntentAdditionApply(PrimaryAtomicApplyCli),
    /// Preview a bounded atomic intent withdrawal and correspondence clearing.
    ///
    /// Planning is write-free and is not authorization. This workflow has no
    /// Elements approval record; obtain required external authorization before apply.
    #[command(hide = true)]
    IntentWithdrawalPlan(PrimaryWithdrawalPlanCli),
    /// Apply one exact atomic intent withdrawal plan.
    ///
    /// Applies only the exact digest-bound plan, including mandatory derived
    /// clearing of selected primary correspondences.
    #[command(hide = true)]
    IntentWithdrawalApply(PrimaryAtomicApplyCli),
    /// Preview adding a semantic root to a rootless intent set.
    #[command(hide = true)]
    IntentSetAddRootPlan(PrimaryAtomicApplyCli),
    /// Preview replacing the complete active rooted intent set.
    #[command(hide = true)]
    IntentSetReplacePlan(PrimaryAtomicApplyCli),
    /// Derive and package a complete as-built baseline for reviewed atomic bootstrap.
    #[command(hide = true)]
    AsBuiltBootstrapPlan(PrimaryAtomicApplyCli),
    /// Project accepted as-built basis provenance against current observations.
    #[command(hide = true)]
    AsBuiltProjection(PrimaryReadCli),
    /// Retain an exact intent-set transaction plan for review.
    #[command(hide = true)]
    IntentSetTransactionPlan(PrimaryAtomicApplyCli),
    /// Record an attributable decision for a retained intent-set transaction.
    #[command(hide = true)]
    IntentSetTransactionApprove(PrimaryAtomicApplyCli),
    /// Apply an accepted retained intent-set transaction atomically.
    #[command(hide = true)]
    IntentSetTransactionApply(PrimaryAtomicApplyCli),
    /// Discover retained reconciliation checkpoint history.
    #[command(hide = true)]
    Checkpoint(PrimaryCheckpointCli),
    /// Extract deterministic architecture facts from a repository.
    Scaffold(ScaffoldCli),
    /// Approve an exact, digest-bound architecture mutation proposal.
    Approve(PrimaryApproveCli),
    /// Decide one exact retained atomic acceptance batch.
    BatchApprove(PrimaryApproveCli),
    /// Apply an exact, previously approved architecture mutation proposal.
    Apply(PrimaryApplyCli),
    /// Atomically apply one exact accepted batch.
    BatchApply(PrimaryApplyCli),
    /// Compose complete bounded architecture mutation plans into one changeset.
    ChangesetPlan(PrimaryPlanCli),
    /// Apply one exact digest-bound architecture changeset.
    ChangesetApply(PrimaryAtomicApplyCli),
}

#[derive(Clone, Debug, Args)]
struct PrimaryTypeUsesCli {
    /// Exact Element ID to inspect.
    #[arg(value_name = "ID")]
    id: String,
    /// Repository root to query. By default, discover the scaffold from the current directory.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,
    /// Maximum number of type-use records to return (1–1000).
    #[arg(long, default_value_t = elements_core::type_uses::DEFAULT_LIMIT, value_parser = parse_primary_type_uses_limit)]
    limit: usize,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCapabilitiesCli {
    /// Repository context. Static registry data remains byte-identical across repositories.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Progressive detail mode advertised by the bounded discovery response.
    #[arg(long, value_enum, default_value_t)]
    detail: CapabilityDetailCli,
    /// Exact canonical operation to inspect; aliases are not accepted.
    #[arg(long, value_name = "OPERATION")]
    operation: Option<String>,
    /// Exact registry-derived recipe to inspect.
    #[arg(long, value_name = "RECIPE")]
    recipe: Option<String>,
    /// Compatibility-only provider contract version; omit for the primary registry document.
    #[arg(long, hide = true)]
    contract_version: Option<String>,
    #[arg(long, default_value = arch_app::change_ledger::DEFAULT_CHANGE_LEDGER, hide = true)]
    change_ledger: PathBuf,
    #[arg(
        long = "project-metadata",
        default_value = arch_app::change_provider::DEFAULT_PROJECT_METADATA,
        hide = true
    )]
    project_metadata: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimarySnapshotCli {
    #[command(subcommand)]
    command: PrimarySnapshotCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimarySnapshotCommand {
    /// Show supported migration input/output versions and authority formats.
    Capabilities,
    /// Stream a JSONL source into a repository-authorized bulk artifact.
    BulkUpload(PrimarySnapshotBulkUploadCli),
    /// Preview a migration, or apply it with --apply after the source is checked again.
    Migrate(PrimarySnapshotMigrateCli),
    /// Export the currently selected snapshot as canonical JSONL.
    Export(PrimarySnapshotExportCli),
}

#[derive(Clone, Debug, Args)]
struct PrimarySnapshotBulkUploadCli {
    /// Source JSONL path. The file is streamed and never read into one buffer.
    #[arg(long, value_name = "PATH")]
    source: PathBuf,
    #[arg(long, value_name = "ID")]
    upload_id: String,
    #[arg(long, value_name = "ID")]
    artifact_id: String,
    #[arg(long, value_name = "ID")]
    scope_id: String,
    #[arg(long, value_name = "ID")]
    manifest_id: String,
    #[arg(long, value_name = "WITNESS")]
    expected_content_witness: Option<String>,
    #[arg(
        long,
        default_value = arch_app::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE
    )]
    store: PathBuf,
    #[arg(long, default_value_t = 268435456u64)]
    max_artifact_bytes: u64,
    #[arg(long, default_value_t = 8388608u64)]
    max_chunk_bytes: u64,
    #[arg(long, default_value_t = 1048576u64)]
    max_line_bytes: u64,
    #[arg(long, default_value_t = 4096u64)]
    max_chunks: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum SnapshotMigrationFormatCli {
    Intent,
    V8Intent,
    Scaffold,
    Observation,
}

impl From<SnapshotMigrationFormatCli> for arch_schema::SnapshotMigrationSourceFormat {
    fn from(value: SnapshotMigrationFormatCli) -> Self {
        match value {
            SnapshotMigrationFormatCli::Intent => Self::IntentJsonl,
            SnapshotMigrationFormatCli::V8Intent => Self::V8IntentJsonl,
            SnapshotMigrationFormatCli::Scaffold => Self::ScaffoldJsonl,
            SnapshotMigrationFormatCli::Observation => Self::ObservationJsonl,
        }
    }
}

#[derive(Clone, Debug, Args)]
struct PrimarySnapshotMigrateCli {
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present = "bulk_handle",
        conflicts_with = "bulk_handle"
    )]
    source: Option<PathBuf>,
    /// Path to a serialized repository-authorized bulk artifact handle.
    #[arg(
        long = "bulk-handle",
        value_name = "PATH",
        required_unless_present = "source",
        conflicts_with = "source"
    )]
    bulk_handle: Option<PathBuf>,
    #[arg(long, value_enum)]
    format: SnapshotMigrationFormatCli,
    #[arg(long = "project-id")]
    project_id: String,
    #[arg(
        long,
        default_value = arch_app::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE
    )]
    store: PathBuf,
    #[arg(long)]
    apply: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimarySnapshotExportCli {
    #[arg(long, value_enum)]
    format: SnapshotMigrationFormatCli,
    #[arg(
        long,
        default_value = arch_app::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE
    )]
    store: PathBuf,
    /// Output path, or `-` for stdout.
    #[arg(long, default_value = "-")]
    out: PathBuf,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum DoctorFormatCli {
    #[default]
    Json,
    Human,
}

#[derive(Clone, Debug, Args)]
struct PrimaryDoctorCli {
    /// Repository root to audit.
    #[arg(long, default_value = ".", global = true)]
    repo: PathBuf,
    /// Maximum findings returned in one bounded response.
    #[arg(long, alias = "limit", default_value_t = arch_app::doctor::DEFAULT_MAX_FINDINGS)]
    max_findings: usize,
    /// Finding offset used to continue a bounded report.
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Run bounded cross-operation architecture consistency checks.
    #[arg(long)]
    deep: bool,
    /// Output rendering; JSON is the machine-readable default.
    #[arg(long, value_enum, default_value_t)]
    format: DoctorFormatCli,
    /// Render a concise human report instead of JSON.
    #[arg(long)]
    human: bool,
    #[command(subcommand)]
    command: Option<PrimaryDoctorCommandCli>,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryDoctorCommandCli {
    /// Plan or explicitly apply a registered repair for one diagnosed finding.
    Repair(PrimaryDoctorRepairCli),
}

#[derive(Clone, Debug, Args)]
struct PrimaryDoctorRepairCli {
    /// Registered fixer identity advertised by capabilities.
    #[arg(long, default_value = arch_app::doctor_repair::TERMINAL_REOPEN_FIXER_ID)]
    fixer: String,
    /// Exact deterministic finding identity from a prior doctor report.
    #[arg(long, conflicts_with = "assertion_id")]
    finding_id: Option<String>,
    /// Stable assertion selector; refuses when more than one finding matches.
    #[arg(long, conflicts_with = "finding_id")]
    assertion_id: Option<String>,
    /// Apply the exact witnessed plan; omission is a read-only dry-run.
    #[arg(long)]
    apply: bool,
    /// Exact plan witness returned by dry-run.
    #[arg(long, requires = "apply")]
    plan_witness: Option<String>,
    /// Actor authorizing an explicit repair apply.
    #[arg(long, requires = "apply")]
    actor: Option<String>,
    /// Human rationale retained in immutable repair metadata.
    #[arg(long, requires = "apply")]
    reason: Option<String>,
    /// Canonical whole-second UTC application time.
    #[arg(long, requires = "apply")]
    applied_at: Option<String>,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketCli {
    #[command(subcommand)]
    command: PrimaryReviewPacketCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryReviewPacketCommand {
    /// Retain one exact packet proposal and return its concise projection.
    Propose(PrimaryReviewPacketProposalCli),
    /// Return one concise packet projection.
    Show(PrimaryReviewPacketShowCli),
    /// Expand one explicitly selected packet evidence detail.
    Explain(PrimaryReviewPacketExplainCli),
    /// Report exact packet member impact.
    Impact(PrimaryReviewPacketSelectorCli),
    /// Compare two exact revisions from one packet lineage.
    Diff(PrimaryReviewPacketDiffCli),
    /// Retain a substantive replacement revision.
    Revise(PrimaryReviewPacketReviseCli),
    /// Record a rejected packet decision.
    Reject(PrimaryReviewPacketDecisionCli),
    /// Record a deferred packet decision.
    Defer(PrimaryReviewPacketDecisionCli),
    /// Record an accepted packet decision.
    Accept(PrimaryReviewPacketDecisionCli),
    /// Materialize one exact accepted packet.
    Apply(PrimaryReviewPacketApplyCli),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ReviewPacketRoleCli {
    Proposer,
    Reviewer,
    Executor,
}

impl From<ReviewPacketRoleCli> for arch_schema::ReviewPacketProjectionRole {
    fn from(value: ReviewPacketRoleCli) -> Self {
        match value {
            ReviewPacketRoleCli::Proposer => Self::Proposer,
            ReviewPacketRoleCli::Reviewer => Self::Reviewer,
            ReviewPacketRoleCli::Executor => Self::Executor,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ReviewPacketPrincipalKindCli {
    Human,
    Agent,
    Service,
}

impl From<ReviewPacketPrincipalKindCli> for arch_schema::ReviewPacketPrincipalKind {
    fn from(value: ReviewPacketPrincipalKindCli) -> Self {
        match value {
            ReviewPacketPrincipalKindCli::Human => Self::Human,
            ReviewPacketPrincipalKindCli::Agent => Self::Agent,
            ReviewPacketPrincipalKindCli::Service => Self::Service,
        }
    }
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketSelectorCli {
    packet_handle: String,
    #[arg(long)]
    revision_handle: Option<String>,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketProposalCli {
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, value_enum, default_value_t = ReviewPacketRoleCli::Reviewer)]
    role: ReviewPacketRoleCli,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketShowCli {
    #[command(flatten)]
    selector: PrimaryReviewPacketSelectorCli,
    #[arg(long, value_enum, default_value_t = ReviewPacketRoleCli::Reviewer)]
    role: ReviewPacketRoleCli,
    #[arg(long)]
    current_source_content_witness: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ReviewPacketDetailCli {
    Expert,
    Membership,
    Member,
    Lineage,
    Attribution,
    SourceWitness,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketExplainCli {
    #[command(flatten)]
    selector: PrimaryReviewPacketSelectorCli,
    #[arg(long, value_enum)]
    detail: ReviewPacketDetailCli,
    #[arg(long, requires = "detail")]
    assertion_id: Option<String>,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketDiffCli {
    packet_handle: String,
    #[arg(long)]
    from_revision_handle: String,
    #[arg(long)]
    to_revision_handle: String,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketReviseCli {
    #[command(flatten)]
    selector: PrimaryReviewPacketSelectorCli,
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, value_enum, default_value_t = ReviewPacketRoleCli::Reviewer)]
    role: ReviewPacketRoleCli,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketDecisionCli {
    #[command(flatten)]
    selector: PrimaryReviewPacketSelectorCli,
    #[arg(long)]
    actor: Option<String>,
    #[arg(long, value_enum, default_value_t = ReviewPacketPrincipalKindCli::Human)]
    actor_kind: ReviewPacketPrincipalKindCli,
    #[arg(long)]
    decided_at: Option<String>,
    #[arg(long)]
    current_source_content_witness: String,
    #[arg(long)]
    rationale: String,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReviewPacketApplyCli {
    #[command(flatten)]
    selector: PrimaryReviewPacketSelectorCli,
    #[arg(long)]
    actor: Option<String>,
    #[arg(long, value_enum, default_value_t = ReviewPacketPrincipalKindCli::Agent)]
    actor_kind: ReviewPacketPrincipalKindCli,
    #[arg(long)]
    applied_at: Option<String>,
    #[arg(long)]
    current_source_content_witness: String,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCorrespondenceCli {
    #[command(subcommand)]
    command: PrimaryCorrespondenceCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryCorrespondenceCommand {
    /// [Compatibility/recovery] List bounded observed candidates for retained assertions.
    #[command(hide = true)]
    Candidates(PrimaryCorrespondenceCandidatesCli),
    /// [Compatibility/recovery] Propose intent placements from retained reviewed correspondences.
    #[command(hide = true)]
    ContainmentPlan(PrimaryContainmentPlanCli),
    /// [Compatibility/recovery] Build a validated v7 planned-correspondence revision.
    ///
    /// This route is excluded from native Specification 8 resolution.
    #[command(hide = true)]
    PlannedTemplate(Box<PrimaryPlannedCorrespondenceTemplateCli>),
    /// [Compatibility/recovery] Resolve one retained v7 planned correspondence without writing.
    #[command(hide = true)]
    ResolvePlanned(PrimaryCorrespondenceResolvePlannedCli),
    /// Resolve one current or pinned working-intent element without requiring acceptance.
    Resolve(PrimaryWorkingIntentRequestCli),
    /// Resolve the selected working-intent view in a bounded batch.
    ResolveBatch(PrimaryWorkingIntentRequestCli),
    /// [Compatibility/recovery] Resolve current retained v7 planned correspondences in a bounded batch.
    #[command(hide = true)]
    ResolvePlannedBatch(PrimaryCorrespondenceResolvePlannedBatchCli),
    /// [Compatibility/recovery] Build and optionally retain an exact append plan for a reviewed v7 revision.
    #[command(hide = true)]
    PlanPlanned(PrimaryPlannedCorrespondencePlanCli),
    /// [Compatibility/recovery] Record an attributable decision for a retained reviewed v7 revision plan.
    #[command(hide = true)]
    ApprovePlanned(PrimaryPlannedCorrespondenceApproveCli),
    /// [Compatibility/recovery] Apply an accepted retained reviewed v7 revision plan.
    #[command(hide = true)]
    ApplyPlanned(PrimaryPlannedCorrespondenceApplyCli),
    /// [Compatibility/recovery] Build and optionally retain an exact append plan from a correspondence record.
    #[command(hide = true)]
    Plan(PrimaryCorrespondencePlanCli),
    /// [Compatibility/recovery] Build and optionally retain a replacement plan anchored to an existing revision.
    #[command(hide = true)]
    Supersede(PrimaryCorrespondencePlanCli),
    /// [Compatibility/recovery] Record an accept, reject, or defer decision for a retained plan.
    #[command(hide = true)]
    Approve(PrimaryCorrespondenceApproveCli),
    /// [Compatibility/recovery] Apply an accepted retained correspondence plan with exact compare-and-set validation.
    #[command(hide = true)]
    Apply(PrimaryCorrespondenceApplyCli),
}

#[derive(Clone, Debug, Args)]
struct PrimaryIntentCli {
    #[command(subcommand)]
    command: PrimaryIntentCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryIntentCommand {
    /// Validate native Specification 8 working-intent records without writing.
    Validate(PrimaryIntentValidateCli),
    /// Construct the effective current or explicitly pinned intent view.
    View(PrimaryIntentViewCli),
    /// Export effective intents and their context for offline review.
    Export(PrimaryIntentExportCli),
    /// Preview or save working intent derived from current observations.
    Derive(PrimaryIntentDeriveCli),
    /// Pin the selected working-intent view without accepting it.
    Pin(PrimaryIntentMutationCli),
    /// Accept one exact previously pinned working-intent view.
    Accept(PrimaryIntentMutationCli),
    /// Atomically merge native Specification 8 records into working intent.
    Import(PrimaryIntentImportCli),
    /// Atomically insert or replace one native Specification 8 working-intent record.
    Upsert(PrimaryIntentUpsertCli),
}

#[derive(Clone, Debug, Args)]
struct PrimaryIntentValidateCli {
    /// Working-intent file to validate when --input and --stdin are omitted.
    #[arg(
        long,
        default_value = arch_app::working_intent::DEFAULT_WORKING_INTENT_STORE,
        conflicts_with_all = ["input", "stdin"]
    )]
    file: PathBuf,
    /// Read Specification 8 intent records from PATH (object, array, or JSONL).
    #[arg(long, value_name = "PATH", conflicts_with_all = ["file", "stdin"])]
    input: Option<PathBuf>,
    /// Read Specification 8 intent records from standard input.
    #[arg(long, conflicts_with_all = ["file", "input"])]
    stdin: bool,
}

#[derive(Clone, Debug, Args)]
#[command(group(
    ArgGroup::new("request_source")
        .required(true)
        .args(["input", "stdin"])
))]
struct PrimaryIntentImportCli {
    /// Read a versioned import request from PATH; bare object, array, or JSONL is also accepted.
    #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
    input: Option<PathBuf>,
    /// Read Specification 8 intent records from standard input.
    #[arg(long, conflicts_with = "input")]
    stdin: bool,
    /// Repository whose canonical .elements/elements.working-intent.jsonl is mutated.
    #[arg(long, default_value = ".", value_name = "PATH")]
    repo: PathBuf,
    /// Validate and return the complete prospective result without writing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Args)]
#[command(group(
    ArgGroup::new("request_source")
        .required(true)
        .args(["input", "stdin"])
))]
struct PrimaryIntentUpsertCli {
    /// Read exactly one elements.intent-element/8.0 object from PATH.
    #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
    input: Option<PathBuf>,
    /// Read exactly one elements.intent-element/8.0 object from standard input.
    #[arg(long, conflicts_with = "input")]
    stdin: bool,
    /// Repository whose canonical .elements/elements.working-intent.jsonl is mutated.
    #[arg(long, default_value = ".", value_name = "PATH")]
    repo: PathBuf,
    /// Validate and return the prospective snapshot witness without writing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimaryIntentViewCli {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long, value_name = "PATH")]
    input: Option<PathBuf>,
    #[arg(long, conflicts_with = "input")]
    stdin: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimaryIntentExportCli {
    /// Repository containing the working intent.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Review this intent and its context. Repeat to select more targets, or omit for all.
    #[arg(long = "id", value_name = "ID")]
    ids: Vec<String>,
    /// JSON working-intent view selector without pagination.
    #[arg(long, value_name = "PATH")]
    input: Option<PathBuf>,
    /// Read the view selector from standard input.
    #[arg(long, conflicts_with = "input")]
    stdin: bool,
    /// Create a new JSON file outside .elements (default stdout).
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum PrimaryIntentDeriveDetailCli {
    #[default]
    Summary,
    Full,
}

#[derive(Clone, Debug, Args)]
#[command(group(
    ArgGroup::new("request_source")
        .required(true)
        .args(["input", "stdin"])
))]
struct PrimaryIntentDeriveCli {
    /// Read one elements.as-built-working-derivation/1.0 request from PATH.
    #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
    input: Option<PathBuf>,
    /// Read one elements.as-built-working-derivation/1.0 request from standard input.
    #[arg(long, conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Publish the derived records into mutable working intent storage.
    #[arg(long)]
    save: bool,
    /// Response projection. Summary is compact; full includes selected elements.
    #[arg(long, value_enum, default_value_t)]
    detail: PrimaryIntentDeriveDetailCli,
    /// Maximum individual omission rows returned by the full projection.
    #[arg(long, default_value_t = 128, value_parser = parse_primary_limit)]
    omission_limit: usize,
}

#[derive(Clone, Debug, Args)]
struct PrimaryIntentMutationCli {
    #[arg(long, value_name = "PATH", required = true)]
    input: PathBuf,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryWorkingIntentRequestCli {
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Parser)]
#[command(
    name = "elr intent derive",
    bin_name = "elr intent derive",
    about = "Preview or save working intent derived from current observations",
    long_about = "Preview or save Specification 8 working intent from current observations.\n\nInput is exactly one JSON request with schema_version elements.as-built-working-derivation/1.0. Preview is read-only; --save publishes the exact derived records into mutable working-intent storage. The default summary projection is compact; use --detail full for selected records and bounded omission details.\n\nMinimal production-scope request:\n  {\"schema_version\":\"elements.as-built-working-derivation/1.0\",\"derivation_id\":\"derivation:current-source\",\"policy\":{\"policy_id\":\"policy:as-built\",\"policy_version\":\"policy:as-built:1\",\"source_scope\":{\"scope_id\":\"scope:production\",\"production_sources\":\"include\",\"tests\":\"exclude\",\"generated_code\":\"exclude\",\"third_party_code\":\"exclude\",\"unsupported_languages\":\"omit\"}},\"include_element_kinds\":[\"directory\",\"file\",\"package\"],\"max_elements\":512}\n\nCapability operation: architecture.intent.derive"
)]
struct PrimaryIntentDeriveCompatCli {
    #[command(flatten)]
    options: PrimaryIntentDeriveCli,
}

#[derive(Clone, Debug, Parser)]
struct PrimaryIntentMutationCompatCli {
    #[command(flatten)]
    options: PrimaryIntentMutationCli,
}

#[derive(Clone, Debug, Args)]
struct PrimaryContainmentPlanCli {
    /// Repository containing canonical intent, correspondence, and observation authorities.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Maximum candidate placements returned; omitted and blocked counts remain explicit.
    #[arg(long, default_value_t = 32, value_parser = parse_primary_limit)]
    limit: usize,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCorrespondenceResolvePlannedCli {
    /// JSON file containing one elements.planned-correspondence/1.0 record.
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCorrespondenceResolvePlannedBatchCli {
    /// Repository containing the retained v7 store and current observations.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Maximum exact resolution details returned; aggregate counts cover the full batch.
    #[arg(long, default_value_t = 32, value_parser = parse_primary_limit)]
    limit: usize,
    /// Opaque continuation emitted by the preceding batch page.
    #[arg(long)]
    continuation: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PrimaryPlannedTransitionKindCli {
    Move,
    Split,
    Merge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PrimaryPlannedLegacySourcePolicyCli {
    MustDisappear,
    MayCoexist,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PrimaryPlannedIdentityPolicyCli {
    Preserve,
    Recreate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PrimaryPlannedCardinalityCli {
    One,
    OneOrMore,
    ZeroOrOne,
    Any,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PrimaryPlannedLifecycleCli {
    Deferred,
    Withdrawn,
    Superseded,
}

#[derive(Clone, Debug, Args)]
struct PrimaryPlannedCorrespondenceTemplateCli {
    /// Stable planned-correspondence identity.
    #[arg(long)]
    planned_correspondence_id: String,
    /// Stable planned-assertion identity this correspondence explains.
    #[arg(long)]
    planned_assertion_id: String,
    /// Exact retained v6 assertion revision identity, when available.
    #[arg(long)]
    planned_assertion_revision_id: Option<String>,
    /// Exact content witness of --planned-assertion-revision-id.
    #[arg(long)]
    planned_assertion_witness: Option<String>,
    /// Project applicability identity.
    #[arg(long)]
    project_id: String,
    /// Repository used to discover the current assertion and pin it when accepted.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact normalized repository-relative target path.
    #[arg(long)]
    path: String,
    /// Target Element kind.
    #[arg(long, default_value = "file")]
    element_kind: String,
    /// Optional target language.
    #[arg(long)]
    language: Option<String>,
    /// Optional non-normative implementation guidance.
    #[arg(long)]
    advisory: Option<String>,
    /// Revision identity for the emitted v7 revision.
    #[arg(long)]
    revision_id: String,
    /// Positive contiguous revision number; the gate checks predecessor continuity.
    #[arg(long, default_value_t = 1)]
    revision: u64,
    /// Immediate predecessor revision identity for revisions after the first.
    #[arg(long)]
    previous_revision_id: Option<String>,
    /// Immediate predecessor content witness for revisions after the first.
    #[arg(long)]
    previous_content_witness: Option<String>,
    /// Optional structured move, split, or merge transition.
    #[arg(long, value_enum)]
    transition_kind: Option<PrimaryPlannedTransitionKindCli>,
    /// Stable transition group identity.
    #[arg(long)]
    group_id: Option<String>,
    /// Exact normalized primary source path for a move, split, or merge.
    #[arg(long)]
    source_path: Option<String>,
    /// Source Element kind; defaults to the target kind.
    #[arg(long)]
    source_kind: Option<String>,
    /// Source language; defaults to the target language.
    #[arg(long)]
    source_language: Option<String>,
    /// Additional normalized source path; repeat for merge inputs.
    #[arg(long = "additional-source-path")]
    additional_source_paths: Vec<String>,
    /// Whether legacy transition sources may remain after the target appears.
    #[arg(long, value_enum)]
    legacy_source_policy: Option<PrimaryPlannedLegacySourcePolicyCli>,
    /// Whether the transition must preserve or explicitly recreate observed identity.
    #[arg(long, value_enum)]
    identity_policy: Option<PrimaryPlannedIdentityPolicyCli>,
    /// Path pattern used to select multiple observed candidates; repeat for conjunctive patterns.
    #[arg(long = "selector-path-pattern")]
    selector_path_patterns: Vec<String>,
    /// Candidate cardinality for --selector-path-pattern.
    #[arg(long, value_enum)]
    selector_cardinality: Option<PrimaryPlannedCardinalityCli>,
    /// Explicit terminal lifecycle for a retained revision; omit for active/replacement intent.
    #[arg(long, value_enum)]
    lifecycle: Option<PrimaryPlannedLifecycleCli>,
    /// Expected output path; repeat for every move or split output, or once for a merge.
    #[arg(long = "expected-output-path")]
    expected_output_paths: Vec<String>,
}

#[derive(Clone, Debug, Args)]
struct PrimaryPlannedCorrespondencePlanCli {
    /// JSON file containing one `planned_correspondence_revision` record.
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Do not retain the digest-addressed plan in the v7 review ledger.
    #[arg(long)]
    ephemeral: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimaryPlannedCorrespondenceApproveCli {
    plan_digest: String,
    #[arg(long)]
    actor: Option<String>,
    #[arg(long, value_enum, default_value = "accept")]
    decision: PrimaryDecisionCli,
    #[arg(long)]
    reason: String,
    #[arg(long)]
    decided_at: Option<String>,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryPlannedCorrespondenceApplyCli {
    plan_digest: String,
    #[arg(long)]
    actor: Option<String>,
    #[arg(long)]
    applied_at: Option<String>,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCorrespondenceCandidatesCli {
    /// Exact stable assertion ID or assertion revision ID.
    assertion: String,
    /// Optional case-insensitive literal filter over observed ID, name, kind, and locator.
    #[arg(long)]
    query: Option<String>,
    #[arg(long, default_value_t = 50)]
    limit: usize,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCorrespondencePlanCli {
    /// JSON file containing one elements.correspondence/2.0 record.
    #[arg(long, value_name = "PATH", required_unless_present = "stdin")]
    input: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Do not retain the digest-addressed plan.
    #[arg(long)]
    ephemeral: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCorrespondenceApproveCli {
    plan_digest: String,
    #[arg(long)]
    actor: Option<String>,
    #[arg(long, value_enum, default_value = "accept")]
    decision: PrimaryDecisionCli,
    #[arg(long)]
    reason: String,
    #[arg(long)]
    decided_at: Option<String>,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCorrespondenceApplyCli {
    plan_digest: String,
    #[arg(long)]
    actor: Option<String>,
    #[arg(long)]
    applied_at: Option<String>,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCheckpointCli {
    #[command(subcommand)]
    command: PrimaryCheckpointCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryCheckpointCommand {
    /// List bounded checkpoint/run summaries or exact retained result rows.
    List(PrimaryCheckpointListCli),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PrimaryCheckpointAspectCli {
    Local,
    Aggregate,
}

impl From<PrimaryCheckpointAspectCli> for arch_schema::ReconciliationAspect {
    fn from(value: PrimaryCheckpointAspectCli) -> Self {
        match value {
            PrimaryCheckpointAspectCli::Local => Self::Local,
            PrimaryCheckpointAspectCli::Aggregate => Self::Aggregate,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum PrimaryCheckpointStateCli {
    Satisfied,
    Missing,
    Violated,
    Ambiguous,
    Indeterminate,
    Stale,
    NotApplicable,
    Superseded,
}

impl From<PrimaryCheckpointStateCli> for arch_schema::ReconciliationState {
    fn from(value: PrimaryCheckpointStateCli) -> Self {
        match value {
            PrimaryCheckpointStateCli::Satisfied => Self::Satisfied,
            PrimaryCheckpointStateCli::Missing => Self::Missing,
            PrimaryCheckpointStateCli::Violated => Self::Violated,
            PrimaryCheckpointStateCli::Ambiguous => Self::Ambiguous,
            PrimaryCheckpointStateCli::Indeterminate => Self::Indeterminate,
            PrimaryCheckpointStateCli::Stale => Self::Stale,
            PrimaryCheckpointStateCli::NotApplicable => Self::NotApplicable,
            PrimaryCheckpointStateCli::Superseded => Self::Superseded,
        }
    }
}

#[derive(Clone, Debug, Args)]
struct PrimaryCheckpointListCli {
    /// Repository root used for canonical retained-history discovery.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,
    /// Return separately pageable exact reconciliation rows instead of run summaries.
    #[arg(long)]
    records: bool,
    #[arg(long = "checkpoint-revision-id", value_delimiter = ',')]
    checkpoint_revision_ids: Vec<String>,
    #[arg(long = "history-id", value_delimiter = ',')]
    history_ids: Vec<String>,
    #[arg(long = "run-id", value_delimiter = ',')]
    run_ids: Vec<String>,
    /// Exact retained reconciliation revision IDs.
    #[arg(long = "reconciliation-revision-id", value_delimiter = ',')]
    reconciliation_revision_ids: Vec<String>,
    /// Embedded ephemeral revision IDs used only as promotion provenance.
    #[arg(long = "ephemeral-reconciliation-revision-id", value_delimiter = ',')]
    ephemeral_reconciliation_revision_ids: Vec<String>,
    #[arg(long = "planned-assertion-revision-id", value_delimiter = ',')]
    planned_assertion_revision_ids: Vec<String>,
    #[arg(long, value_enum, value_delimiter = ',')]
    aspects: Vec<PrimaryCheckpointAspectCli>,
    #[arg(long, value_enum, value_delimiter = ',')]
    states: Vec<PrimaryCheckpointStateCli>,
    /// Exact typed applicability JSON; repeat for an OR selection.
    #[arg(long = "applicability", value_parser = parse_checkpoint_applicability)]
    applicabilities: Vec<arch_schema::ApplicabilityContext>,
    #[arg(long = "project-id", value_delimiter = ',')]
    project_ids: Vec<String>,
    /// Inclusive lower evaluation-time bound.
    #[arg(long = "evaluated-from")]
    evaluated_from: Option<String>,
    /// Inclusive upper evaluation-time bound.
    #[arg(long = "evaluated-through")]
    evaluated_through: Option<String>,
    /// Maximum examples returned per layer and in the unlabeled example list; exact totals and truncation fields remain authoritative.
    #[arg(long, value_parser = parse_primary_limit)]
    limit: Option<usize>,
    #[arg(long = "byte-budget", value_parser = parse_checkpoint_byte_budget)]
    byte_budget: Option<usize>,
    #[arg(long = "token-budget", value_parser = parse_checkpoint_token_budget)]
    token_budget: Option<usize>,
    /// Opaque source- and filter-bound continuation from the preceding page.
    #[arg(long)]
    continuation: Option<String>,
}

fn parse_checkpoint_applicability(
    value: &str,
) -> Result<arch_schema::ApplicabilityContext, String> {
    serde_json::from_str(value).map_err(|error| format!("invalid applicability JSON: {error}"))
}

fn parse_checkpoint_byte_budget(value: &str) -> Result<usize, String> {
    parse_checkpoint_bound(
        value,
        "byte budget",
        arch_schema::RETAINED_CHECKPOINT_QUERY_MAX_BYTES,
    )
}

fn parse_checkpoint_token_budget(value: &str) -> Result<usize, String> {
    parse_checkpoint_bound(
        value,
        "token budget",
        arch_schema::RETAINED_CHECKPOINT_QUERY_MAX_TOKENS,
    )
}

fn parse_checkpoint_bound(value: &str, name: &str, maximum: usize) -> Result<usize, String> {
    let bound = value
        .parse::<usize>()
        .map_err(|_| format!("{name} must be a positive integer"))?;
    if (1..=maximum).contains(&bound) {
        Ok(bound)
    } else {
        Err(format!("{name} must be between 1 and {maximum}"))
    }
}

#[derive(Clone, Debug, Args)]
struct PrimaryReadCli {
    /// Architecture JSONL dataset. Defaults to the nearest project scaffold.
    #[arg(long, value_name = "PATH")]
    dataset: Option<PathBuf>,
    /// Git worktree for repository-aware operations.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,
    /// Select primary nodes. Dependency edges crossing the selection remain visible with boundary endpoints.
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

fn parse_primary_type_uses_limit(value: &str) -> Result<usize, String> {
    let limit = value
        .parse::<usize>()
        .map_err(|_| "limit must be a positive integer".to_owned())?;
    if (1..=elements_core::type_uses::MAX_LIMIT).contains(&limit) {
        Ok(limit)
    } else {
        Err("limit must be between 1 and 1000".to_owned())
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

fn parse_primary_workflow_byte_budget(value: &str) -> Result<usize, String> {
    let budget = value
        .parse::<usize>()
        .map_err(|_| "byte budget must be a positive integer".to_owned())?;
    if (1..=arch_app::workflow_v6::MAX_WORKFLOW_PAGE_BYTES).contains(&budget) {
        Ok(budget)
    } else {
        Err(format!(
            "byte budget must be between 1 and {}",
            arch_app::workflow_v6::MAX_WORKFLOW_PAGE_BYTES
        ))
    }
}

fn parse_primary_workflow_token_budget(value: &str) -> Result<usize, String> {
    let budget = value
        .parse::<usize>()
        .map_err(|_| "token budget must be a positive integer".to_owned())?;
    if (1..=arch_app::workflow_v6::MAX_WORKFLOW_PAGE_TOKENS).contains(&budget) {
        Ok(budget)
    } else {
        Err(format!(
            "token budget must be between 1 and {}",
            arch_app::workflow_v6::MAX_WORKFLOW_PAGE_TOKENS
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
    /// Fail unless Git detection and scaffold propagation are current and complete.
    #[arg(long)]
    require_current: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimaryCurrentCli {
    #[command(flatten)]
    read: PrimaryReadCli,
}

#[derive(Clone, Debug, Args)]
struct PrimaryWorkflowArtifactsCli {
    /// Repository root used for conventional artifact discovery.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,
    /// Mixed retained/native v6 architecture JSONL.
    #[arg(long, value_name = "PATH")]
    v6_records: Option<PathBuf>,
    /// Immutable Element-change ledger.
    #[arg(long = "change-ledger", value_name = "PATH")]
    change_ledger: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct PrimaryReconcileCli {
    /// Use the Specification 8 working-intent view and lifecycle-neutral evaluator.
    #[arg(long)]
    working_intent: bool,
    /// Strict elements.workflow/2.0 reconcile request (expert override).
    #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
    input: Option<PathBuf>,
    /// Read the strict expert reconcile request from standard input.
    #[arg(long, conflicts_with = "input")]
    stdin: bool,
    /// Explicitly write one protected, uniquely named ephemeral explanation bundle.
    #[arg(long, conflicts_with = "bundle")]
    explainable: bool,
    /// Explicitly write one ephemeral explanation bundle at this new path.
    #[arg(long, value_name = "PATH", conflicts_with = "explainable")]
    bundle: Option<PathBuf>,
    /// Explicitly append one canonical retained reconciliation checkpoint.
    #[arg(long, conflicts_with_all = ["explainable", "bundle"])]
    retain: bool,
    /// Promote only this exact validated ephemeral bundle into retained history.
    #[arg(
        long,
        value_name = "BUNDLE",
        requires = "retain",
        conflicts_with_all = [
            "explainable",
            "bundle",
            "input",
            "stdin",
            "v6_records",
            "change_ledger"
        ]
    )]
    from: Option<PathBuf>,
    /// Exact compare-and-set witness of the retained checkpoint artifact.
    #[arg(long, value_name = "SHA256", requires = "retain")]
    expected_checkpoint_source_witness: Option<String>,
    #[command(flatten)]
    artifacts: PrimaryWorkflowArtifactsCli,
}

#[derive(Clone, Debug, Args)]
struct PrimaryExplainCli {
    /// Exact reconciliation revision to explain inside the selected authority.
    #[arg(
        value_name = "RECONCILIATION_REVISION_ID",
        required_unless_present_any = ["input", "stdin"],
        conflicts_with_all = ["input", "stdin"]
    )]
    reconciliation_revision_id: Option<String>,
    /// Strict elements.workflow/2.0 explain request (expert override).
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present_any = ["reconciliation_revision_id", "stdin"],
        conflicts_with_all = ["reconciliation_revision_id", "stdin"]
    )]
    input: Option<PathBuf>,
    /// Read the strict expert explain request from standard input.
    #[arg(
        long,
        required_unless_present_any = ["reconciliation_revision_id", "input"],
        conflicts_with_all = ["reconciliation_revision_id", "input"]
    )]
    stdin: bool,
    /// Use only this exact ephemeral bundle; never discover or mix repository authority.
    #[arg(
        long,
        value_name = "BUNDLE",
        conflicts_with_all = ["input", "stdin", "repo", "v6_records", "change_ledger"]
    )]
    from: Option<PathBuf>,
    /// Explanation detail for positional retained or bundle-backed requests.
    #[arg(long, value_enum, conflicts_with_all = ["input", "stdin"])]
    detail: Option<PrimaryExplainDetailCli>,
    /// Maximum items in this explanation page.
    #[arg(
        long,
        value_parser = parse_primary_limit,
        conflicts_with_all = ["input", "stdin"]
    )]
    limit: Option<usize>,
    /// Maximum serialized bytes in the complete response envelope.
    #[arg(
        long = "byte-budget",
        value_parser = parse_primary_workflow_byte_budget,
        conflicts_with_all = ["input", "stdin"]
    )]
    byte_budget: Option<usize>,
    /// Maximum approximate tokens in the complete response envelope.
    #[arg(
        long = "token-budget",
        value_parser = parse_primary_workflow_token_budget,
        conflicts_with_all = ["input", "stdin"]
    )]
    token_budget: Option<usize>,
    /// Opaque continuation emitted by the preceding explanation page.
    #[arg(long, conflicts_with_all = ["input", "stdin"])]
    continuation: Option<String>,
    #[command(flatten)]
    artifacts: PrimaryWorkflowArtifactsCli,
}

#[derive(Clone, Debug, Args)]
struct PrimaryPlanCli {
    /// Canonical JSON request containing the exact proposal and witness.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present_any = ["stdin", "node_id", "placement_id"]
    )]
    input: Option<PathBuf>,
    /// Read the canonical JSON request from standard input.
    #[arg(
        long,
        required_unless_present_any = ["input", "node_id", "placement_id"],
        conflicts_with_all = ["input", "node_id", "placement_id"]
    )]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit a write-free preview instead of retaining the plan for digest lookup.
    #[arg(long)]
    ephemeral: bool,
    /// Stable assertion identity for the basic node-proposal builder.
    #[arg(
        long,
        value_name = "ID",
        conflicts_with_all = ["input", "stdin", "placement_id"]
    )]
    node_id: Option<String>,
    /// Stable assertion identity for the single-placement builder.
    #[arg(
        long,
        value_name = "ID",
        conflicts_with_all = ["input", "stdin", "node_id"]
    )]
    placement_id: Option<String>,
    /// Human-facing node name; defaults to the assertion ID.
    #[arg(long, requires = "node_id")]
    node_name: Option<String>,
    /// Project identity for the constructed proposal.
    #[arg(long, default_value = "project:local", conflicts_with_all = ["input", "stdin"])]
    project_id: String,
    /// Semantic Element kind for the constructed node.
    #[arg(long, default_value = "semantic/package", requires = "node_id")]
    element_kind: String,
    /// Direct-realization policy for the constructed node.
    #[arg(long, value_enum, default_value_t, requires = "node_id")]
    direct_realization: PrimaryDirectRealizationCli,
    /// Accountable actor for the constructed proposal.
    #[arg(long, default_value = "user:local", conflicts_with_all = ["input", "stdin"])]
    actor: String,
    /// Canonical whole-second UTC timestamp; defaults to the current UTC second.
    #[arg(long, conflicts_with_all = ["input", "stdin"])]
    recorded_at: Option<String>,
    /// Rationale for the constructed proposal.
    #[arg(long, conflicts_with_all = ["input", "stdin"])]
    rationale: Option<String>,
    /// Emit the constructed canonical request without planning or retaining it.
    #[arg(long, conflicts_with_all = ["input", "stdin"])]
    emit_request: bool,
    /// Planned node assertion ID for the containing endpoint.
    #[arg(long, requires = "placement_id")]
    placement_ancestor_id: Option<String>,
    /// Planned node assertion ID for the contained endpoint.
    #[arg(long, requires = "placement_id")]
    placement_descendant_id: Option<String>,
    /// Whether the endpoints must be directly adjacent or may have a descendant path.
    #[arg(long, value_enum, default_value_t, requires = "placement_id")]
    placement_match: PrimaryPlacementMatchCli,
    /// Composition relationship type for the placement; repeat for multiple types.
    #[arg(
        long = "placement-composition-type-id",
        default_value = "elements.core/semantic_member_of",
        requires = "placement_id"
    )]
    placement_composition_type_ids: Vec<String>,
}

#[derive(Clone, Debug, Args)]
struct PrimaryAssertionQueryOptions {
    /// Repository root containing the canonical native v6 authorities.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact stable assertion or revision identities to select.
    #[arg(long = "assertion-id", value_delimiter = ',')]
    assertion_ids: Vec<String>,
    /// Return only rows whose projected intent parent has this exact ID.
    #[arg(long)]
    parent_id: Option<String>,
    /// Exact applicability JSON used to exclude incompatible assertions.
    #[arg(long)]
    applicability: Option<String>,
    /// Lifecycle filters such as accepted, proposed, or withdrawn.
    #[arg(long, value_delimiter = ',')]
    lifecycle: Vec<String>,
    /// Relationship constraint filters such as required or unconstrained.
    #[arg(long = "relationship-constraint", value_delimiter = ',')]
    relationship_constraint: Vec<String>,
    /// Direct or aggregate evidence-state filters.
    #[arg(long = "evidence-state", value_delimiter = ',')]
    evidence_state: Vec<String>,
    /// Maximum rows returned in this bounded page.
    #[arg(long, value_parser = parse_primary_limit)]
    limit: Option<usize>,
    /// Opaque continuation emitted by the preceding page.
    #[arg(long)]
    continuation: Option<String>,
}

#[derive(Clone, Debug, Args)]
struct PrimaryAssertionListCli {
    #[command(flatten)]
    query: PrimaryAssertionQueryOptions,
}

#[derive(Clone, Debug, Args)]
struct PrimaryAssertionShowCli {
    /// Exact stable assertion, revision, observed ID, or projected row ID.
    id: String,
    #[command(flatten)]
    query: PrimaryAssertionQueryOptions,
}

#[derive(Clone, Debug, Args)]
struct PrimaryAssertionCli {
    #[command(subcommand)]
    command: PrimaryAssertionCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryAssertionCommand {
    /// List bounded native assertion projections and their raw source records.
    List(PrimaryAssertionListCli),
    /// Show one exact native assertion or observed projection.
    Show(PrimaryAssertionShowCli),
}

#[derive(Clone, Debug, Args)]
struct PrimaryRelationshipQueryOptions {
    /// Repository root containing the canonical native v6 authorities.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact relationship-type IDs to select.
    #[arg(long = "relationship-type-id", value_delimiter = ',')]
    relationship_type_ids: Vec<String>,
    /// Exact relationship family IDs to select.
    #[arg(long = "family-id", value_delimiter = ',')]
    family_ids: Vec<String>,
    /// Exact default lens IDs to select.
    #[arg(long = "lens-id", value_delimiter = ',')]
    lens_ids: Vec<String>,
    /// Select definitions that permit each supplied source Element kind.
    #[arg(long = "source-kind", value_delimiter = ',')]
    source_kinds: Vec<String>,
    /// Select definitions that permit each supplied target Element kind.
    #[arg(long = "target-kind", value_delimiter = ',')]
    target_kinds: Vec<String>,
    /// Exact direction filters such as directed or bidirectional.
    #[arg(long, value_delimiter = ',')]
    direction: Vec<String>,
    /// Exact semantics filters such as `direct_only` or transitive.
    #[arg(long, value_delimiter = ',')]
    semantics: Vec<String>,
    /// Exact cardinality-semantics filters.
    #[arg(long = "cardinality-semantics", value_delimiter = ',')]
    cardinality_semantics: Vec<String>,
    /// Exact provider IDs to select.
    #[arg(long = "provider-id", value_delimiter = ',')]
    provider_ids: Vec<String>,
    /// Maximum records returned in this bounded page.
    #[arg(long, value_parser = parse_primary_limit)]
    limit: Option<usize>,
    /// Opaque continuation emitted by the preceding page.
    #[arg(long)]
    continuation: Option<String>,
}

#[derive(Clone, Debug, Args)]
struct PrimaryRelationshipListCli {
    #[command(flatten)]
    query: PrimaryRelationshipQueryOptions,
}

#[derive(Clone, Debug, Args)]
struct PrimaryRelationshipCli {
    #[command(subcommand)]
    command: PrimaryRelationshipCommand,
}

#[derive(Clone, Debug, Subcommand)]
enum PrimaryRelationshipCommand {
    /// List bounded native relationship-type definitions and their raw records.
    List(PrimaryRelationshipListCli),
}

#[derive(Clone, Debug, serde::Serialize)]
struct PrimaryRelationshipQueryResponse {
    schema_version: &'static str,
    authority: &'static str,
    source_content_witness: String,
    records: Vec<arch_schema::RelationshipTypeDefinition>,
    next_page_token: Option<String>,
    truncated: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimaryWithdrawalPlanCli {
    /// Canonical JSON withdrawal request containing exact current revision witnesses.
    #[arg(long, value_name = "PATH", required_unless_present_any = ["stdin", "assertion_id"])]
    input: Option<PathBuf>,
    /// Read the canonical JSON withdrawal request from standard input.
    #[arg(long, required_unless_present_any = ["input", "assertion_id"], conflicts_with_all = ["input", "assertion_id"])]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit a write-free preview.
    #[arg(long)]
    ephemeral: bool,
    /// Exact current stable assertion identity to withdraw.
    #[arg(long, value_name = "ID", conflicts_with_all = ["input", "stdin"])]
    assertion_id: Option<String>,
    /// Exact current assertion revision identity.
    #[arg(long, requires = "assertion_id")]
    expected_revision_id: Option<String>,
    /// Exact SHA-256 witness of the current assertion revision.
    #[arg(long, requires = "assertion_id")]
    expected_content_witness: Option<String>,
    /// Identity for the new withdrawn assertion revision.
    #[arg(long, requires = "assertion_id")]
    revision_id: Option<String>,
    /// Accountable actor for the withdrawal.
    #[arg(long, default_value = "user:local", requires = "assertion_id")]
    actor: String,
    /// Canonical whole-second UTC timestamp; defaults to the current UTC second.
    #[arg(long, requires = "assertion_id")]
    recorded_at: Option<String>,
    /// Exact reviewed authority witness.
    #[arg(long, requires = "assertion_id")]
    authority_witness: Option<String>,
    /// Stable rationale identity for the withdrawal.
    #[arg(long, requires = "assertion_id")]
    rationale: Option<String>,
    /// Emit the constructed canonical request without planning.
    #[arg(long, requires = "assertion_id")]
    emit_request: bool,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr intent-withdrawal-candidates")]
struct PrimaryWithdrawalCandidatesCli {
    /// Repository root containing the canonical native v6 authority.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Lifecycle filters such as accepted, proposed, or deferred.
    #[arg(long, value_delimiter = ',')]
    lifecycle: Vec<String>,
    /// Target-kind filters such as node, relationship, placement, or cardinality.
    #[arg(long = "target-kind", value_delimiter = ',')]
    target_kinds: Vec<String>,
    /// Maximum candidates returned in this bounded page.
    #[arg(long, value_parser = parse_primary_limit)]
    limit: Option<usize>,
    /// Opaque continuation emitted by the preceding page.
    #[arg(long)]
    continuation: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PrimaryWithdrawalCandidate {
    assertion_id: arch_schema::V6Identity,
    expected_revision_id: arch_schema::V6Identity,
    expected_content_witness: arch_schema::ContentWitness,
    authority_witness: arch_schema::ContentWitness,
    suggested_revision_id: arch_schema::V6Identity,
    lifecycle: arch_schema::AssertionLifecycle,
    target_kind: &'static str,
    target: arch_schema::PlannedAssertionTarget,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PrimaryWithdrawalCandidatesResponse {
    schema_version: &'static str,
    authority: &'static str,
    source_content_witness: arch_schema::ContentWitness,
    candidates: Vec<PrimaryWithdrawalCandidate>,
    next_page_token: Option<String>,
    truncated: bool,
}

#[derive(Clone, Debug, Args)]
struct PrimaryObservationCoverageQueryCli {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long = "coverage-id", value_delimiter = ',')]
    coverage_ids: Vec<String>,
    #[arg(long = "relationship-type-id", value_delimiter = ',')]
    relationship_type_ids: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    states: Vec<String>,
    #[arg(long = "snapshot-id")]
    snapshot_id: Option<String>,
    #[arg(long)]
    applicability: Option<String>,
    #[arg(long, value_parser = parse_primary_limit)]
    limit: Option<usize>,
    #[arg(long)]
    continuation: Option<String>,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr query observation-coverage")]
struct PrimaryObservationCoverageQueryCommand {
    #[command(flatten)]
    query: PrimaryObservationCoverageQueryCli,
}

#[derive(Clone, Debug, Args)]
struct PrimaryReconciliationQueryCli {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long = "revision-id", value_delimiter = ',')]
    revision_ids: Vec<String>,
    #[arg(long = "planned-assertion-revision-id", value_delimiter = ',')]
    planned_assertion_revision_ids: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    aspects: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    states: Vec<String>,
    #[arg(long)]
    applicability: Option<String>,
    #[arg(long, value_parser = parse_primary_limit)]
    limit: Option<usize>,
    #[arg(long)]
    continuation: Option<String>,
}

#[derive(Clone, Debug, Parser)]
#[command(name = "elr query reconciliation")]
struct PrimaryReconciliationQueryCommand {
    #[command(flatten)]
    query: PrimaryReconciliationQueryCli,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PrimaryObservationCoverageItem {
    record: arch_schema::ObservationCoverageRecord,
    snapshot_state: &'static str,
    applicability_state: &'static str,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PrimaryObservationCoverageResponse {
    schema_version: &'static str,
    authority: &'static str,
    source_content_witness: arch_schema::ContentWitness,
    items: Vec<PrimaryObservationCoverageItem>,
    next_page_token: Option<String>,
    truncated: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum PrimaryDirectRealizationCli {
    Unasserted,
    Permitted,
    #[default]
    Required,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum PrimaryPlacementMatchCli {
    #[default]
    Direct,
    DescendantPath,
}

impl PrimaryPlacementMatchCli {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::DescendantPath => "descendant_path",
        }
    }
}

impl PrimaryDirectRealizationCli {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unasserted => "unasserted",
            Self::Permitted => "permitted",
            Self::Required => "required",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum PrimaryDecisionCli {
    #[default]
    Accept,
    Reject,
    Defer,
}

impl From<PrimaryDecisionCli> for arch_schema::ArchitectureDecisionDisposition {
    fn from(value: PrimaryDecisionCli) -> Self {
        match value {
            PrimaryDecisionCli::Accept => Self::Accept,
            PrimaryDecisionCli::Reject => Self::Reject,
            PrimaryDecisionCli::Defer => Self::Defer,
        }
    }
}

#[derive(Clone, Debug, Args)]
struct PrimaryApproveCli {
    /// Digest of a plan retained by `elr plan`.
    #[arg(
        value_name = "PLAN_DIGEST",
        required_unless_present_any = ["input", "stdin"],
        conflicts_with_all = ["input", "stdin"]
    )]
    plan_digest: Option<String>,
    /// Existing strict canonical decision request.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present_any = ["stdin", "plan_digest"],
        conflicts_with_all = ["stdin", "plan_digest"]
    )]
    input: Option<PathBuf>,
    /// Read the existing strict canonical decision request from standard input.
    #[arg(
        long,
        required_unless_present_any = ["input", "plan_digest"],
        conflicts_with_all = ["input", "plan_digest"]
    )]
    stdin: bool,
    /// Accountable local actor for digest shorthand.
    #[arg(long, value_name = "ACTOR", requires = "plan_digest")]
    actor: Option<String>,
    /// Decision recorded for digest shorthand. Defaults to accept.
    #[arg(long, value_enum, requires = "plan_digest")]
    decision: Option<PrimaryDecisionCli>,
    /// Review rationale for digest shorthand.
    #[arg(long, value_name = "TEXT", requires = "plan_digest")]
    reason: Option<String>,
    /// Canonical whole-second UTC decision time for digest shorthand.
    #[arg(long, value_name = "TIMESTAMP", requires = "plan_digest")]
    decided_at: Option<String>,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryApplyCli {
    /// Digest of a plan retained by `elr plan`.
    #[arg(
        value_name = "PLAN_DIGEST",
        required_unless_present_any = ["input", "stdin"],
        conflicts_with_all = ["input", "stdin"]
    )]
    plan_digest: Option<String>,
    /// Existing strict canonical application request.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present_any = ["stdin", "plan_digest"],
        conflicts_with_all = ["stdin", "plan_digest"]
    )]
    input: Option<PathBuf>,
    /// Read the existing strict canonical application request from standard input.
    #[arg(
        long,
        required_unless_present_any = ["input", "plan_digest"],
        conflicts_with_all = ["input", "plan_digest"]
    )]
    stdin: bool,
    /// Accountable accepting actor for digest shorthand.
    #[arg(long, value_name = "ACTOR", requires = "plan_digest")]
    actor: Option<String>,
    /// Canonical whole-second UTC application time for digest shorthand.
    #[arg(long, value_name = "TIMESTAMP", requires = "plan_digest")]
    applied_at: Option<String>,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, Args)]
struct PrimaryAtomicApplyCli {
    /// Exact plan JSON emitted by the matching atomic intent planning command.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present = "stdin",
        conflicts_with = "stdin"
    )]
    input: Option<PathBuf>,
    /// Read the exact atomic intent plan JSON from standard input.
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    stdin: bool,
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryIntentSetDecisionRequest {
    plan: arch_schema::IntentSetTransactionPlan,
    decision: arch_schema::IntentSetDecisionDisposition,
    actor: arch_schema::V6Identity,
    reason: String,
    decided_at: arch_schema::V6Identity,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryIntentSetApplyRequest {
    plan: arch_schema::IntentSetTransactionPlan,
    actor: arch_schema::V6Identity,
    applied_at: arch_schema::V6Identity,
}

use arch_app::architecture_request::{
    ArchitectureMutationPlanRequest as PrimaryArchitecturePlanRequest,
    ArchitectureReviewAttribution as PrimaryReviewAttribution,
    ArchitectureRevisionAttribution as PrimaryRevisionAttribution,
};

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

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryBatchPlanRequest {
    selections: Vec<PrimaryBatchAcceptanceSelection>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryBatchAcceptanceSelection {
    assertion_id: arch_schema::V6Identity,
    revision_id: arch_schema::V6Identity,
    content_witness: arch_schema::ContentWitness,
    attribution: PrimaryRevisionAttribution,
    review: PrimaryReviewAttribution,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryBatchDecisionRequest {
    plan: arch_schema::ArchitectureBatchAcceptancePlan,
    decision: arch_schema::ArchitectureDecisionDisposition,
    actor: arch_schema::V6Identity,
    reason: String,
    decided_at: arch_schema::V6Identity,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryBatchApplyRequest {
    plan: arch_schema::ArchitectureBatchAcceptancePlan,
    actor: arch_schema::V6Identity,
    applied_at: arch_schema::V6Identity,
}

#[derive(Clone, Debug)]
enum StructuralCommand {
    Summary,
    Node(String),
    Search(String),
    Graph(String),
    Cycles,
    Layers,
    Impact {
        mode: ChangeMode,
        max_depth: Option<usize>,
        require_current: bool,
    },
    Current {
        languages: BTreeSet<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StructuralOptions {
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
}

struct StructuralInvocation {
    command: StructuralCommand,
    options: StructuralOptions,
    dataset: LazyDatasetContext,
    output_freshness: RefCell<Option<arch_app::freshness::StructuralFreshness>>,
}

fn invalid(message: &str) -> MachineError {
    MachineError::new(arch_app::ErrorKind::InvalidInput, message, true)
}

fn canonical_context(invocation: &StructuralInvocation) -> Result<DatasetContext, MachineError> {
    let context = invocation.dataset.load_canonical()?;
    *invocation.output_freshness.borrow_mut() = Some(context.structural_freshness.clone());
    Ok(context)
}

#[allow(clippy::too_many_lines, clippy::single_match_else)] // One exhaustive dispatch keeps structural fallback behavior visible.
fn execute_structural(
    invocation: &StructuralInvocation,
) -> Result<serde_json::Value, MachineError> {
    let value = match &invocation.command {
        StructuralCommand::Summary => {
            let filter = read_filter(&invocation.options);
            let freshness = invocation.dataset.exact_structural_freshness();
            match arch_app::robot_read::indexed_summary_with_freshness(
                &invocation.dataset,
                &filter,
                &freshness,
            )? {
                Some(response) => {
                    *invocation.output_freshness.borrow_mut() = Some(freshness);
                    serde_json::to_value(response)
                }
                None => {
                    let context = canonical_context(invocation)?;
                    serde_json::to_value(summary(&context, &filter))
                }
            }
        }
        StructuralCommand::Node(query) => {
            let filter = read_filter(&invocation.options);
            match arch_app::robot_read::indexed_node(&invocation.dataset, query, &filter)? {
                Some(response) => serde_json::to_value(response),
                None => {
                    let context = canonical_context(invocation)?;
                    serde_json::to_value(node(&context, query, &filter)?)
                }
            }
        }
        StructuralCommand::Search(query) => {
            let read_filter = read_filter(&invocation.options);
            match arch_app::robot_read::indexed_search_lazy(
                &invocation.dataset,
                query,
                &read_filter,
            )? {
                Some(response) => serde_json::to_value(response),
                None => {
                    let context = canonical_context(invocation)?;
                    match indexed_search(&context, query, &read_filter)? {
                        Some(response) => serde_json::to_value(response),
                        None => serde_json::to_value(search(&context, query, &read_filter)),
                    }
                }
            }
        }
        StructuralCommand::Graph(query) => {
            let mut base = graph_filter_without_context(&invocation.options);
            if invocation.options.kinds.0.is_empty() {
                base.kinds.clear();
            }
            let (mut anchored_filter, mut graph) =
                if let Some(cache) = invocation.dataset.selected_cache() {
                    if let Some(filter) = indexed_graph_anchor_filter(
                        &invocation.dataset,
                        cache,
                        query,
                        &base,
                        &invocation.options,
                    )? {
                        match indexed_graph_response(cache, &filter)
                            .map_err(|error| invalid(&format!("query structural index: {error}")))?
                        {
                            Some(graph) => (filter, graph),
                            None => {
                                let context = canonical_context(invocation)?;
                                let filter = graph_filter(&invocation.options, &context);
                                let mut anchored = graph_anchor_filter(&context, query, &filter)?;
                                if invocation.options.kinds.0.is_empty() {
                                    anchored.kinds.clear();
                                }
                                let graph = graph_response(&context.model, &anchored);
                                (anchored, graph)
                            }
                        }
                    } else {
                        let context = canonical_context(invocation)?;
                        let filter = graph_filter(&invocation.options, &context);
                        let mut anchored = graph_anchor_filter(&context, query, &filter)?;
                        if invocation.options.kinds.0.is_empty() {
                            anchored.kinds.clear();
                        }
                        let graph = graph_response(&context.model, &anchored);
                        (anchored, graph)
                    }
                } else {
                    let context = canonical_context(invocation)?;
                    let filter = graph_filter(&invocation.options, &context);
                    let mut anchored = graph_anchor_filter(&context, query, &filter)?;
                    if invocation.options.kinds.0.is_empty() {
                        anchored.kinds.clear();
                    }
                    let graph = graph_response(&context.model, &anchored);
                    (anchored, graph)
                };
            if invocation.options.kinds.0.is_empty() {
                anchored_filter.kinds.clear();
            }
            // The indexed graph was filtered before the bounded model was
            // constructed. Preserve the historical default-kind behavior for
            // canonical fallback above.
            let total_nodes = graph.nodes.len();
            let total_edges = graph.edges.len();
            let total_containments = graph.containments.len();
            annotate_graph_abbreviations_with_registry(
                invocation.dataset.identity_registry.as_ref(),
                &mut graph,
            );
            let mut graph = serde_json::to_value(graph).map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("serialize canonical graph response: {error}"),
                    false,
                )
            })?;
            graph["total_nodes"] = serde_json::json!(total_nodes);
            graph["total_edges"] = serde_json::json!(total_edges);
            graph["total_containments"] = serde_json::json!(total_containments);
            Ok(graph)
        }
        StructuralCommand::Cycles => {
            let filter = graph_filter_without_context(&invocation.options);
            if let Some(cache) = invocation.dataset.selected_cache() {
                if let Some(cycles) = arch_app::robot_graph::indexed_cycles_response(cache, &filter)
                    .map_err(|error| invalid(&format!("query structural index: {error}")))?
                {
                    serde_json::to_value(cycles)
                } else {
                    let context = canonical_context(invocation)?;
                    serde_json::to_value(cycles_response(&context.model, &filter))
                }
            } else {
                let context = canonical_context(invocation)?;
                serde_json::to_value(cycles_response(&context.model, &filter))
            }
        }
        StructuralCommand::Layers => {
            let mut kinds = explicit_kinds(&invocation.options.kinds);
            if kinds.is_empty() {
                kinds.extend([ElementKind::File, ElementKind::Package]);
            }
            let options = LayersOptions {
                scope: scope_name(invocation.options.scope).into(),
                kind_names: invocation.options.kinds.0.clone(),
                kinds,
                limit: invocation.options.limit,
                compact: invocation.options.compact,
                allowed_ids: None,
            };
            let indexed_layers = invocation
                .dataset
                .selected_cache()
                .map(|cache| {
                    arch_app::robot_layers::indexed_layers_lazy(
                        &invocation.dataset,
                        cache,
                        &options,
                    )
                })
                .transpose()
                .map_err(|error| invalid(&format!("query structural index: {error}")))?;
            if let Some(layers) = indexed_layers.flatten() {
                serde_json::to_value(layers)
            } else {
                let context = canonical_context(invocation)?;
                let filter = graph_filter(&invocation.options, &context);
                let options = LayersOptions {
                    kinds: filter.kinds.clone(),
                    allowed_ids: Some(filtered_ids(&context, &read_filter(&invocation.options))),
                    ..options
                };
                serde_json::to_value(layers_response(&context, &options))
            }
        }
        StructuralCommand::Impact {
            mode,
            max_depth,
            require_current,
        } => {
            let indexed_freshness =
                (!*require_current).then(|| invocation.dataset.exact_structural_freshness());
            let indexed = indexed_freshness.as_ref().and_then(|freshness| {
                invocation.dataset.selected_cache().and_then(|cache| {
                    let root = invocation.dataset.repository_root.as_deref()?;
                    let changes = GitChangeSource.changes(root, mode).ok()?;
                    let range = arch_app::robot_impact::ChangeRange {
                        mode: match mode {
                            ChangeMode::Worktree => "worktree",
                            ChangeMode::Staged => "staged",
                            ChangeMode::RefPair { .. } => "ref-pair",
                        }
                        .into(),
                        base_ref: match mode {
                            ChangeMode::RefPair { base, .. } => Some(base.clone()),
                            _ => None,
                        },
                        head_ref: match mode {
                            ChangeMode::RefPair { head, .. } => Some(head.clone()),
                            _ => None,
                        },
                    };
                    arch_app::robot_impact::indexed_analyze_lazy_with_freshness(
                        &invocation.dataset,
                        cache,
                        range,
                        changes,
                        max_depth.unwrap_or(arch_app::robot_impact::DEFAULT_IMPACT_DEPTH),
                        freshness,
                    )
                    .ok()
                    .flatten()
                })
            });
            let mut response = if let Some(response) = indexed {
                *invocation.output_freshness.borrow_mut() = indexed_freshness;
                response
            } else {
                let context = canonical_context(invocation)?;
                ImpactService::default().analyze_with_options(
                    &context,
                    mode,
                    *max_depth,
                    *require_current,
                )?
            };
            if *require_current
                && response.changed_code.completeness
                    != arch_app::robot_impact::ImpactCompleteness::Complete
            {
                return Err(MachineError::new(
                    arch_app::ErrorKind::StaleState,
                    "changed-code impact is not current and complete",
                    true,
                ));
            }
            serde_json::to_value(&mut response)
        }
        StructuralCommand::Current { languages } => {
            let context = canonical_context(invocation)?;
            let root = context
                .repository_root
                .as_deref()
                .ok_or_else(|| invalid("current overlay requires an available Git worktree"))?;
            let changes = GitChangeSource.changes(root, &ChangeMode::Worktree)?;
            let changed_paths = changes
                .into_iter()
                .flat_map(|change| {
                    std::iter::once(change.path)
                        .chain(change.old_path)
                        .collect::<Vec<_>>()
                })
                .collect::<BTreeSet<_>>();
            let overlay = arch_app::current_overlay::build_for_context(
                &context,
                &arch_app::scaffold::ScaffoldOptions {
                    languages: languages.clone(),
                },
                &changed_paths,
            )
            .map_err(|error| invalid(&format!("build current overlay: {error}")))?;
            serde_json::to_value(overlay.document())
        }
    };
    value.map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize canonical structural response: {error}"),
            false,
        )
    })
}

fn annotate_graph_abbreviations_with_registry(
    registry: Option<&arch_app::Registry>,
    graph: &mut GraphResponse,
) {
    let Some(registry) = registry else { return };
    for node in &mut graph.nodes {
        node.id_abbreviation = registry.abbreviation_for(&node.id);
    }
}

fn graph_anchor_filter(
    context: &DatasetContext,
    query: &str,
    base: &GraphFilter,
) -> Result<GraphFilter, MachineError> {
    let resolved = node(context, query, &RobotFilter::default())?;
    let anchor_id = resolved.id.clone();
    let preserve_codebase_anchor = resolved.kind == "codebase";
    let mut prioritized = vec![resolved.id];
    prioritized.extend(
        resolved
            .dependencies
            .into_iter()
            .map(|dependency| dependency.target_id),
    );
    prioritized.extend(
        resolved
            .reverse_dependencies
            .into_iter()
            .map(|dependency| dependency.target_id),
    );
    prioritized.extend(resolved.parents.into_iter().map(|parent| parent.related_id));
    prioritized.extend(resolved.children.into_iter().map(|child| child.related_id));
    let mut neighborhood = BTreeSet::new();
    for id in prioritized {
        neighborhood.insert(id);
    }
    if let Some(allowed) = &base.allowed_ids {
        neighborhood.retain(|id| allowed.contains(id));
    }
    // The shared listing filter intentionally omits codebase records. Preserve
    // the exact anchor after applying it so graph projections stay consistent
    // with reconciliation and structural.node.
    if preserve_codebase_anchor {
        neighborhood.insert(anchor_id.clone());
    }
    Ok(GraphFilter {
        production_only: base.production_only,
        tests_only: base.tests_only,
        kinds: base.kinds.clone(),
        limit: base.limit,
        allowed_ids: Some(neighborhood),
        anchor_id: Some(anchor_id),
    })
}

fn indexed_graph_anchor_filter(
    context: &LazyDatasetContext,
    cache: &arch_app::structural_cache::StructuralCache,
    query: &str,
    base: &GraphFilter,
    options: &StructuralOptions,
) -> Result<Option<GraphFilter>, MachineError> {
    if context.annotation_path.is_file()
        || !options.path_prefix.is_empty()
        || !options.language.is_empty()
        || options.is_test.is_some()
        || options.is_generated.is_some()
        || !options.layer.is_empty()
        || options.in_cycle.is_some()
        || !options.package.is_empty()
        || !options.tags.is_empty()
    {
        return Ok(None);
    }
    let id = if let Some(registry) = &context.identity_registry {
        match registry.resolve_abbreviation(query) {
            Ok(Some(id)) => id,
            Ok(None) => query.to_owned(),
            Err(error) => {
                return Err(MachineError::new(
                    arch_app::ErrorKind::Conflict,
                    error.to_string(),
                    true,
                )
                .with_detail("query", query));
            }
        }
    } else {
        query.to_owned()
    };
    let anchor = match cache
        .element_by_id(&id)
        .map_err(|error| invalid(&format!("query structural index: {error}")))?
    {
        Some(arch_schema::Record::Element(element)) => element,
        Some(_) => return Ok(None),
        None => {
            let matches = cache
                .elements_by_path(query)
                .map_err(|error| invalid(&format!("query structural index: {error}")))?;
            let [arch_schema::Record::Element(element)] = matches.as_slice() else {
                return Ok(None);
            };
            element.clone()
        }
    };
    let allowed_ids = match cache.bounded_neighborhood(
        &anchor.common.id,
        1,
        arch_app::robot_graph::MAX_INDEXED_FRONTIER_ENTRIES,
        || false,
    ) {
        Ok(allowed_ids) => allowed_ids,
        Err(arch_app::structural_cache::CacheError::Unavailable(message))
            if message.starts_with("indexed neighborhood exceeds ") =>
        {
            return Ok(None);
        }
        Err(error) => return Err(invalid(&format!("query structural index: {error}"))),
    };
    Ok(Some(GraphFilter {
        production_only: base.production_only,
        tests_only: base.tests_only,
        kinds: base.kinds.clone(),
        limit: base.limit,
        allowed_ids: Some(allowed_ids),
        anchor_id: Some(anchor.common.id),
    }))
}

fn resolve_cli_path(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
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
                writeln!(stderr, "elr: tru encoding failed; falling back to JSON")
                    .map_err(|e| output_error(&e))?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                writeln!(stderr, "elr: tru not found; falling back to JSON")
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

fn output_error(error: &io::Error) -> MachineError {
    MachineError::new(
        arch_app::ErrorKind::Internal,
        format!("write robot response: {error}"),
        true,
    )
}

fn read_filter(options: &StructuralOptions) -> RobotFilter {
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

fn graph_filter(options: &StructuralOptions, context: &DatasetContext) -> GraphFilter {
    let mut kinds = explicit_kinds(&options.kinds);
    if kinds.is_empty() {
        kinds.extend([ElementKind::File, ElementKind::Package]);
    }
    GraphFilter {
        production_only: options.scope == Scope::Production,
        tests_only: options.scope == Scope::Tests,
        kinds,
        limit: options.limit,
        allowed_ids: Some(filtered_ids(context, &read_filter(options))),
        anchor_id: None,
    }
}

fn graph_filter_without_context(options: &StructuralOptions) -> GraphFilter {
    let mut kinds = explicit_kinds(&options.kinds);
    if kinds.is_empty() {
        kinds.extend([ElementKind::File, ElementKind::Package]);
    }
    GraphFilter {
        production_only: options.scope == Scope::Production,
        tests_only: options.scope == Scope::Tests,
        kinds,
        limit: options.limit,
        allowed_ids: None,
        anchor_id: None,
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
            "directory" => {
                expanded.insert(ElementKind::Directory);
            }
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

fn primary_common(read: &PrimaryReadCli) -> StructuralOptions {
    StructuralOptions {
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
    command: StructuralCommand,
    operation_id: &'static str,
    read: &PrimaryReadCli,
    working_directory: &Path,
) -> Result<(StructuralInvocation, PrimaryProjection), MachineError> {
    let dataset = LazyDatasetContext::load_with_repository(
        read.dataset.as_deref(),
        working_directory,
        read.repo.as_deref(),
    )?;
    Ok((
        StructuralInvocation {
            command,
            options: primary_common(read),
            dataset,
            output_freshness: RefCell::new(None),
        },
        primary_projection(operation_id, read),
    ))
}

fn primary_dispatch(
    invocation: &mut StructuralInvocation,
    projection: &PrimaryProjection,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> Result<(), MachineError> {
    let graph_snapshot = matches!(invocation.command, StructuralCommand::Graph(_))
        .then(|| graph_snapshot_binding(&invocation.dataset.dataset_path))
        .transpose()?;
    let value = execute_structural(invocation)?;
    let output_freshness = invocation.output_freshness.borrow();
    let freshness = output_freshness
        .as_ref()
        .unwrap_or(&invocation.dataset.structural_freshness);
    let request = arch_app::structural_output::StructuralProjectionRequest {
        detail: if projection.evidence {
            arch_app::structural_output::StructuralDetail::Evidence
        } else {
            arch_app::structural_output::StructuralDetail::Concise
        },
        maximum_items: if projection.operation_id == "structural.graph" {
            Some(
                invocation
                    .options
                    .limit
                    .or(invocation.options.compact.then_some(25))
                    .unwrap_or(arch_app::operation_registry::MAX_PAGE_ITEMS),
            )
        } else {
            (projection.operation_id == "structural.current").then(|| {
                arch_app::operation_registry::operation(projection.operation_id)
                    .expect("registered structural.current operation")
                    .bounds
                    .maximum_items
            })
        },
        maximum_bytes: projection
            .maximum_bytes
            .unwrap_or(arch_app::structural_output::DEFAULT_STRUCTURAL_OUTPUT_BYTES),
        continuation: projection.continuation.clone(),
    };
    let response = if let StructuralCommand::Graph(anchor) = &invocation.command {
        let snapshot = graph_snapshot
            .as_ref()
            .expect("graph queries capture a snapshot before selection");
        if *snapshot != graph_snapshot_binding(&invocation.dataset.dataset_path)? {
            return Err(MachineError::new(
                arch_app::ErrorKind::StaleState,
                "graph dataset changed during selection",
                true,
            ));
        }
        let options = &invocation.options;
        let query = serde_json::json!({
            "anchor": anchor, "scope": scope_name(options.scope),
            "kinds": options.kinds.0, "path_prefix": options.path_prefix,
            "language": options.language, "is_test": options.is_test,
            "is_generated": options.is_generated, "layer": options.layer,
            "in_cycle": options.in_cycle, "package": options.package,
            "tags": options.tags,
        });
        arch_app::structural_output::project_structural_query_at_snapshot(
            projection.operation_id,
            &value,
            freshness,
            &request,
            snapshot,
            &query,
        )?
    } else {
        arch_app::structural_output::project_structural_result(
            projection.operation_id,
            &value,
            freshness,
            &request,
        )?
    };
    let response = serde_json::to_value(response).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize canonical structural response: {error}"),
            false,
        )
    })?;
    write_output(&response, invocation.options.format, stdout, stderr)
}

fn graph_snapshot_binding(
    path: &Path,
) -> Result<arch_app::session_cache::SnapshotBinding, MachineError> {
    let mut file =
        fs::File::open(path).map_err(|error| invalid(&format!("open graph snapshot: {error}")))?;
    let mut digest = ArtifactWitnessWriter::new();
    io::copy(&mut file, &mut digest)
        .map_err(|error| invalid(&format!("read graph snapshot: {error}")))?;
    let witness = digest.finish();
    Ok(arch_app::session_cache::SnapshotBinding {
        snapshot_id: format!("dataset:{witness}"),
        content_witness: witness,
    })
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
    input: Option<&Path>,
    stdin: bool,
    working_directory: &Path,
    operation: arch_app::operation_registry::OperationId,
) -> Result<arch_app::workflow_v6::WorkflowRequest, MachineError> {
    let bytes = read_primary_request_bytes(
        input,
        stdin,
        working_directory,
        operation,
        "read primary v6 workflow request",
        "primary v6 workflow requires --input or --stdin",
    )?;
    serde_json::from_slice(&bytes).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            format!("invalid primary v6 workflow request: {error}"),
            false,
        )
    })
}

fn primary_workflow_artifact_root(
    options: &PrimaryWorkflowArtifactsCli,
    working_directory: &Path,
) -> PathBuf {
    options.repo.as_deref().map_or_else(
        || {
            arch_app::robot_impact::repository_root(working_directory)
                .or_else(|| {
                    working_directory
                        .ancestors()
                        .find(|ancestor| ancestor.join(".elements").is_dir())
                        .map(Path::to_path_buf)
                })
                .unwrap_or_else(|| working_directory.to_path_buf())
        },
        |repo| resolve_cli_path(repo, working_directory),
    )
}

fn validate_primary_workflow_operation(
    request: &arch_app::workflow_v6::WorkflowRequest,
    expected: PrimaryWorkflowOperation,
) -> Result<(), MachineError> {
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
    Ok(())
}

fn default_reconciliation_languages(
    artifact_root: &Path,
) -> Result<BTreeSet<String>, MachineError> {
    match DatasetContext::load(None, artifact_root) {
        Ok(context) => arch_app::scaffold::source_snapshot_from_model(&context.model)
            .map_err(|error| invalid(&format!("read recorded source snapshot: {error}")))
            .map(|snapshot| {
                snapshot.map_or_else(BTreeSet::new, |snapshot| {
                    snapshot.languages.into_iter().collect()
                })
            }),
        Err(error) if error.kind == arch_app::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(error) => Err(error),
    }
}

fn default_reconcile_request(
    artifact_root: &Path,
) -> Result<arch_app::workflow_v6::WorkflowRequest, MachineError> {
    let metadata_path = artifact_root.join(arch_app::change_provider::DEFAULT_PROJECT_METADATA);
    let metadata = arch_app::change_provider::load_project_metadata(&metadata_path)?;
    let languages = default_reconciliation_languages(artifact_root)?;
    let snapshot =
        arch_app::scaffold::reconciliation_snapshot_for_repository(artifact_root, &languages)
            .map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::InvalidInput,
                    format!(
                        "compute current structural snapshot for {}: {error}",
                        artifact_root.display()
                    ),
                    true,
                )
                .with_detail("repository", artifact_root.display().to_string())
            })?;
    let mut applicability = arch_schema::ApplicabilityContext {
        project_id: metadata.project_id().clone(),
        semantic_plane: Some(
            arch_schema::V6Identity::new("elements.plane/source")
                .expect("built-in semantic plane is valid"),
        ),
        repository: None,
        revision: None,
        branch: None,
        scope_element_ids: Vec::new(),
        scope_path_patterns: Vec::new(),
        language: None,
        analyzer_id: None,
        analyzer_version: None,
        build_profile: None,
        build_features: Vec::new(),
        build_target: None,
        dependency_resolution_witness: None,
        environment: None,
        configuration_witness: None,
        deployment_target: None,
        runtime_interval: None,
        extensions: BTreeMap::new(),
    };
    let observations_path = artifact_root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS);
    match arch_app::change_provider::load_v6_observation_records(&observations_path) {
        Ok(records) => {
            if let Some(observed) = records.iter().find_map(|record| match record {
                arch_schema::V6Record::ObservedElement(value)
                    if value.applicability.project_id == *metadata.project_id()
                        && value
                            .applicability
                            .semantic_plane
                            .as_ref()
                            .is_some_and(|plane| plane.as_str() == "elements.plane/source") =>
                {
                    Some(&value.applicability)
                }
                _ => None,
            }) {
                applicability = observed.clone();
                applicability.revision = Some(snapshot.snapshot_id.clone());
            }
        }
        Err(error) if error.kind == arch_app::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let evaluated_at =
        arch_schema::V6Identity::new(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true))
            .map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("construct current reconciliation timestamp: {error}"),
                    false,
                )
            })?;
    let producer_version = arch_schema::V6Identity::new(
        arch_schema::V6_RECONCILIATION_SCHEMA_VERSION,
    )
    .map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("construct reconciliation producer version: {error}"),
            false,
        )
    })?;
    Ok(arch_app::workflow_v6::WorkflowRequest {
        schema_version: arch_app::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
        role: arch_app::workflow_v6::WorkflowRole::default(),
        // The canonical CLI contract exposes complete reconciliation records;
        // callers that provide --input or --stdin still choose their own detail.
        detail: arch_app::workflow_v6::WorkflowDetail::Expert,
        page: arch_app::workflow_v6::WorkflowPageRequest::default(),
        operation: arch_app::workflow_v6::WorkflowOperationRequest::Reconcile {
            applicability,
            snapshot,
            producer_version,
            evaluated_at,
        },
    })
}

fn positional_explain_request(
    reconciliation_revision_id: String,
    options: &PrimaryExplainCli,
) -> arch_app::workflow_v6::WorkflowRequest {
    let defaults = arch_app::workflow_v6::WorkflowPageRequest::default();
    arch_app::workflow_v6::WorkflowRequest {
        schema_version: arch_app::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
        role: arch_app::workflow_v6::WorkflowRole::default(),
        detail: match options.detail.unwrap_or_default() {
            PrimaryExplainDetailCli::Concise => arch_app::workflow_v6::WorkflowDetail::Concise,
            PrimaryExplainDetailCli::Expert => arch_app::workflow_v6::WorkflowDetail::Expert,
        },
        page: arch_app::workflow_v6::WorkflowPageRequest {
            continuation: options.continuation.clone(),
            limit: options.limit.unwrap_or(defaults.limit),
            max_bytes: options.byte_budget.unwrap_or(defaults.max_bytes),
            max_tokens: options.token_budget.unwrap_or(defaults.max_tokens),
        },
        operation: arch_app::workflow_v6::WorkflowOperationRequest::ExplainViolation {
            reconciliation_revision_id,
        },
    }
}

fn load_primary_workflow_dataset(
    options: &PrimaryWorkflowArtifactsCli,
    working_directory: &Path,
) -> Result<arch_app::change_provider::LoadedV6WorkflowDataset, MachineError> {
    let artifact_root = primary_workflow_artifact_root(options, working_directory);
    let records = options.v6_records.as_deref().map_or_else(
        || artifact_root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
        |path| resolve_cli_path(path, working_directory),
    );
    let change_ledger = options.change_ledger.as_deref().map_or_else(
        || artifact_root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
        |path| resolve_cli_path(path, working_directory),
    );
    if options.v6_records.is_some() {
        arch_app::change_provider::load_v6_workflow_dataset(&records, &change_ledger)
    } else {
        arch_app::change_provider::load_composed_v6_workflow_dataset(
            &records,
            &artifact_root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
            &change_ledger,
        )
    }
}

fn execute_primary_workflow_response(
    options: &PrimaryWorkflowArtifactsCli,
    request: &arch_app::workflow_v6::WorkflowRequest,
    working_directory: &Path,
) -> Result<arch_app::workflow_v6::WorkflowResponse, MachineError> {
    let dataset = load_primary_workflow_dataset(options, working_directory)?;
    let planned = arch_app::planned_correspondence_gate::load_planned_correspondence_revisions(
        &primary_workflow_artifact_root(options, working_directory),
    )?;
    arch_app::workflow_v6::execute_unified_dataset(
        arch_app::workflow_v6::UnifiedWorkflowDataset {
            v6: arch_app::workflow_v6::WorkflowDataset {
                v6_records: &dataset.v6_records,
                change_records: &dataset.change_records,
            },
            planned_correspondences: &planned,
        },
        request,
    )
}

fn write_primary_workflow_response(
    response: &impl serde::Serialize,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    serde_json::to_writer(&mut *stdout, response).map_err(|error| {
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

#[derive(serde::Serialize)]
struct PrimaryBundleDescriptor {
    path: PathBuf,
    content_witness: arch_schema::ContentWitness,
    run_id: arch_schema::V6Identity,
    project_id: arch_schema::ProjectId,
    source_content_witness: arch_schema::ContentWitness,
    retention: &'static str,
}

impl PrimaryBundleDescriptor {
    fn new(
        stored: arch_app::reconciliation_bundle_store::StoredReconciliationBundle,
        bundle: &arch_schema::EphemeralReconciliationBundle,
    ) -> Self {
        Self {
            path: stored.path,
            content_witness: stored.content_witness,
            run_id: stored.run_id,
            project_id: stored.project_id,
            source_content_witness: bundle.source_content_witness.clone(),
            retention: stored.retention,
        }
    }

    fn loaded(path: PathBuf, bundle: &arch_schema::EphemeralReconciliationBundle) -> Self {
        Self {
            path,
            content_witness: bundle.content_witness.clone(),
            run_id: bundle.run_id.clone(),
            project_id: bundle.project_id.clone(),
            source_content_witness: bundle.source_content_witness.clone(),
            retention: "ephemeral",
        }
    }
}

#[derive(serde::Serialize)]
struct PrimaryWorkflowOutput<'a> {
    #[serde(flatten)]
    response: &'a arch_app::workflow_v6::WorkflowResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<&'a PrimaryBundleDescriptor>,
}

#[derive(serde::Serialize)]
struct PrimaryRetainedCheckpointOutput<'a> {
    schema_version: &'static str,
    operation: &'static str,
    authority: &'static str,
    canonical_path: PathBuf,
    canonical_storage_witness: &'a arch_schema::ContentWitness,
    #[serde(flatten)]
    receipt: &'a arch_app::retained_reconciliation_checkpoint_store::RetainedCheckpointReceipt,
}

fn primary_bundle_envelope_overhead(
    response: &arch_app::workflow_v6::WorkflowResponse,
    descriptor: &PrimaryBundleDescriptor,
) -> Result<usize, MachineError> {
    let response_bytes = serde_json::to_vec(response).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize workflow response for bundle accounting: {error}"),
            false,
        )
    })?;
    let output_bytes = serde_json::to_vec(&PrimaryWorkflowOutput {
        response,
        bundle: Some(descriptor),
    })
    .map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize bundled workflow response for accounting: {error}"),
            false,
        )
    })?;
    output_bytes
        .len()
        .checked_sub(response_bytes.len())
        .ok_or_else(|| {
            MachineError::new(
                arch_app::ErrorKind::Internal,
                "bundled workflow response accounting underflowed",
                false,
            )
        })
}

fn settle_primary_bundle_response(
    response: &mut arch_app::workflow_v6::WorkflowResponse,
    request: &arch_app::workflow_v6::WorkflowRequest,
    descriptor: &PrimaryBundleDescriptor,
) -> Result<(), MachineError> {
    let overhead = primary_bundle_envelope_overhead(response, descriptor)?;
    arch_app::workflow_v6::enforce_response_envelope_overhead(response, request, overhead)?;
    let actual = serde_json::to_vec(&PrimaryWorkflowOutput {
        response,
        bundle: Some(descriptor),
    })
    .map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize bundled workflow response for verification: {error}"),
            false,
        )
    })?
    .len();
    if actual != response.page.returned_bytes {
        return Err(MachineError::new(
            arch_app::ErrorKind::Internal,
            "bundled workflow response byte accounting did not converge",
            false,
        )
        .with_detail("accounted_bytes", response.page.returned_bytes.to_string())
        .with_detail("actual_bytes", actual.to_string()));
    }
    Ok(())
}

fn execute_primary_workflow(
    options: &PrimaryWorkflowArtifactsCli,
    request: &arch_app::workflow_v6::WorkflowRequest,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let response = execute_primary_workflow_response(options, request, working_directory)?;
    write_primary_workflow_response(&response, stdout)
}

fn run_primary_reconcile(
    options: &PrimaryReconcileCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    if options.working_intent {
        let request: arch_app::working_intent_workflow::WorkingIntentReconcileRequest =
            read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
        let root = primary_workflow_artifact_root(&options.artifacts, working_directory);
        let response = arch_app::working_intent_workflow::reconcile(&root, &request)?;
        return write_primary_json(&response, stdout);
    }
    if options.retain {
        return run_primary_retain(options, working_directory, stdout);
    }
    let request = if options.input.is_some() || options.stdin {
        read_primary_workflow_request(
            options.input.as_deref(),
            options.stdin,
            working_directory,
            arch_app::operation_registry::OperationId::ArchitectureReconcile,
        )?
    } else {
        default_reconcile_request(&primary_workflow_artifact_root(
            &options.artifacts,
            working_directory,
        ))?
    };
    validate_primary_workflow_operation(&request, PrimaryWorkflowOperation::Reconcile)?;
    if !options.explainable && options.bundle.is_none() {
        return execute_primary_workflow(&options.artifacts, &request, working_directory, stdout);
    }

    let dataset = load_primary_workflow_dataset(&options.artifacts, working_directory)?;
    let planned = arch_app::planned_correspondence_gate::load_planned_correspondence_revisions(
        &primary_workflow_artifact_root(&options.artifacts, working_directory),
    )?;
    let mut built = arch_app::reconciliation_bundle::build_unified_reconciliation_bundle(
        arch_app::workflow_v6::WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        },
        &planned,
        &request,
    )?;
    let stored = if let Some(path) = options.bundle.as_deref() {
        let path = resolve_cli_path(path, working_directory);
        let descriptor = PrimaryBundleDescriptor::loaded(path.clone(), &built.bundle);
        settle_primary_bundle_response(&mut built.response, &request, &descriptor)?;
        arch_app::reconciliation_bundle_store::store_reconciliation_bundle_at(&built.bundle, &path)?
    } else {
        let conservative = PrimaryBundleDescriptor::loaded(
            arch_app::reconciliation_bundle_store::default_reconciliation_bundle_path_shape()?,
            &built.bundle,
        );
        let mut preflight = built.response.clone();
        settle_primary_bundle_response(&mut preflight, &request, &conservative)?;
        arch_app::reconciliation_bundle_store::store_reconciliation_bundle(&built.bundle)?
    };
    let descriptor = PrimaryBundleDescriptor::new(stored, &built.bundle);
    settle_primary_bundle_response(&mut built.response, &request, &descriptor)?;
    write_primary_workflow_response(
        &PrimaryWorkflowOutput {
            response: &built.response,
            bundle: Some(&descriptor),
        },
        stdout,
    )
}

fn run_primary_retain(
    options: &PrimaryReconcileCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let repository_root = primary_workflow_artifact_root(&options.artifacts, working_directory);
    let bundle = if let Some(path) = options.from.as_deref() {
        let path = resolve_cli_path(path, working_directory);
        arch_app::reconciliation_bundle_store::load_reconciliation_bundle(&path).map_err(
            |error| {
                error
                    .with_detail(
                        "selected_authority",
                        "explicit_ephemeral_reconciliation_bundle",
                    )
                    .with_detail("bundle_path", path.display().to_string())
            },
        )?
    } else {
        let request = if options.input.is_some() || options.stdin {
            read_primary_workflow_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                arch_app::operation_registry::OperationId::ArchitectureReconcile,
            )?
        } else {
            default_reconcile_request(&repository_root)?
        };
        validate_primary_workflow_operation(&request, PrimaryWorkflowOperation::Reconcile)?;
        let dataset = load_primary_workflow_dataset(&options.artifacts, working_directory)?;
        let planned = arch_app::planned_correspondence_gate::load_planned_correspondence_revisions(
            &repository_root,
        )?;
        arch_app::reconciliation_bundle::build_unified_reconciliation_bundle(
            arch_app::workflow_v6::WorkflowDataset {
                v6_records: &dataset.v6_records,
                change_records: &dataset.change_records,
            },
            &planned,
            &request,
        )?
        .bundle
    };
    validate_retention_project(&repository_root, &bundle)?;
    let canonical_path = repository_root.join(arch_schema::RETAINED_RECONCILIATION_CHECKPOINT_PATH);
    let expected_source = options
        .expected_checkpoint_source_witness
        .as_deref()
        .map(|value| {
            arch_schema::ContentWitness::new(value).map_err(|error| {
                invalid(&format!(
                    "invalid --expected-checkpoint-source-witness: {error}"
                ))
            })
        })
        .transpose()?
        .map_or_else(
            || match fs::read(&canonical_path) {
                Ok(bytes) => Ok(arch_schema::compute_retained_checkpoint_source_witness(
                    &bytes,
                )),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    Ok(arch_schema::compute_retained_checkpoint_source_witness(&[]))
                }
                Err(error) => Err(MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!(
                        "read retained checkpoint source {}: {error}",
                        canonical_path.display()
                    ),
                    true,
                )
                .with_detail("path", canonical_path.display().to_string())),
            },
            Ok,
        )?;
    let receipt =
        arch_app::retained_reconciliation_checkpoint_store::retain_reconciliation_checkpoint(
            &repository_root,
            &bundle,
            &expected_source,
        )?;
    write_primary_workflow_response(
        &PrimaryRetainedCheckpointOutput {
            schema_version: "elements.retained_reconciliation_checkpoint_receipt/1.0",
            operation: "reconcile_retain",
            authority: "retained_checkpoint_revision",
            canonical_path,
            canonical_storage_witness: &receipt.source_content_witness_after,
            receipt: &receipt,
        },
        stdout,
    )
}

fn validate_retention_project(
    repository_root: &Path,
    bundle: &arch_schema::EphemeralReconciliationBundle,
) -> Result<(), MachineError> {
    let metadata_path = repository_root.join(arch_app::change_provider::DEFAULT_PROJECT_METADATA);
    let metadata = arch_app::change_provider::load_project_metadata(&metadata_path)?;
    if metadata.project_id() != &bundle.project_id {
        return Err(MachineError::new(
            arch_app::ErrorKind::Conflict,
            "selected reconciliation bundle belongs to a different Elements project",
            false,
        )
        .with_detail("repository_project_id", metadata.project_id().as_str())
        .with_detail("bundle_project_id", bundle.project_id.as_str())
        .with_detail("path", metadata_path.display().to_string()));
    }
    Ok(())
}

fn run_primary_checkpoint(
    options: &PrimaryCheckpointCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let PrimaryCheckpointCommand::List(options) = &options.command;
    let repository_root = options.repo.as_deref().map_or_else(
        || {
            arch_app::robot_impact::repository_root(working_directory)
                .or_else(|| {
                    working_directory
                        .ancestors()
                        .find(|ancestor| ancestor.join(".elements").is_dir())
                        .map(Path::to_path_buf)
                })
                .unwrap_or_else(|| working_directory.to_path_buf())
        },
        |repo| resolve_cli_path(repo, working_directory),
    );
    let defaults = arch_schema::RetainedCheckpointQueryPage::default();
    let request = arch_schema::RetainedCheckpointQueryRequest {
        view: if options.records {
            arch_schema::RetainedCheckpointQueryView::ReconciliationRecords
        } else {
            arch_schema::RetainedCheckpointQueryView::CheckpointSummaries
        },
        filters: arch_schema::RetainedCheckpointQueryFilters {
            checkpoint_revision_ids: checkpoint_v6_ids(
                &options.checkpoint_revision_ids,
                "checkpoint revision",
            )?,
            history_ids: checkpoint_v6_ids(&options.history_ids, "checkpoint history")?,
            run_ids: checkpoint_v6_ids(&options.run_ids, "checkpoint run")?,
            reconciliation_revision_ids: checkpoint_v6_ids(
                &options.reconciliation_revision_ids,
                "retained reconciliation revision",
            )?,
            ephemeral_reconciliation_revision_ids: checkpoint_v6_ids(
                &options.ephemeral_reconciliation_revision_ids,
                "ephemeral reconciliation revision",
            )?,
            planned_assertion_revision_ids: checkpoint_v6_ids(
                &options.planned_assertion_revision_ids,
                "planned assertion revision",
            )?,
            aspects: options.aspects.iter().copied().map(Into::into).collect(),
            states: options.states.iter().copied().map(Into::into).collect(),
            applicabilities: options.applicabilities.clone(),
            project_ids: options
                .project_ids
                .iter()
                .map(|value| {
                    arch_schema::ProjectId::new(value).map_err(|error| {
                        invalid(&format!("invalid checkpoint project ID {value:?}: {error}"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
            evaluated: arch_schema::RetainedCheckpointEvaluationRange {
                from: checkpoint_optional_evaluation_time(
                    options.evaluated_from.as_deref(),
                    "evaluation lower bound",
                )?,
                through: checkpoint_optional_evaluation_time(
                    options.evaluated_through.as_deref(),
                    "evaluation upper bound",
                )?,
            },
        },
        page: arch_schema::RetainedCheckpointQueryPage {
            limit: options.limit.unwrap_or(defaults.limit),
            max_bytes: options.byte_budget.unwrap_or(defaults.max_bytes),
            max_tokens: options.token_budget.unwrap_or(defaults.max_tokens),
            continuation: options.continuation.clone(),
        },
    };
    let response = arch_app::retained_reconciliation_checkpoint_query::query_retained_checkpoints(
        &repository_root,
        &request,
    )?;
    write_primary_workflow_response(&response, stdout)
}

fn checkpoint_v6_ids(
    values: &[String],
    field: &str,
) -> Result<Vec<arch_schema::V6Identity>, MachineError> {
    values
        .iter()
        .map(|value| {
            arch_schema::V6Identity::new(value)
                .map_err(|error| invalid(&format!("invalid {field} ID {value:?}: {error}")))
        })
        .collect()
}

fn checkpoint_optional_evaluation_time(
    value: Option<&str>,
    field: &str,
) -> Result<Option<arch_schema::RetainedCheckpointEvaluationTime>, MachineError> {
    value
        .map(|value| {
            arch_schema::RetainedCheckpointEvaluationTime::new(value)
                .map_err(|error| invalid(&format!("invalid {field} {value:?}: {error}")))
        })
        .transpose()
}

fn run_primary_explain(
    options: &PrimaryExplainCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    if let Some(path) = options.from.as_deref() {
        let reconciliation_revision_id =
            options.reconciliation_revision_id.clone().ok_or_else(|| {
                invalid("bundle-backed explanation requires a reconciliation revision ID")
            })?;
        let request = positional_explain_request(reconciliation_revision_id.clone(), options);
        let path = resolve_cli_path(path, working_directory);
        let bundle = arch_app::reconciliation_bundle_store::load_reconciliation_bundle(&path)?;
        let mut records = bundle.supporting_records.clone();
        records.extend(
            bundle
                .reconciliations
                .iter()
                .cloned()
                .map(arch_schema::V6Record::Reconciliation),
        );
        let mut response = arch_app::workflow_v6::execute_dataset(
            arch_app::workflow_v6::WorkflowDataset {
                v6_records: &records,
                change_records: &bundle.change_records,
            },
            &request,
        )
        .map_err(|error| {
            if error.kind != arch_app::ErrorKind::NotFound {
                return error;
            }
            MachineError::new(
                arch_app::ErrorKind::NotFound,
                format!(
                    "reconciliation revision {reconciliation_revision_id:?} is absent from the explicitly selected ephemeral bundle"
                ),
                false,
            )
            .with_detail("reconciliation_revision_id", &reconciliation_revision_id)
            .with_detail("selected_authority", "ephemeral_reconciliation_bundle")
            .with_detail("bundle_path", path.display().to_string())
            .with_detail("bundle_run_id", bundle.run_id.as_str())
            .with_detail("bundle_content_witness", bundle.content_witness.as_str())
        })?;
        let descriptor = PrimaryBundleDescriptor::loaded(path, &bundle);
        settle_primary_bundle_response(&mut response, &request, &descriptor)?;
        return write_primary_workflow_response(
            &PrimaryWorkflowOutput {
                response: &response,
                bundle: Some(&descriptor),
            },
            stdout,
        );
    }

    let request =
        if let Some(reconciliation_revision_id) = options.reconciliation_revision_id.clone() {
            positional_explain_request(reconciliation_revision_id, options)
        } else {
            read_primary_workflow_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                arch_app::operation_registry::OperationId::ArchitectureExplain,
            )?
        };
    validate_primary_workflow_operation(&request, PrimaryWorkflowOperation::ExplainViolation)?;
    if options.artifacts.v6_records.is_some() || options.artifacts.change_ledger.is_some() {
        return Err(invalid(
            "default explain accepts only canonical retained checkpoint authority; use --from for one explicit ephemeral bundle",
        ));
    }
    let repository_root = primary_workflow_artifact_root(&options.artifacts, working_directory);
    let response =
        arch_app::retained_reconciliation_checkpoint_query::explain_retained_reconciliation(
            &repository_root,
            &request,
        )?;
    write_primary_workflow_response(&response, stdout)
}

fn read_primary_gate_request<T: serde::de::DeserializeOwned>(
    input: Option<&Path>,
    stdin: bool,
    working_directory: &Path,
) -> Result<T, MachineError> {
    read_primary_gate_request_for_operation(
        input,
        stdin,
        working_directory,
        arch_app::operation_registry::OperationId::ArchitectureMutationPlan,
    )
}

fn read_primary_gate_request_for_operation<T: serde::de::DeserializeOwned>(
    input: Option<&Path>,
    stdin: bool,
    working_directory: &Path,
    operation: arch_app::operation_registry::OperationId,
) -> Result<T, MachineError> {
    let bytes = read_primary_request_bytes(
        input,
        stdin,
        working_directory,
        operation,
        "read architecture gate request",
        "architecture gate request requires --input or --stdin",
    )?;
    serde_json::from_slice(&bytes).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            format!("invalid canonical architecture gate request: {error}"),
            false,
        )
    })
}

fn read_primary_request_bytes(
    input: Option<&Path>,
    stdin: bool,
    working_directory: &Path,
    operation: arch_app::operation_registry::OperationId,
    description: &str,
    missing_input_message: &str,
) -> Result<Vec<u8>, MachineError> {
    let maximum = operation.input_limit_profile().maximum_bytes();
    let bytes = if stdin {
        arch_app::bounded_input::read(io::stdin().lock(), maximum)
    } else {
        let path = input.ok_or_else(|| invalid(missing_input_message))?;
        let path = resolve_cli_path(path, working_directory);
        arch_app::bounded_input::read_file(&path, maximum)
    };
    bytes.map_err(|mut error| {
        error.message = format!("{description}: {}", error.message);
        error
    })
}

fn primary_gate_root(repo: &Path, working_directory: &Path) -> PathBuf {
    resolve_cli_path(repo, working_directory)
}

fn write_primary_json(
    value: &impl serde::Serialize,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let json = serde_json::to_vec(value).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize canonical architecture gate response: {error}"),
            false,
        )
    })?;
    let output_bytes = json.len().saturating_add(1); // canonical responses end with one newline
    if output_bytes > arch_app::operation_registry::MAX_OPERATION_OUTPUT_BYTES {
        return Err(MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            "canonical architecture gate response exceeds the operation output bound",
            true,
        )
        .with_detail("output_bytes", output_bytes.to_string())
        .with_detail(
            "maximum_output_bytes",
            arch_app::operation_registry::MAX_OPERATION_OUTPUT_BYTES.to_string(),
        ));
    }
    io::Write::write_all(&mut *stdout, &json).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("write canonical architecture gate response: {error}"),
            true,
        )
    })?;
    io::Write::write_all(stdout, b"\n").map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("write canonical architecture gate response: {error}"),
            true,
        )
    })
}

fn parse_assertion_query_applicability(
    value: Option<&str>,
) -> Result<Option<arch_schema::ApplicabilityContext>, MachineError> {
    value
        .map(|value| {
            serde_json::from_str(value)
                .map_err(|error| invalid(&format!("invalid applicability JSON: {error}")))
        })
        .transpose()
}

fn query_continuation_witness(
    prefix: &str,
    source_content_witness: &str,
    binding: &serde_json::Value,
) -> String {
    let canonical = serde_json::json!({
        "operation": prefix,
        "source_content_witness": source_content_witness,
        "binding": binding,
    });
    let bytes = serde_json::to_vec(&canonical).expect("JSON query binding is serializable");
    format!("{:x}", Sha256::digest(bytes))
}

fn query_page_offset(
    continuation: Option<&str>,
    prefix: &str,
    source_content_witness: &str,
    binding: &serde_json::Value,
) -> Result<usize, MachineError> {
    let Some(value) = continuation else {
        return Ok(0);
    };
    let payload = value
        .strip_prefix(prefix)
        .ok_or_else(|| invalid("query continuation has the wrong operation prefix"))?;
    let (witness, offset) = payload
        .split_once(':')
        .ok_or_else(|| invalid("query continuation is missing its request witness"))?;
    let expected = query_continuation_witness(prefix, source_content_witness, binding);
    if witness != expected {
        return Err(MachineError::new(
            arch_app::ErrorKind::StaleState,
            "query continuation does not match the current authority or request filters",
            true,
        )
        .with_detail("expected_witness", expected)
        .with_detail("continuation", value));
    }
    offset
        .parse::<usize>()
        .map_err(|_| invalid("query continuation offset is invalid"))
}

fn validate_query_enum_filters<T>(values: &[String], field: &str) -> Result<(), MachineError>
where
    T: serde::de::DeserializeOwned,
{
    for value in values {
        serde_json::from_value::<T>(serde_json::Value::String(value.clone()))
            .map_err(|_| invalid(&format!("invalid {field} filter value {value:?}")))?;
    }
    Ok(())
}

fn assertion_query_filter_value<T: serde::Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn assertion_query_row_matches(
    row: &arch_app::workflow_v6::ArchitectureProjectionRow,
    options: &PrimaryAssertionQueryOptions,
) -> bool {
    options
        .parent_id
        .as_deref()
        .is_none_or(|parent| row.parent_id.as_deref() == Some(parent))
        && (options.lifecycle.is_empty()
            || row.lifecycle.is_some_and(|value| {
                options
                    .lifecycle
                    .contains(&assertion_query_filter_value(value))
            }))
        && (options.relationship_constraint.is_empty()
            || options
                .relationship_constraint
                .contains(&assertion_query_filter_value(row.relationship_constraint)))
        && (options.evidence_state.is_empty()
            || options
                .evidence_state
                .contains(&assertion_query_filter_value(
                    row.direct_conformance.evidence_state,
                ))
            || options
                .evidence_state
                .contains(&assertion_query_filter_value(
                    row.aggregate_conformance.evidence_state,
                )))
}

#[allow(clippy::too_many_lines)]
fn run_primary_assertion_query_inner(
    show_id: Option<&str>,
    options: &PrimaryAssertionQueryOptions,
    working_directory: &Path,
) -> Result<arch_protocol::ArchitectureAssertionQueryResult, MachineError> {
    validate_query_enum_filters::<arch_schema::AssertionLifecycle>(
        &options.lifecycle,
        "lifecycle",
    )?;
    validate_query_enum_filters::<arch_protocol::ArchitectureRelationshipConstraint>(
        &options.relationship_constraint,
        "relationship-constraint",
    )?;
    validate_query_enum_filters::<arch_protocol::ArchitectureEvidenceState>(
        &options.evidence_state,
        "evidence-state",
    )?;
    let root = primary_gate_root(&options.repo, working_directory);
    let dataset = arch_app::change_provider::load_composed_v6_workflow_dataset(
        &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
        &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
        &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
    )?;
    let evaluator = arch_app::workflow_v6::V6ArchitectureEvaluator::new(
        arch_app::workflow_v6::WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        },
    )?;
    let applicability = parse_assertion_query_applicability(options.applicability.as_deref())?;
    let intent_set = evaluator.rooted_intent_set_report(applicability.as_ref());
    let focus = show_id.map_or_else(|| options.assertion_ids.clone(), |id| vec![id.to_owned()]);
    let explicit_focus = show_id.is_some() || !options.assertion_ids.is_empty();
    let rows = evaluator
        .node(&focus, applicability.as_ref())
        .into_iter()
        .filter_map(|item| match item {
            arch_app::workflow_v6::WorkflowItem::ArchitectureProjection(row) => Some(row),
            _ => None,
        })
        .filter(|row| {
            explicit_focus
                || arch_app::workflow_v6::rooted_projection_row_is_visible(row, &intent_set)
        })
        .filter(|row| assertion_query_row_matches(row, options))
        .collect::<Vec<_>>();
    if let Some(id) = show_id
        && rows.iter().any(|row| row.id == id && row.presentation_only)
    {
        return Err(invalid(
            "presentation-only architecture rows cannot be focused",
        ));
    }
    if show_id.is_some() && rows.is_empty() {
        return Err(MachineError::new(
            arch_app::ErrorKind::NotFound,
            "native architecture assertion or observed row was not found",
            false,
        ));
    }
    let mut child_counts = BTreeMap::<String, (usize, usize, usize)>::new();
    for row in &rows {
        let Some(parent) = row.parent_id.as_ref() else {
            continue;
        };
        let counts = child_counts.entry(parent.clone()).or_default();
        counts.0 += 1;
        match row.presentation_kind {
            arch_app::workflow_v6::ArchitecturePresentationKind::PlannedConstraint => counts.2 += 1,
            _ => counts.1 += 1,
        }
    }
    let page_size = options
        .limit
        .unwrap_or(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
    let source_content_witness = evaluator.source_content_witness();
    let binding = serde_json::json!({
        "show_id": show_id,
        "assertion_ids": options.assertion_ids,
        "parent_id": options.parent_id,
        "applicability": options.applicability,
        "lifecycle": options.lifecycle,
        "relationship_constraint": options.relationship_constraint,
        "evidence_state": options.evidence_state,
        "limit": page_size,
    });
    let prefix = if show_id.is_some() {
        "architecture-assertion-show-v2:"
    } else {
        "architecture-assertion-list-v2:"
    };
    let offset = query_page_offset(
        options.continuation.as_deref(),
        prefix,
        source_content_witness,
        &binding,
    )?;
    if offset > rows.len() {
        return Err(invalid(
            "assertion query continuation is beyond the available rows",
        ));
    }
    let end = offset.saturating_add(page_size).min(rows.len());
    let truncated = end < rows.len();
    let page_rows = rows
        .into_iter()
        .skip(offset)
        .take(end - offset)
        .collect::<Vec<_>>();
    let raw_assertions = dataset
        .v6_records
        .iter()
        .filter_map(|record| match record {
            arch_schema::V6Record::PlannedAssertion(value) => {
                Some((value.id.to_string(), value.clone()))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let raw_observed = dataset
        .v6_records
        .iter()
        .filter_map(|record| match record {
            arch_schema::V6Record::ObservedElement(value) => {
                Some((value.revision_id.to_string(), value.clone()))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let items = page_rows
        .into_iter()
        .map(|row| {
            let raw_assertion = row
                .assertion
                .as_ref()
                .and_then(|reference| raw_assertions.get(&reference.revision_id))
                .cloned();
            let raw_observed = row
                .observed
                .as_ref()
                .and_then(|reference| raw_observed.get(&reference.revision_id))
                .cloned();
            let mut projection = serde_json::from_value::<
                arch_protocol::ArchitectureAssertionProjection,
            >(serde_json::to_value(&row).map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("serialize assertion projection: {error}"),
                    false,
                )
            })?)
            .map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("decode assertion projection: {error}"),
                    false,
                )
            })?;
            if let Some(assertion) = projection.assertion.as_ref()
                && let Some((total, constituent, constraint)) =
                    child_counts.get(&assertion.assertion_id)
            {
                projection.total_children = *total;
                projection.constituent_children = *constituent;
                projection.constraint_children = *constraint;
                projection.children_truncated = *total > 0;
            }
            Ok(arch_protocol::ArchitectureAssertionItem {
                raw_assertion,
                raw_observed,
                projection,
            })
        })
        .collect::<Result<Vec<_>, MachineError>>()?;
    Ok(arch_protocol::ArchitectureAssertionQueryResult {
        revision: 0,
        data: arch_protocol::ArchitectureAssertionQuery {
            schema_version: arch_protocol::ARCHITECTURE_ASSERTION_QUERY_SCHEMA_VERSION.into(),
            authority: "native_v6".into(),
            source_content_witness: evaluator.source_content_witness().into(),
            intent_set: Some(serde_json::to_value(intent_set).map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("serialize rooted intent-set profile: {error}"),
                    false,
                )
            })?),
            items,
        },
        next_page_token: truncated.then(|| {
            format!(
                "{}{}:{}",
                prefix,
                query_continuation_witness(prefix, source_content_witness, &binding),
                end
            )
        }),
        truncated,
    })
}

fn relationship_query_matches(
    record: &arch_schema::RelationshipTypeDefinition,
    options: &PrimaryRelationshipQueryOptions,
) -> bool {
    (options.relationship_type_ids.is_empty()
        || options
            .relationship_type_ids
            .contains(&record.relationship_type_id.to_string()))
        && (options.family_ids.is_empty()
            || options.family_ids.contains(&record.family_id.to_string()))
        && (options.lens_ids.is_empty()
            || options.lens_ids.contains(&record.default_lens.to_string()))
        && (options.source_kinds.is_empty()
            || options.source_kinds.iter().all(|kind| {
                record
                    .valid_source_kinds
                    .iter()
                    .any(|value| value.as_str() == kind)
            }))
        && (options.target_kinds.is_empty()
            || options.target_kinds.iter().all(|kind| {
                record
                    .valid_target_kinds
                    .iter()
                    .any(|value| value.as_str() == kind)
            }))
        && (options.direction.is_empty()
            || options
                .direction
                .contains(&assertion_query_filter_value(record.direction)))
        && (options.semantics.is_empty()
            || options
                .semantics
                .contains(&assertion_query_filter_value(record.semantics)))
        && (options.cardinality_semantics.is_empty()
            || options
                .cardinality_semantics
                .contains(&assertion_query_filter_value(record.cardinality_semantics)))
        && (options.provider_ids.is_empty()
            || options
                .provider_ids
                .contains(&record.provider_id.to_string()))
}

fn run_primary_relationship_query_inner(
    options: &PrimaryRelationshipQueryOptions,
    working_directory: &Path,
) -> Result<PrimaryRelationshipQueryResponse, MachineError> {
    validate_query_enum_filters::<arch_schema::RelationshipDirection>(
        &options.direction,
        "direction",
    )?;
    validate_query_enum_filters::<arch_schema::RelationshipSemantics>(
        &options.semantics,
        "semantics",
    )?;
    validate_query_enum_filters::<arch_schema::RelationshipCardinalitySemantics>(
        &options.cardinality_semantics,
        "cardinality-semantics",
    )?;
    let root = primary_gate_root(&options.repo, working_directory);
    let dataset = arch_app::change_provider::load_composed_v6_workflow_dataset(
        &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
        &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
        &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
    )?;
    let evaluator = arch_app::workflow_v6::V6ArchitectureEvaluator::new(
        arch_app::workflow_v6::WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        },
    )?;
    let mut records = dataset
        .v6_records
        .iter()
        .filter_map(|record| match record {
            arch_schema::V6Record::RelationshipType(value)
                if relationship_query_matches(value, options) =>
            {
                Some(value.clone())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    records.sort_by(|left, right| {
        left.relationship_type_id
            .cmp(&right.relationship_type_id)
            .then_with(|| left.revision.cmp(&right.revision))
            .then_with(|| left.id.cmp(&right.id))
    });
    let page_size = options
        .limit
        .unwrap_or(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
    let source_content_witness = evaluator.source_content_witness();
    let binding = serde_json::json!({
        "relationship_type_ids": options.relationship_type_ids,
        "family_ids": options.family_ids,
        "lens_ids": options.lens_ids,
        "source_kinds": options.source_kinds,
        "target_kinds": options.target_kinds,
        "direction": options.direction,
        "semantics": options.semantics,
        "cardinality_semantics": options.cardinality_semantics,
        "provider_ids": options.provider_ids,
        "limit": page_size,
    });
    let prefix = "architecture-relationship-list-v1:";
    let offset = query_page_offset(
        options.continuation.as_deref(),
        prefix,
        source_content_witness,
        &binding,
    )?;
    if offset > records.len() {
        return Err(invalid(
            "relationship query continuation is beyond the available records",
        ));
    }
    let end = offset.saturating_add(page_size).min(records.len());
    let truncated = end < records.len();
    Ok(PrimaryRelationshipQueryResponse {
        schema_version: "elements.architecture.relationship-list.response/1.0",
        authority: "native_v6",
        source_content_witness: source_content_witness.to_owned(),
        records: records
            .into_iter()
            .skip(offset)
            .take(end - offset)
            .collect(),
        next_page_token: truncated.then(|| {
            format!(
                "{prefix}{}:{end}",
                query_continuation_witness(prefix, source_content_witness, &binding)
            )
        }),
        truncated,
    })
}

fn withdrawal_target_kind(target: &arch_schema::PlannedAssertionTarget) -> &'static str {
    match target {
        arch_schema::PlannedAssertionTarget::Node { .. } => "node",
        arch_schema::PlannedAssertionTarget::Relationship { .. } => "relationship",
        arch_schema::PlannedAssertionTarget::Placement { .. } => "placement",
        arch_schema::PlannedAssertionTarget::Cardinality { .. } => "cardinality",
    }
}

fn withdrawal_candidate_revision_id(
    assertion: &arch_schema::PlannedArchitectureAssertion,
) -> arch_schema::V6Identity {
    let component = assertion
        .assertion_id
        .as_str()
        .strip_prefix("assertion:")
        .or_else(|| assertion.assertion_id.as_str().strip_prefix("plan:"))
        .unwrap_or(assertion.assertion_id.as_str());
    arch_schema::V6Identity::new(format!(
        "assertion-revision:{component}:{}",
        assertion.revision.saturating_add(1)
    ))
    .expect("candidate revision identity is valid")
}

fn run_primary_withdrawal_candidates(
    arguments: Vec<OsString>,
    working_directory: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let query_arguments = std::iter::once(arguments[0].clone())
        .chain(arguments.into_iter().skip(2))
        .collect::<Vec<_>>();
    let options = match PrimaryWithdrawalCandidatesCli::try_parse_from(query_arguments) {
        Ok(cli) => cli,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    match run_primary_withdrawal_candidates_inner(&options, working_directory) {
        Ok(response) => match write_primary_json(&response, stdout) {
            Ok(()) => ExitStatus::Success,
            Err(error) => machine_failure(stderr, error),
        },
        Err(error) => machine_failure(stderr, error),
    }
}

#[allow(clippy::too_many_lines)]
fn run_primary_withdrawal_candidates_inner(
    options: &PrimaryWithdrawalCandidatesCli,
    working_directory: &Path,
) -> Result<PrimaryWithdrawalCandidatesResponse, MachineError> {
    validate_query_enum_filters::<arch_schema::AssertionLifecycle>(
        &options.lifecycle,
        "lifecycle",
    )?;
    for value in &options.target_kinds {
        if !matches!(
            value.to_ascii_lowercase().as_str(),
            "node" | "relationship" | "placement" | "cardinality"
        ) {
            return Err(invalid(&format!(
                "invalid target-kind filter value {value:?}"
            )));
        }
    }
    let root = primary_gate_root(&options.repo, working_directory);
    let dataset = arch_app::change_provider::load_v6_workflow_dataset(
        &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
        &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
    )?;
    let evaluator = arch_app::workflow_v6::V6ArchitectureEvaluator::new(
        arch_app::workflow_v6::WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        },
    )?;
    let lifecycle_filters = options
        .lifecycle
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let target_filters = options
        .target_kinds
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let mut assertions = evaluator
        .plan(&[], None)
        .into_iter()
        .filter_map(|item| match item {
            arch_app::workflow_v6::WorkflowItem::PlannedAssertion(assertion) => Some(assertion),
            _ => None,
        })
        .filter(|assertion| {
            (lifecycle_filters.is_empty()
                || lifecycle_filters
                    .contains(&format!("{:?}", assertion.lifecycle).to_ascii_lowercase()))
                && (target_filters.is_empty()
                    || target_filters.contains(withdrawal_target_kind(&assertion.target)))
        })
        .collect::<Vec<_>>();
    assertions.sort_by(|left, right| left.assertion_id.cmp(&right.assertion_id));
    let page_size = options
        .limit
        .unwrap_or(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
    let prefix = "elements-atomic-intent-withdrawal-candidates-v2:";
    let source_content_witness =
        arch_schema::ContentWitness::new(evaluator.source_content_witness())
            .map_err(|error| invalid(&format!("invalid source content witness: {error}")))?;
    let binding = serde_json::json!({
        "lifecycle": options.lifecycle,
        "target_kinds": options.target_kinds,
        "limit": page_size,
    });
    let offset = query_page_offset(
        options.continuation.as_deref(),
        prefix,
        source_content_witness.as_str(),
        &binding,
    )?;
    if offset > assertions.len() {
        return Err(invalid(
            "withdrawal candidate continuation is beyond the available rows",
        ));
    }
    let end = offset.saturating_add(page_size).min(assertions.len());
    let truncated = end < assertions.len();
    let candidates = assertions
        .into_iter()
        .skip(offset)
        .take(end - offset)
        .map(|assertion| PrimaryWithdrawalCandidate {
            assertion_id: assertion.assertion_id.clone(),
            expected_revision_id: assertion.id.clone(),
            expected_content_witness: assertion.content_witness.clone(),
            authority_witness: source_content_witness.clone(),
            suggested_revision_id: withdrawal_candidate_revision_id(&assertion),
            lifecycle: assertion.lifecycle,
            target_kind: withdrawal_target_kind(&assertion.target),
            target: assertion.target,
        })
        .collect();
    Ok(PrimaryWithdrawalCandidatesResponse {
        schema_version: "elements.atomic-intent-withdrawal-candidates/1.0",
        authority: "native_v6",
        source_content_witness: source_content_witness.clone(),
        candidates,
        next_page_token: truncated.then(|| {
            format!(
                "{prefix}{}:{end}",
                query_continuation_witness(prefix, source_content_witness.as_str(), &binding)
            )
        }),
        truncated,
    })
}

fn query_enum_value<T: serde::Serialize>(value: T) -> String {
    assertion_query_filter_value(value)
}

fn query_applicability_state(
    actual: &arch_schema::ApplicabilityContext,
    requested: Option<&arch_schema::ApplicabilityContext>,
) -> &'static str {
    let Some(requested) = requested else {
        return "not_requested";
    };
    if actual.project_id != requested.project_id {
        "incompatible"
    } else if actual == requested {
        "current"
    } else {
        "indeterminate"
    }
}

fn query_snapshot_state(
    actual: &arch_schema::SnapshotWitness,
    requested: Option<&str>,
) -> &'static str {
    let Some(requested) = requested else {
        return "not_requested";
    };
    if actual.snapshot_id.as_str() == requested {
        "current"
    } else {
        "stale"
    }
}

fn reconciliation_snapshot_state(
    records: &[arch_schema::V6Record],
    requested: &arch_schema::SnapshotWitness,
) -> &'static str {
    let mut current_snapshots =
        BTreeMap::<String, (&str, &str, &str, &str, &arch_schema::SnapshotWitness)>::new();
    for (id, revision, recorded_at, witness, snapshot) in
        records.iter().filter_map(|record| match record {
            arch_schema::V6Record::ObservedElement(value) => Some((
                value.id.as_str(),
                value.revision_id.as_str(),
                value.recorded_at.as_str(),
                value.content_witness.as_str(),
                &value.snapshot,
            )),
            arch_schema::V6Record::ObservedRelationship(value) => Some((
                value.id.as_str(),
                value.revision_id.as_str(),
                value.recorded_at.as_str(),
                value.content_witness.as_str(),
                &value.snapshot,
            )),
            arch_schema::V6Record::ObservationCoverage(value) => Some((
                value.coverage_id.as_str(),
                value.revision_id.as_str(),
                value.recorded_at.as_str(),
                value.content_witness.as_str(),
                &value.snapshot,
            )),
            _ => None,
        })
    {
        current_snapshots
            .entry(id.to_owned())
            .and_modify(|current| {
                if (recorded_at, revision, witness) > (current.2, current.1, current.3) {
                    *current = (id, revision, recorded_at, witness, snapshot);
                }
            })
            .or_insert((id, revision, recorded_at, witness, snapshot));
    }
    if current_snapshots.is_empty() {
        "indeterminate"
    } else if current_snapshots
        .values()
        .all(|(_, _, _, _, snapshot)| *snapshot == requested)
    {
        "current"
    } else {
        "stale"
    }
}

fn run_primary_query(
    arguments: Vec<OsString>,
    working_directory: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    if arguments.len() < 3
        || arguments
            .get(2)
            .is_some_and(|argument| argument == "--help" || argument == "-h")
    {
        let _ = write!(
            stdout,
            "Manage bounded native observation and reconciliation queries\n\nUsage: elr query <COMMAND> [OPTIONS]\n\nCommands:\n  observation-coverage  Query exact observation coverage records\n  reconciliation        Query exact retained reconciliation records\n\nOptions:\n  -h, --help  Print this help\n"
        );
        return ExitStatus::Success;
    }
    let Some(kind) = arguments
        .get(2)
        .and_then(|argument| argument.to_str())
        .map(str::to_owned)
    else {
        return mutation_error(
            stderr,
            "query requires observation-coverage or reconciliation",
        );
    };
    let query_arguments = std::iter::once(arguments[0].clone())
        .chain(arguments.into_iter().skip(3))
        .collect::<Vec<_>>();
    match kind.as_str() {
        "observation-coverage" => {
            let cli = match PrimaryObservationCoverageQueryCommand::try_parse_from(query_arguments)
            {
                Ok(cli) => cli,
                Err(error) => return clap_status(&error, stdout, stderr),
            };
            match run_primary_observation_coverage_query_inner(&cli.query, working_directory) {
                Ok(response) => match write_primary_json(&response, stdout) {
                    Ok(()) => ExitStatus::Success,
                    Err(error) => machine_failure(stderr, error),
                },
                Err(error) => machine_failure(stderr, error),
            }
        }
        "reconciliation" => {
            let cli = match PrimaryReconciliationQueryCommand::try_parse_from(query_arguments) {
                Ok(cli) => cli,
                Err(error) => return clap_status(&error, stdout, stderr),
            };
            match run_primary_reconciliation_query_inner(&cli.query, working_directory) {
                Ok(response) => match write_primary_json(&response, stdout) {
                    Ok(()) => ExitStatus::Success,
                    Err(error) => machine_failure(stderr, error),
                },
                Err(error) => machine_failure(stderr, error),
            }
        }
        _ => mutation_error(stderr, &format!("unknown query command {kind:?}")),
    }
}

#[allow(clippy::too_many_lines)]
fn run_primary_observation_coverage_query_inner(
    options: &PrimaryObservationCoverageQueryCli,
    working_directory: &Path,
) -> Result<PrimaryObservationCoverageResponse, MachineError> {
    validate_query_enum_filters::<arch_schema::CoverageState>(&options.states, "state")?;
    let root = primary_gate_root(&options.repo, working_directory);
    let dataset = arch_app::change_provider::load_composed_v6_workflow_dataset(
        &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
        &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
        &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
    )?;
    let evaluator = arch_app::workflow_v6::V6ArchitectureEvaluator::new(
        arch_app::workflow_v6::WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        },
    )?;
    let requested_applicability =
        parse_assertion_query_applicability(options.applicability.as_deref())?;
    let coverage_ids = options
        .coverage_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let relationship_type_ids = options
        .relationship_type_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let state_filters = options
        .states
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let mut items = dataset
        .v6_records
        .iter()
        .filter_map(|record| match record {
            arch_schema::V6Record::ObservationCoverage(value) => Some(value),
            _ => None,
        })
        .filter(|record| {
            (coverage_ids.is_empty() || coverage_ids.contains(record.coverage_id.as_str()))
                && (relationship_type_ids.is_empty()
                    || record
                        .relationship_type_id
                        .as_ref()
                        .is_some_and(|id| relationship_type_ids.contains(id.as_str())))
                && (state_filters.is_empty()
                    || state_filters.contains(&query_enum_value(record.state)))
                && (options
                    .snapshot_id
                    .as_deref()
                    .is_none_or(|snapshot| record.snapshot.snapshot_id.as_str() == snapshot))
                && query_applicability_state(
                    &record.applicability,
                    requested_applicability.as_ref(),
                ) != "incompatible"
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| left.revision_id.cmp(&right.revision_id));
    let page_size = options
        .limit
        .unwrap_or(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
    let prefix = "elements-observation-coverage-query-v2:";
    let source_content_witness =
        arch_schema::ContentWitness::new(evaluator.source_content_witness())
            .map_err(|error| invalid(&format!("invalid source content witness: {error}")))?;
    let binding = serde_json::json!({
        "coverage_ids": options.coverage_ids,
        "relationship_type_ids": options.relationship_type_ids,
        "states": options.states,
        "snapshot_id": options.snapshot_id,
        "applicability": options.applicability,
        "limit": page_size,
    });
    let offset = query_page_offset(
        options.continuation.as_deref(),
        prefix,
        source_content_witness.as_str(),
        &binding,
    )?;
    if offset > items.len() {
        return Err(invalid(
            "observation coverage continuation is beyond the available rows",
        ));
    }
    let end = offset.saturating_add(page_size).min(items.len());
    let truncated = end < items.len();
    let result = items
        .into_iter()
        .skip(offset)
        .take(end - offset)
        .map(|record| PrimaryObservationCoverageItem {
            snapshot_state: query_snapshot_state(&record.snapshot, options.snapshot_id.as_deref()),
            applicability_state: query_applicability_state(
                &record.applicability,
                requested_applicability.as_ref(),
            ),
            record: record.clone(),
        })
        .collect();
    Ok(PrimaryObservationCoverageResponse {
        schema_version: "elements.architecture.observation-coverage-list.response/1.0",
        authority: "native_v6_observations",
        source_content_witness: source_content_witness.clone(),
        items: result,
        next_page_token: truncated.then(|| {
            format!(
                "{prefix}{}:{end}",
                query_continuation_witness(prefix, source_content_witness.as_str(), &binding)
            )
        }),
        truncated,
    })
}

#[allow(clippy::too_many_lines)]
fn run_primary_reconciliation_query_inner(
    options: &PrimaryReconciliationQueryCli,
    working_directory: &Path,
) -> Result<arch_protocol::ArchitectureReconciliationListResult, MachineError> {
    validate_query_enum_filters::<arch_schema::ReconciliationAspect>(&options.aspects, "aspect")?;
    validate_query_enum_filters::<arch_schema::ReconciliationState>(&options.states, "state")?;
    let root = primary_gate_root(&options.repo, working_directory);
    let dataset = arch_app::change_provider::load_composed_v6_workflow_dataset(
        &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
        &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
        &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
    )?;
    let evaluator = arch_app::workflow_v6::V6ArchitectureEvaluator::new(
        arch_app::workflow_v6::WorkflowDataset {
            v6_records: &dataset.v6_records,
            change_records: &dataset.change_records,
        },
    )?;
    let requested_applicability =
        parse_assertion_query_applicability(options.applicability.as_deref())?;
    let revision_ids = options
        .revision_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let planned_ids = options
        .planned_assertion_revision_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let aspect_filters = options
        .aspects
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let state_filters = options
        .states
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let mut items = dataset
        .v6_records
        .iter()
        .filter_map(|record| match record {
            arch_schema::V6Record::Reconciliation(value) => Some(value),
            _ => None,
        })
        .filter(|record| {
            (revision_ids.is_empty() || revision_ids.contains(record.revision_id.as_str()))
                && (planned_ids.is_empty()
                    || planned_ids.contains(record.planned_assertion_revision_id.as_str()))
                && (aspect_filters.is_empty()
                    || aspect_filters.contains(&query_enum_value(record.aspect)))
                && (state_filters.is_empty()
                    || state_filters.contains(&query_enum_value(record.state)))
                && query_applicability_state(
                    &record.applicability,
                    requested_applicability.as_ref(),
                ) != "incompatible"
        })
        .map(|record| arch_protocol::ArchitectureReconciliationItem {
            snapshot_state: reconciliation_snapshot_state(&dataset.v6_records, &record.snapshot)
                .into(),
            applicability_state: query_applicability_state(
                &record.applicability,
                requested_applicability.as_ref(),
            )
            .into(),
            record: record.clone(),
            hard_gate: matches!(
                record.state,
                arch_schema::ReconciliationState::Satisfied
                    | arch_schema::ReconciliationState::Missing
                    | arch_schema::ReconciliationState::Violated
                    | arch_schema::ReconciliationState::Ambiguous
            ),
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| left.record.revision_id.cmp(&right.record.revision_id));
    let page_size = options
        .limit
        .unwrap_or(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
    let prefix = "elements-reconciliation-query-v2:";
    let source_content_witness =
        arch_schema::ContentWitness::new(evaluator.source_content_witness())
            .map_err(|error| invalid(&format!("invalid source content witness: {error}")))?;
    let binding = serde_json::json!({
        "revision_ids": options.revision_ids,
        "planned_assertion_revision_ids": options.planned_assertion_revision_ids,
        "aspects": options.aspects,
        "states": options.states,
        "applicability": options.applicability,
        "limit": page_size,
    });
    let offset = query_page_offset(
        options.continuation.as_deref(),
        prefix,
        source_content_witness.as_str(),
        &binding,
    )?;
    if offset > items.len() {
        return Err(invalid(
            "reconciliation continuation is beyond the available rows",
        ));
    }
    let end = offset.saturating_add(page_size).min(items.len());
    let truncated = end < items.len();
    Ok(arch_protocol::ArchitectureReconciliationListResult {
        revision: 0,
        authority: "native_v6".into(),
        source_content_witness: source_content_witness.to_string(),
        items: items.into_iter().skip(offset).take(end - offset).collect(),
        next_page_token: truncated.then(|| {
            format!(
                "{prefix}{}:{end}",
                query_continuation_witness(prefix, source_content_witness.as_str(), &binding)
            )
        }),
        truncated,
    })
}

fn run_primary_plan(
    options: &PrimaryPlanCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request = if options.node_id.is_some() {
        build_primary_node_request(options)?
    } else {
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?
    };
    if options.emit_request {
        return write_primary_json(&request, stdout);
    }
    let root = primary_gate_root(&options.repo, working_directory);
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
    if !options.ephemeral {
        arch_app::architecture_decision_gate::retain_plan(&root, &plan)?;
    }
    write_primary_json(&plan, stdout)
}

fn build_primary_node_request(
    options: &PrimaryPlanCli,
) -> Result<PrimaryArchitecturePlanRequest, MachineError> {
    let node_id = options
        .node_id
        .as_deref()
        .ok_or_else(|| invalid("node proposal requires --node-id"))?;
    let recorded_at = options
        .recorded_at
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
    let node_name = options
        .node_name
        .clone()
        .unwrap_or_else(|| node_id.to_owned());
    let rationale = options
        .rationale
        .clone()
        .unwrap_or_else(|| format!("Propose node {node_name}"));
    let value = serde_json::json!({
        "operation": "proposal",
        "attribution": {
            "revision_id": initial_assertion_revision_id(node_id),
            "recorded_at": recorded_at,
            "provenance": {"kind": "declared", "actor": options.actor}
        },
        "proposal": {
            "assertion_id": node_id,
            "project_id": options.project_id,
            "applicability": {
                "project_id": options.project_id,
                "semantic_plane": "semantic"
            },
            "rationale": rationale,
            "target": {
                "kind": "node",
                "name": node_name,
                "element_kind": options.element_kind,
                "direct_realization": options.direct_realization.as_str()
            }
        }
    });
    arch_app::architecture_request::parse_request(&value).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            format!("invalid canonical node proposal: {error}"),
            false,
        )
    })
}

fn run_primary_batch_plan(
    options: &PrimaryPlanCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request: PrimaryBatchPlanRequest =
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
    let root = primary_gate_root(&options.repo, working_directory);
    let selections = request
        .selections
        .into_iter()
        .map(
            |selection| arch_app::planned_assertion_workflow::BatchAcceptanceSelection {
                assertion_id: selection.assertion_id,
                revision_id: selection.revision_id,
                content_witness: selection.content_witness,
                attribution: selection.attribution.into(),
                review: selection.review.into(),
            },
        )
        .collect();
    let plan = arch_app::architecture_decision_gate::plan_batch_acceptance(&root, selections)?;
    if !options.ephemeral {
        arch_app::architecture_decision_gate::retain_batch_plan(&root, &plan)?;
    }
    write_primary_json(&plan, stdout)
}

fn run_primary_batch_approve(
    options: &PrimaryApproveCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let root = primary_gate_root(&options.repo, working_directory);
    let request = if let Some(digest) = options.plan_digest.as_deref() {
        let digest = arch_schema::ContentWitness::new(digest)
            .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
        let attribution = resolved_gate_attribution(
            &root,
            arch_app::attribution::AttributionOperation::Decision,
            options.actor.clone(),
            options.decided_at.clone(),
            None,
        )?;
        PrimaryBatchDecisionRequest {
            plan: arch_app::architecture_decision_gate::retained_batch_plan(&root, &digest)?,
            decision: options.decision.unwrap_or_default().into(),
            actor: attribution.actor,
            reason: options
                .reason
                .clone()
                .ok_or_else(|| invalid("digest approval requires --reason"))?,
            decided_at: attribution.timestamp,
        }
    } else {
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?
    };
    arch_app::architecture_decision_gate::retain_batch_plan(&root, &request.plan)?;
    let response = arch_app::architecture_decision_gate::record_batch_decision(
        &root,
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

fn run_primary_batch_apply(
    options: &PrimaryApplyCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let root = primary_gate_root(&options.repo, working_directory);
    let request = if let Some(digest) = options.plan_digest.as_deref() {
        let digest = arch_schema::ContentWitness::new(digest)
            .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
        let attribution = resolved_gate_attribution(
            &root,
            arch_app::attribution::AttributionOperation::Application,
            options.actor.clone(),
            None,
            options.applied_at.clone(),
        )?;
        PrimaryBatchApplyRequest {
            plan: arch_app::architecture_decision_gate::retained_batch_plan(&root, &digest)?,
            actor: attribution.actor,
            applied_at: attribution.timestamp,
        }
    } else {
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?
    };
    arch_app::architecture_decision_gate::retain_batch_plan(&root, &request.plan)?;
    let response = arch_app::architecture_decision_gate::apply_approved_batch(
        &root,
        &request.plan,
        &arch_app::architecture_decision_gate::ArchitectureApplyInput {
            actor: request.actor,
            applied_at: request.applied_at,
        },
    )?;
    write_primary_json(&response, stdout)
}

fn run_primary_changeset_plan(
    options: &PrimaryPlanCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request: arch_app::architecture_changeset::ArchitectureChangesetRequest =
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
    let root = primary_gate_root(&options.repo, working_directory);
    let plan = arch_app::architecture_changeset::plan_changeset(&root, request.members)?;
    write_primary_json(&plan, stdout)
}

fn run_primary_changeset_apply(
    options: &PrimaryAtomicApplyCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let plan: arch_app::architecture_changeset::ArchitectureChangesetPlan =
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
    let root = primary_gate_root(&options.repo, working_directory);
    let response = arch_app::architecture_changeset::apply_changeset(&root, &plan)?;
    write_primary_json(&response, stdout)
}

fn run_primary_intent_addition_plan(
    options: &PrimaryPlanCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request = if options.node_id.is_some() {
        build_primary_atomic_addition_request(options)?
    } else if options.placement_id.is_some() {
        build_primary_atomic_placement_addition_request(options)?
    } else {
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?
    };
    if options.emit_request {
        return write_primary_json(&request, stdout);
    }
    let root = primary_gate_root(&options.repo, working_directory);
    let plan = arch_app::atomic_intent_addition::plan_addition(&root, request)?;
    write_primary_json(&plan, stdout)
}

fn run_primary_intent_addition_apply(
    options: &PrimaryAtomicApplyCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let plan: arch_app::atomic_intent_addition::AtomicIntentAdditionPlan =
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
    let root = primary_gate_root(&options.repo, working_directory);
    let response = arch_app::atomic_intent_addition::apply_addition(&root, &plan)?;
    write_primary_json(&response, stdout)
}

#[derive(Clone, Copy)]
enum PrimaryIntentSetOperation {
    AddRootPlan,
    ReplacePlan,
    AsBuiltBootstrapPlan,
    RetainPlan,
    Approve,
    Apply,
}

impl PrimaryIntentSetOperation {
    const fn operation_id(self) -> arch_app::operation_registry::OperationId {
        match self {
            Self::AddRootPlan => {
                arch_app::operation_registry::OperationId::ArchitectureIntentSetAddRootPlan
            }
            Self::ReplacePlan => {
                arch_app::operation_registry::OperationId::ArchitectureIntentSetReplacePlan
            }
            Self::AsBuiltBootstrapPlan => {
                arch_app::operation_registry::OperationId::ArchitectureAsBuiltBootstrapPlan
            }
            Self::RetainPlan => {
                arch_app::operation_registry::OperationId::ArchitectureIntentSetTransactionPlan
            }
            Self::Approve => {
                arch_app::operation_registry::OperationId::ArchitectureIntentSetTransactionApprove
            }
            Self::Apply => {
                arch_app::operation_registry::OperationId::ArchitectureIntentSetTransactionApply
            }
        }
    }
}

fn run_primary_intent_set_command(
    operation: PrimaryIntentSetOperation,
    options: &PrimaryAtomicApplyCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let root = primary_gate_root(&options.repo, working_directory);
    let operation_id = operation.operation_id();
    match operation {
        PrimaryIntentSetOperation::AddRootPlan => {
            let request = read_primary_gate_request_for_operation(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                operation_id,
            )?;
            write_primary_json(
                &arch_app::intent_set_add_root::plan_add_root(&root, &request)?,
                stdout,
            )
        }
        PrimaryIntentSetOperation::ReplacePlan => {
            let request = read_primary_gate_request_for_operation(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                operation_id,
            )?;
            write_primary_json(
                &arch_app::intent_set_replace::plan_replace(&root, &request)?,
                stdout,
            )
        }
        PrimaryIntentSetOperation::AsBuiltBootstrapPlan => {
            let request = read_primary_gate_request_for_operation(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                operation_id,
            )?;
            write_primary_json(
                &arch_app::as_built_bootstrap::plan_as_built_bootstrap_request(&root, &request)?,
                stdout,
            )
        }
        PrimaryIntentSetOperation::RetainPlan => {
            let plan: arch_schema::IntentSetTransactionPlan =
                read_primary_gate_request_for_operation(
                    options.input.as_deref(),
                    options.stdin,
                    working_directory,
                    operation_id,
                )?;
            arch_app::intent_set_transaction_gate::retain_plan(&root, &plan)?;
            write_primary_json(&plan, stdout)
        }
        PrimaryIntentSetOperation::Approve => {
            let request: PrimaryIntentSetDecisionRequest = read_primary_gate_request_for_operation(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                operation_id,
            )?;
            let input = arch_app::intent_set_transaction_gate::IntentSetDecisionInput {
                decision: request.decision,
                actor: request.actor,
                reason: request.reason,
                decided_at: request.decided_at,
            };
            write_primary_json(
                &arch_app::intent_set_transaction_gate::record_decision(
                    &root,
                    &request.plan,
                    input,
                )?,
                stdout,
            )
        }
        PrimaryIntentSetOperation::Apply => {
            let request: PrimaryIntentSetApplyRequest = read_primary_gate_request_for_operation(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                operation_id,
            )?;
            let input = arch_app::intent_set_transaction_gate::IntentSetApplyInput {
                actor: request.actor,
                applied_at: request.applied_at,
            };
            write_primary_json(
                &arch_app::intent_set_transaction_gate::apply_approved(
                    &root,
                    &request.plan,
                    &input,
                )?,
                stdout,
            )
        }
    }
}

fn run_primary_intent_withdrawal_plan(
    options: &PrimaryWithdrawalPlanCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let request = if options.assertion_id.is_some() {
        build_primary_atomic_withdrawal_request(options)?
    } else {
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?
    };
    if options.emit_request {
        return write_primary_json(&request, stdout);
    }
    let root = primary_gate_root(&options.repo, working_directory);
    let plan = arch_app::atomic_intent_withdrawal::plan_withdrawal(&root, request)?;
    write_primary_json(&plan, stdout)
}

fn build_primary_atomic_addition_request(
    options: &PrimaryPlanCli,
) -> Result<arch_app::atomic_intent_addition::AtomicIntentAdditionRequest, MachineError> {
    let node_id = options
        .node_id
        .as_deref()
        .ok_or_else(|| invalid("addition builder requires --node-id"))?;
    let recorded_at = options
        .recorded_at
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
    let node_name = options
        .node_name
        .clone()
        .unwrap_or_else(|| node_id.to_owned());
    serde_json::from_value(serde_json::json!({
        "schema_version": arch_app::atomic_intent_addition::ATOMIC_INTENT_ADDITION_SCHEMA_VERSION,
        "proposals": [{
            "assertion_id": node_id,
            "revision_id": initial_assertion_revision_id(node_id),
            "recorded_at": recorded_at,
            "project_id": options.project_id,
            "applicability": {"project_id": options.project_id, "semantic_plane": "semantic"},
            "provenance": {"kind": "declared", "actor": options.actor},
            "rationale": options.rationale.clone().unwrap_or_else(|| format!("Propose node {node_name}")),
            "target": {"kind": "node", "name": node_name, "element_kind": options.element_kind, "direct_realization": options.direct_realization.as_str()},
            "realization_work_refs": []
        }],
        "correspondences": []
    })).map_err(|error| invalid(&format!("invalid atomic addition builder request: {error}")))
}

fn build_primary_atomic_placement_addition_request(
    options: &PrimaryPlanCli,
) -> Result<arch_app::atomic_intent_addition::AtomicIntentAdditionRequest, MachineError> {
    let placement_id = options
        .placement_id
        .as_deref()
        .ok_or_else(|| invalid("placement builder requires --placement-id"))?;
    let ancestor_id = options
        .placement_ancestor_id
        .as_deref()
        .ok_or_else(|| invalid("placement builder requires --placement-ancestor-id"))?;
    let descendant_id = options
        .placement_descendant_id
        .as_deref()
        .ok_or_else(|| invalid("placement builder requires --placement-descendant-id"))?;
    let recorded_at = options
        .recorded_at
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
    serde_json::from_value(serde_json::json!({
        "schema_version": arch_app::atomic_intent_addition::ATOMIC_INTENT_ADDITION_SCHEMA_VERSION,
        "proposals": [{
            "assertion_id": placement_id,
            "revision_id": initial_assertion_revision_id(placement_id),
            "recorded_at": recorded_at,
            "project_id": options.project_id,
            "applicability": {"project_id": options.project_id, "semantic_plane": "semantic"},
            "provenance": {"kind": "declared", "actor": options.actor},
            "rationale": options.rationale.clone().unwrap_or_else(|| format!("Propose placement {ancestor_id} -> {descendant_id}")),
            "target": {
                "kind": "placement",
                "ancestor": {"planned_element_id": ancestor_id},
                "descendant": {"planned_element_id": descendant_id},
                "match": options.placement_match.as_str(),
                "composition_type_ids": options.placement_composition_type_ids,
            },
            "realization_work_refs": []
        }],
        "correspondences": []
    }))
    .map_err(|error| invalid(&format!("invalid atomic placement builder request: {error}")))
}

fn initial_assertion_revision_id(assertion_id: &str) -> String {
    let identity_component = assertion_id.strip_prefix("plan:").unwrap_or(assertion_id);
    format!("assertion-revision:{identity_component}:1")
}

fn build_primary_atomic_withdrawal_request(
    options: &PrimaryWithdrawalPlanCli,
) -> Result<arch_app::atomic_intent_withdrawal::AtomicIntentWithdrawalRequest, MachineError> {
    let assertion_id = options
        .assertion_id
        .as_deref()
        .ok_or_else(|| invalid("withdrawal builder requires --assertion-id"))?;
    let required = |value: &Option<String>, flag: &str| {
        value
            .clone()
            .ok_or_else(|| invalid(&format!("withdrawal builder requires {flag}")))
    };
    let recorded_at = options
        .recorded_at
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
    serde_json::from_value(serde_json::json!({
        "schema_version": arch_app::atomic_intent_withdrawal::ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION,
        "withdrawals": [{
            "assertion_id": assertion_id,
            "expected_revision_id": required(&options.expected_revision_id, "--expected-revision-id")?,
            "expected_content_witness": required(&options.expected_content_witness, "--expected-content-witness")?,
            "revision_id": required(&options.revision_id, "--revision-id")?,
            "recorded_at": recorded_at,
            "provenance": {"kind": "declared", "actor": options.actor},
            "actor": options.actor,
            "authority_witness": required(&options.authority_witness, "--authority-witness")?,
            "rationale": options.rationale.clone().unwrap_or_else(|| format!("withdrawal:{assertion_id}"))
        }],
        "expansion": []
    })).map_err(|error| invalid(&format!("invalid atomic withdrawal builder request: {error}")))
}

fn run_primary_intent_withdrawal_apply(
    options: &PrimaryAtomicApplyCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let plan: arch_app::atomic_intent_withdrawal::AtomicIntentWithdrawalPlan =
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
    let root = primary_gate_root(&options.repo, working_directory);
    let response = arch_app::atomic_intent_withdrawal::apply_withdrawal(&root, &plan)?;
    write_primary_json(&response, stdout)
}

fn run_primary_approve(
    options: &PrimaryApproveCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let root = primary_gate_root(&options.repo, working_directory);
    let request = if let Some(plan_digest) = options.plan_digest.as_deref() {
        let plan_digest = arch_schema::ContentWitness::new(plan_digest)
            .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
        let plan = arch_app::architecture_decision_gate::retained_plan(&root, &plan_digest)?;
        let attribution = resolved_gate_attribution(
            &root,
            arch_app::attribution::AttributionOperation::Decision,
            options.actor.clone(),
            options.decided_at.clone(),
            None,
        )?;
        PrimaryArchitectureDecisionRequest {
            plan,
            decision: options.decision.unwrap_or_default().into(),
            actor: attribution.actor,
            reason: options
                .reason
                .clone()
                .ok_or_else(|| invalid("digest approval requires --reason"))?,
            decided_at: attribution.timestamp,
        }
    } else {
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?
    };
    arch_app::architecture_decision_gate::retain_plan(&root, &request.plan)?;
    let response = arch_app::architecture_decision_gate::record_decision(
        &root,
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
    options: &PrimaryApplyCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let root = primary_gate_root(&options.repo, working_directory);
    let request = if let Some(plan_digest) = options.plan_digest.as_deref() {
        let plan_digest = arch_schema::ContentWitness::new(plan_digest)
            .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
        let plan = arch_app::architecture_decision_gate::retained_plan(&root, &plan_digest)?;
        let attribution = resolved_gate_attribution(
            &root,
            arch_app::attribution::AttributionOperation::Application,
            options.actor.clone(),
            None,
            options.applied_at.clone(),
        )?;
        PrimaryArchitectureApplyRequest {
            plan,
            actor: attribution.actor,
            applied_at: attribution.timestamp,
        }
    } else {
        read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?
    };
    arch_app::architecture_decision_gate::retain_plan(&root, &request.plan)?;
    let response = arch_app::architecture_decision_gate::apply_approved(
        &root,
        &request.plan,
        &arch_app::architecture_decision_gate::ArchitectureApplyInput {
            actor: request.actor,
            applied_at: request.applied_at,
        },
    )?;
    write_primary_json(&response, stdout)
}

#[allow(clippy::too_many_lines)]
fn build_primary_planned_correspondence_template(
    options: &PrimaryPlannedCorrespondenceTemplateCli,
    working_directory: &Path,
) -> Result<arch_schema::PlannedCorrespondenceRevision, MachineError> {
    let identity = |value: &str, flag: &str| {
        arch_schema::V6Identity::new(value)
            .map_err(|error| invalid(&format!("invalid {flag}: {error}")))
    };
    let project_id = arch_schema::ProjectId::new(options.project_id.clone())
        .map_err(|error| invalid(&format!("invalid --project-id: {error}")))?;
    if options.planned_assertion_revision_id.is_some()
        != options.planned_assertion_witness.is_some()
    {
        return Err(invalid(
            "--planned-assertion-revision-id and --planned-assertion-witness must be supplied together",
        ));
    }
    let (planned_assertion_revision_id, planned_assertion_witness) = match (
        options.planned_assertion_revision_id.as_deref(),
        options.planned_assertion_witness.as_deref(),
    ) {
        (Some(revision_id), Some(witness)) => (
            Some(identity(revision_id, "--planned-assertion-revision-id")?),
            Some(arch_schema::ContentWitness::new(witness).map_err(|error| {
                invalid(&format!("invalid --planned-assertion-witness: {error}"))
            })?),
        ),
        (None, None) => {
            let root = resolve_cli_path(&options.repo, working_directory);
            let loaded = arch_app::change_provider::load_v6_workflow_dataset(
                &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
                &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
            )?;
            let histories =
                elements_core::planned_assertions::RetainedAssertions::try_from_records(
                    loaded
                        .v6_records
                        .into_iter()
                        .filter_map(|record| match record {
                            arch_schema::V6Record::PlannedAssertion(value) => Some(value),
                            _ => None,
                        }),
                )
                .map_err(|error| invalid(&format!("load planned assertion history: {error}")))?;
            let assertion_id = identity(&options.planned_assertion_id, "--planned-assertion-id")?;
            let assertion = histories.current(assertion_id.as_str()).ok_or_else(|| {
                invalid(&format!(
                    "no current planned assertion found for {}",
                    assertion_id.as_str()
                ))
            })?;
            if assertion.project_id != project_id {
                return Err(invalid(
                    "planned correspondence template requires a current assertion in the requested project",
                ));
            }
            match assertion.lifecycle {
                arch_schema::AssertionLifecycle::Accepted => (
                    Some(assertion.id.clone()),
                    Some(assertion.content_witness.clone()),
                ),
                arch_schema::AssertionLifecycle::Proposed
                | arch_schema::AssertionLifecycle::Deferred => (None, None),
                arch_schema::AssertionLifecycle::Withdrawn
                | arch_schema::AssertionLifecycle::NotApplicable
                | arch_schema::AssertionLifecycle::Superseded => {
                    return Err(invalid(
                        "planned correspondence template cannot target a terminal current assertion",
                    ));
                }
            }
        }
        _ => unreachable!("paired assertion anchor options were checked above"),
    };
    let element_kind = identity(&options.element_kind, "--element-kind")?;
    let target_path = identity(&options.path, "--path")?;
    let language = options
        .language
        .as_deref()
        .map(|value| identity(value, "--language"))
        .transpose()?;
    let transition = match options.transition_kind {
        None => {
            if options.group_id.is_some()
                || options.source_path.is_some()
                || options.source_kind.is_some()
                || options.source_language.is_some()
                || !options.additional_source_paths.is_empty()
                || options.legacy_source_policy.is_some()
                || options.identity_policy.is_some()
                || !options.expected_output_paths.is_empty()
            {
                return Err(invalid(
                    "transition fields require --transition-kind move, split, or merge",
                ));
            }
            None
        }
        Some(kind) => {
            let group_id = options
                .group_id
                .as_deref()
                .ok_or_else(|| invalid("transition requires --group-id"))
                .and_then(|value| identity(value, "--group-id"))?;
            let source_path = options
                .source_path
                .as_deref()
                .ok_or_else(|| invalid("transition requires --source-path"))
                .and_then(|value| identity(value, "--source-path"))?;
            let source_kind = options.source_kind.as_deref().map_or_else(
                || Ok(element_kind.clone()),
                |value| identity(value, "--source-kind"),
            )?;
            let source_language = options.source_language.as_deref().map_or_else(
                || Ok(language.clone()),
                |value| identity(value, "--source-language").map(Some),
            )?;
            let additional_sources = options
                .additional_source_paths
                .iter()
                .map(|value| {
                    identity(value, "--additional-source-path").map(|repo_relative_path| {
                        arch_schema::PlannedSourceMatch {
                            element_kind: source_kind.clone(),
                            repo_relative_path,
                            language: source_language.clone(),
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let expected_output_paths = options
                .expected_output_paths
                .iter()
                .map(|value| identity(value, "--expected-output-path"))
                .collect::<Result<Vec<_>, _>>()?;
            Some(arch_schema::PlannedCorrespondenceTransition {
                kind: match kind {
                    PrimaryPlannedTransitionKindCli::Move => {
                        arch_schema::PlannedCorrespondenceTransitionKind::Move
                    }
                    PrimaryPlannedTransitionKindCli::Split => {
                        arch_schema::PlannedCorrespondenceTransitionKind::Split
                    }
                    PrimaryPlannedTransitionKindCli::Merge => {
                        arch_schema::PlannedCorrespondenceTransitionKind::Merge
                    }
                },
                group_id,
                source: arch_schema::PlannedSourceMatch {
                    element_kind: source_kind,
                    repo_relative_path: source_path,
                    language: source_language,
                },
                additional_sources,
                expected_output_paths,
                legacy_source_policy: options.legacy_source_policy.map(|policy| match policy {
                    PrimaryPlannedLegacySourcePolicyCli::MustDisappear => {
                        arch_schema::PlannedCorrespondenceLegacySourcePolicy::MustDisappear
                    }
                    PrimaryPlannedLegacySourcePolicyCli::MayCoexist => {
                        arch_schema::PlannedCorrespondenceLegacySourcePolicy::MayCoexist
                    }
                }),
                identity_policy: options.identity_policy.map(|policy| match policy {
                    PrimaryPlannedIdentityPolicyCli::Preserve => {
                        arch_schema::PlannedCorrespondenceIdentityPolicy::Preserve
                    }
                    PrimaryPlannedIdentityPolicyCli::Recreate => {
                        arch_schema::PlannedCorrespondenceIdentityPolicy::Recreate
                    }
                }),
            })
        }
    };
    let selection =
        if !options.selector_path_patterns.is_empty() || options.selector_cardinality.is_some() {
            let path_patterns = options
                .selector_path_patterns
                .iter()
                .map(|value| identity(value, "--selector-path-pattern"))
                .collect::<Result<Vec<_>, _>>()?;
            Some(arch_schema::PlannedCorrespondenceSelection {
                selector: arch_schema::V6ElementSelector {
                    element_kinds: vec![element_kind.clone()],
                    semantic_locators: Vec::new(),
                    path_patterns,
                    tags: Vec::new(),
                },
                cardinality: match options
                    .selector_cardinality
                    .unwrap_or(PrimaryPlannedCardinalityCli::One)
                {
                    PrimaryPlannedCardinalityCli::One => arch_schema::MappingCardinality::One,
                    PrimaryPlannedCardinalityCli::OneOrMore => {
                        arch_schema::MappingCardinality::OneOrMore
                    }
                    PrimaryPlannedCardinalityCli::ZeroOrOne => {
                        arch_schema::MappingCardinality::ZeroOrOne
                    }
                    PrimaryPlannedCardinalityCli::Any => arch_schema::MappingCardinality::Any,
                },
            })
        } else {
            None
        };
    let record = arch_schema::PlannedCorrespondence {
        schema_version: arch_schema::PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
        record_type: "planned_correspondence".into(),
        planned_correspondence_id: identity(
            &options.planned_correspondence_id,
            "--planned-correspondence-id",
        )?,
        planned_assertion_id: identity(&options.planned_assertion_id, "--planned-assertion-id")?,
        lifecycle: options.lifecycle.map(|lifecycle| match lifecycle {
            PrimaryPlannedLifecycleCli::Deferred => {
                arch_schema::PlannedCorrespondenceLifecycle::Deferred
            }
            PrimaryPlannedLifecycleCli::Withdrawn => {
                arch_schema::PlannedCorrespondenceLifecycle::Withdrawn
            }
            PrimaryPlannedLifecycleCli::Superseded => {
                arch_schema::PlannedCorrespondenceLifecycle::Superseded
            }
        }),
        planned_assertion_revision_id,
        planned_assertion_witness,
        applicability: serde_json::from_value(serde_json::json!({"project_id": project_id}))
            .map_err(|error| invalid(&format!("invalid project applicability: {error}")))?,
        match_expectation: arch_schema::PlannedSourceMatch {
            element_kind,
            repo_relative_path: target_path,
            language,
        },
        selection,
        transition,
        advisory: options.advisory.clone(),
    };
    let revision = arch_schema::PlannedCorrespondenceRevision {
        record_type: "planned_correspondence_revision".into(),
        schema_version: arch_schema::PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
        planned_correspondence_id: record.planned_correspondence_id.clone(),
        revision_id: identity(&options.revision_id, "--revision-id")?,
        revision: options.revision,
        content_witness: arch_schema::compute_planned_correspondence_witness(&record).map_err(
            |error| invalid(&format!("compute planned correspondence witness: {error}")),
        )?,
        previous_revision_id: options
            .previous_revision_id
            .as_deref()
            .map(|value| identity(value, "--previous-revision-id"))
            .transpose()?,
        previous_content_witness: options
            .previous_content_witness
            .as_deref()
            .map(|value| {
                arch_schema::ContentWitness::new(value).map_err(|error| {
                    invalid(&format!("invalid --previous-content-witness: {error}"))
                })
            })
            .transpose()?,
        record,
    };
    revision.validate().map_err(|error| invalid(&error))?;
    Ok(revision)
}

fn run_primary_intent_validate(
    options: &PrimaryIntentValidateCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<ExitStatus, MachineError> {
    let source = options.input.as_deref().or(Some(options.file.as_path()));
    let bytes = if options.stdin {
        arch_app::bounded_input::read(
            io::stdin().lock(),
            arch_app::working_intent::MAX_WORKING_INTENT_STORE_BYTES,
        )
    } else {
        let path = source.ok_or_else(|| invalid("intent validate requires a source"))?;
        arch_app::bounded_input::read_file(
            resolve_cli_path(path, working_directory),
            arch_app::working_intent::MAX_WORKING_INTENT_STORE_BYTES,
        )
    }
    .map_err(|mut error| {
        error.message = format!(
            "read Specification 8 working-intent validation input: {}",
            error.message
        );
        error
    })?;
    let records = arch_app::working_intent_workflow::parse_mutation_input(&bytes)?;
    let response = arch_app::working_intent_workflow::validate(&records);
    let status = if response.valid {
        ExitStatus::Success
    } else {
        ExitStatus::Failure
    };
    write_primary_json(&response, stdout)?;
    Ok(status)
}

fn export_intent(
    options: &PrimaryIntentExportCli,
    cwd: &Path,
    stdout: &mut impl io::Write,
) -> Result<ExitStatus, MachineError> {
    let root = primary_gate_root(&options.repo, cwd);
    let selector = match (options.input.as_deref(), options.stdin) {
        (None, false) => arch_app::working_intent_workflow::WorkingIntentViewRequest::default(),
        (input, stdin) => read_primary_gate_request_for_operation(
            input,
            stdin,
            cwd,
            arch_app::operation_registry::OperationId::ArchitectureIntentExport,
        )?,
    };
    let bundle = arch_app::intent_export::export(&root, &selector, &options.ids)?;
    if let Some(out) = &options.out {
        // Validate the complete output bound before creating anything on disk.
        let mut bytes = Vec::new();
        write_primary_json(&bundle, &mut bytes)?;
        let destination = resolve_cli_path(out, cwd);
        let file_error = |error: io::Error| {
            invalid(&format!(
                "write intent export to {}: {error}",
                destination.display()
            ))
        };
        let parent = destination
            .parent()
            .unwrap_or(cwd)
            .canonicalize()
            .map_err(file_error)?;
        if parent
            .components()
            .any(|part| part.as_os_str() == ".elements")
            || root
                .join(".elements")
                .canonicalize()
                .is_ok_and(|store| parent.starts_with(store))
        {
            return Err(invalid(
                "choose an intent export destination outside .elements",
            ));
        }
        let mut file = std::fs::File::create_new(destination.as_path()).map_err(file_error)?;
        io::Write::write_all(&mut file, &bytes).map_err(file_error)?;
    } else {
        write_primary_json(&bundle, stdout)?;
    }
    Ok(ExitStatus::Success)
}

fn run_primary_intent(
    options: &PrimaryIntentCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<ExitStatus, MachineError> {
    match &options.command {
        PrimaryIntentCommand::Validate(options) => {
            run_primary_intent_validate(options, working_directory, stdout)
        }
        PrimaryIntentCommand::View(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let request = match (options.input.as_deref(), options.stdin) {
                (None, false) => {
                    arch_app::working_intent_workflow::WorkingIntentViewRequest::default()
                }
                (input, stdin) => read_primary_gate_request(input, stdin, working_directory)?,
            };
            let response = arch_app::working_intent_workflow::view(&root, &request)?;
            write_primary_json(&response, stdout).map(|()| ExitStatus::Success)
        }
        PrimaryIntentCommand::Export(options) => export_intent(options, working_directory, stdout),
        PrimaryIntentCommand::Derive(options) => {
            let request: arch_app::as_built_working::AsBuiltWorkingDerivationRequest =
                read_primary_gate_request(
                    options.input.as_deref(),
                    options.stdin,
                    working_directory,
                )?;
            let root = primary_gate_root(&options.repo, working_directory);
            let response = arch_app::working_intent_workflow::derive(
                &root,
                &arch_app::working_intent_workflow::WorkingIntentDeriveRequest {
                    request,
                    save: options.save,
                },
            )?;
            write_primary_intent_derive_response(&response, options, stdout)
                .map(|()| ExitStatus::Success)
        }
        PrimaryIntentCommand::Pin(options) => {
            let request: arch_app::working_intent_workflow::WorkingIntentPinRequest =
                read_primary_gate_request(Some(&options.input), false, working_directory)?;
            let root = primary_gate_root(&options.repo, working_directory);
            let response = arch_app::working_intent_workflow::pin(&root, &request)?;
            write_primary_json(&response, stdout).map(|()| ExitStatus::Success)
        }
        PrimaryIntentCommand::Accept(options) => {
            let request: arch_app::working_intent_workflow::WorkingIntentAcceptRequest =
                read_primary_gate_request(Some(&options.input), false, working_directory)?;
            let root = primary_gate_root(&options.repo, working_directory);
            let response = arch_app::working_intent_workflow::accept(&root, &request)?;
            write_primary_json(&response, stdout).map(|()| ExitStatus::Success)
        }
        PrimaryIntentCommand::Import(options) => {
            let bytes = read_primary_request_bytes(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                arch_app::operation_registry::OperationId::ArchitectureIntentImport,
                "read Specification 8 working-intent import",
                "intent import requires --input or --stdin",
            )?;
            let records = arch_app::working_intent_workflow::parse_import_input(&bytes)?;
            let root = primary_gate_root(&options.repo, working_directory);
            let response =
                arch_app::working_intent_workflow::import(&root, records, options.dry_run)?;
            write_primary_json(&response, stdout).map(|()| ExitStatus::Success)
        }
        PrimaryIntentCommand::Upsert(options) => {
            let bytes = read_primary_request_bytes(
                options.input.as_deref(),
                options.stdin,
                working_directory,
                arch_app::operation_registry::OperationId::ArchitectureIntentUpsert,
                "read Specification 8 working-intent upsert",
                "intent upsert requires --input or --stdin",
            )?;
            let mut records = arch_app::working_intent_workflow::parse_mutation_input(&bytes)?;
            if records.len() != 1 {
                return Err(invalid(&format!(
                    "intent upsert expects exactly 1 Specification 8 record, got {}",
                    records.len()
                )));
            }
            let root = primary_gate_root(&options.repo, working_directory);
            let response = arch_app::working_intent_workflow::upsert(
                &root,
                records.remove(0),
                options.dry_run,
            )?;
            write_primary_json(&response, stdout).map(|()| ExitStatus::Success)
        }
    }
}

fn write_primary_intent_derive_response(
    response: &arch_app::working_intent_workflow::WorkingIntentDeriveResponse,
    options: &PrimaryIntentDeriveCli,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let mut selected_by_kind = BTreeMap::<String, usize>::new();
    for element in &response.plan.elements {
        *selected_by_kind
            .entry(element.kind.as_str().to_owned())
            .or_default() += 1;
    }
    let mut omitted_by_reason = BTreeMap::<String, usize>::new();
    for omission in &response.plan.omissions {
        *omitted_by_reason
            .entry(omission.reason.to_owned())
            .or_default() += 1;
    }
    let selected_count = response.plan.elements.len();
    let omitted_count = response.plan.omissions.len();
    let value = match options.detail {
        PrimaryIntentDeriveDetailCli::Summary => serde_json::json!({
            "schema_version": response.schema_version,
            "operation": response.operation,
            "projection": {
                "detail": "summary",
                "selected_count": selected_count,
                "selected_by_kind": selected_by_kind,
                "omitted_count": omitted_count,
                "omitted_by_reason": omitted_by_reason,
                "omission_details": {
                    "returned": 0,
                    "total": omitted_count,
                    "truncated": omitted_count > 0,
                    "next_action": "rerun_with_detail_full"
                }
            },
            "plan": {
                "schema_version": response.plan.schema_version,
                "record_type": response.plan.record_type,
                "derivation_id": &response.plan.derivation_id,
                "source_snapshot": &response.plan.source_snapshot,
                "source_content_witness": &response.plan.source_content_witness,
                "policy": &response.plan.policy,
                "reproducible": response.plan.reproducible,
                "plan_digest": &response.plan.plan_digest
            },
            "saved": &response.saved
        }),
        PrimaryIntentDeriveDetailCli::Full => {
            let returned = omitted_count.min(options.omission_limit);
            let mut value = serde_json::to_value(response).map_err(|error| {
                MachineError::new(
                    arch_app::ErrorKind::Internal,
                    format!("serialize intent derivation response: {error}"),
                    false,
                )
            })?;
            value["plan"]["omissions"] = serde_json::to_value(&response.plan.omissions[..returned])
                .expect("bounded omissions serialize");
            value["projection"] = serde_json::json!({
                "detail": "full",
                "selected_count": selected_count,
                "selected_by_kind": selected_by_kind,
                "omitted_count": omitted_count,
                "omitted_by_reason": omitted_by_reason,
                "omission_details": {
                    "returned": returned,
                    "total": omitted_count,
                    "truncated": returned < omitted_count,
                    "limit": options.omission_limit
                }
            });
            value
        }
    };
    write_primary_json(&value, stdout)
}

fn run_primary_working_intent_correspondence(
    batch: bool,
    options: &PrimaryWorkingIntentRequestCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let root = primary_gate_root(&options.repo, working_directory);
    if batch {
        let request: arch_app::working_intent_workflow::WorkingIntentBatchRequest =
            read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
        let response = arch_app::working_intent_workflow::resolve_batch(&root, &request)?;
        write_primary_json(&response, stdout)
    } else {
        let request: arch_app::working_intent_workflow::WorkingIntentResolveRequest =
            read_primary_gate_request(options.input.as_deref(), options.stdin, working_directory)?;
        let response = arch_app::working_intent_workflow::resolve(&root, &request)?;
        write_primary_json(&response, stdout)
    }
}

#[allow(clippy::too_many_lines)]
fn run_primary_correspondence(
    options: &PrimaryCorrespondenceCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    use arch_app::correspondence_workflow as correspondence;
    if let PrimaryCorrespondenceCommand::Resolve(options) = &options.command {
        return run_primary_working_intent_correspondence(
            false,
            options,
            working_directory,
            stdout,
        );
    }
    if let PrimaryCorrespondenceCommand::ResolveBatch(options) = &options.command {
        return run_primary_working_intent_correspondence(true, options, working_directory, stdout);
    }
    match &options.command {
        PrimaryCorrespondenceCommand::Resolve(_)
        | PrimaryCorrespondenceCommand::ResolveBatch(_) => {
            unreachable!("working-intent correspondence commands were dispatched above")
        }
        PrimaryCorrespondenceCommand::Candidates(options) => {
            if options.limit == 0 || options.limit > 1000 {
                return Err(invalid(
                    "correspondence candidate limit must be in 1..=1000",
                ));
            }
            let root = primary_gate_root(&options.repo, working_directory);
            let records = arch_app::change_provider::load_composed_v6_workflow_dataset(
                &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
                &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
                &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
            )?
            .v6_records;
            let assertion = records
                .iter()
                .filter_map(|record| match record {
                    arch_schema::V6Record::PlannedAssertion(value)
                        if value.assertion_id.as_str() == options.assertion
                            || value.id.as_str() == options.assertion =>
                    {
                        Some(value)
                    }
                    _ => None,
                })
                .max_by_key(|value| value.revision)
                .ok_or_else(|| {
                    MachineError::new(
                        arch_app::ErrorKind::NotFound,
                        "planned assertion was not found",
                        false,
                    )
                })?;
            let query = options.query.as_deref().unwrap_or("").to_lowercase();
            let candidates = records.iter().filter_map(|record| match record {
                arch_schema::V6Record::ObservedElement(value)
                    if value.applicability.project_id == assertion.applicability.project_id => {
                    let locator = value.semantic_locator.as_ref().and_then(|value| serde_json::to_string(value).ok()).unwrap_or_default();
                    let searchable = format!("{} {} {} {}", value.id, value.name.as_deref().unwrap_or(""), value.element_kind, locator).to_lowercase();
                    searchable.contains(&query).then(|| serde_json::json!({"observed_element_id": value.id, "observed_state_witness": value.content_witness, "observed_semantic_plane": value.applicability.semantic_plane, "name": value.name, "element_kind": value.element_kind, "semantic_locator": value.semantic_locator, "snapshot": value.snapshot}))
                }
                _ => None,
            }).take(options.limit).collect::<Vec<_>>();
            write_primary_json(
                &serde_json::json!({"status": "candidates_only_no_selection", "assertion_id": assertion.assertion_id, "assertion_revision_id": assertion.id, "requires_human_review": true, "candidates": candidates}),
                stdout,
            )
        }
        PrimaryCorrespondenceCommand::ContainmentPlan(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let dataset = arch_app::change_provider::load_composed_v6_workflow_dataset(
                &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
                &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
                &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
            )?;
            let request = default_reconcile_request(&root)?;
            let arch_app::workflow_v6::WorkflowOperationRequest::Reconcile {
                applicability,
                snapshot,
                ..
            } = request.operation
            else {
                return Err(invalid(
                    "default reconciliation request was not a reconcile operation",
                ));
            };
            write_primary_json(
                &containment_placement_candidates(
                    &dataset.v6_records,
                    &applicability,
                    &snapshot,
                    options.limit,
                ),
                stdout,
            )
        }
        PrimaryCorrespondenceCommand::PlannedTemplate(options) => {
            let revision =
                build_primary_planned_correspondence_template(options, working_directory)?;
            write_primary_json(&revision, stdout)
        }
        PrimaryCorrespondenceCommand::ResolvePlanned(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let planned: arch_schema::PlannedCorrespondence = read_primary_gate_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
            )?;
            planned.validate().map_err(|message| {
                MachineError::new(arch_app::ErrorKind::InvalidInput, message, false)
            })?;
            let records = arch_app::change_provider::load_v6_observation_records(
                &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
            )?;
            let resolved = elements_core::planned_correspondence::resolve_planned_correspondence(
                &planned, &records,
            )
            .map_err(|message| {
                MachineError::new(arch_app::ErrorKind::InvalidInput, message, false)
            })?;
            write_primary_json(&resolved, stdout)
        }
        PrimaryCorrespondenceCommand::ResolvePlannedBatch(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let dataset = arch_app::change_provider::load_composed_v6_workflow_dataset(
                &root.join(arch_app::change_provider::DEFAULT_V6_RECORDS),
                &root.join(arch_app::change_provider::DEFAULT_V6_OBSERVATIONS),
                &root.join(arch_app::change_ledger::DEFAULT_CHANGE_LEDGER),
            )?;
            let request = default_reconcile_request(&root)?;
            let arch_app::workflow_v6::WorkflowOperationRequest::Reconcile {
                applicability,
                snapshot,
                ..
            } = request.operation
            else {
                return Err(invalid(
                    "default reconciliation request was not a reconcile operation",
                ));
            };
            let planned =
                arch_app::planned_correspondence_gate::load_planned_correspondence_revisions(
                    &root,
                )?;
            let report = arch_app::workflow_v6::resolve_planned_correspondence_batch(
                &dataset.v6_records,
                &planned,
                &applicability,
                &snapshot,
                options.limit,
                options.continuation.as_deref(),
            )?;
            write_primary_json(&report, stdout)
        }
        PrimaryCorrespondenceCommand::PlanPlanned(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let revision: arch_schema::PlannedCorrespondenceRevision = read_primary_gate_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
            )?;
            let plan = arch_app::planned_correspondence_gate::plan_planned_correspondence(
                &root, revision,
            )?;
            let status = if options.ephemeral {
                "previewed"
            } else {
                arch_app::planned_correspondence_gate::retain_planned_correspondence_plan(
                    &root, &plan,
                )?
            };
            write_primary_json(&serde_json::json!({"status": status, "plan": plan}), stdout)
        }
        PrimaryCorrespondenceCommand::ApprovePlanned(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let digest = arch_schema::ContentWitness::new(&options.plan_digest)
                .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
            let plan = arch_app::planned_correspondence_gate::retained_planned_correspondence_plan(
                &root, &digest,
            )?;
            let decision = match options.decision {
                PrimaryDecisionCli::Accept => {
                    arch_schema::PlannedCorrespondenceDecisionDisposition::Accept
                }
                PrimaryDecisionCli::Reject => {
                    arch_schema::PlannedCorrespondenceDecisionDisposition::Reject
                }
                PrimaryDecisionCli::Defer => {
                    arch_schema::PlannedCorrespondenceDecisionDisposition::Defer
                }
            };
            let attribution = resolved_gate_attribution(
                &root,
                arch_app::attribution::AttributionOperation::Decision,
                options.actor.clone(),
                options.decided_at.clone(),
                None,
            )?;
            let response = arch_app::planned_correspondence_gate::decide_planned_correspondence(
                &root,
                &plan,
                arch_app::planned_correspondence_gate::PlannedCorrespondenceReviewInput {
                    decision,
                    actor: attribution.actor.clone(),
                    reason: options.reason.clone(),
                    decided_at: attribution.timestamp,
                },
            )?;
            write_primary_json(
                &serde_json::json!({"status": response.status, "resolved_actor": attribution.actor, "record": response.record}),
                stdout,
            )
        }
        PrimaryCorrespondenceCommand::ApplyPlanned(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let digest = arch_schema::ContentWitness::new(&options.plan_digest)
                .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
            let plan = arch_app::planned_correspondence_gate::retained_planned_correspondence_plan(
                &root, &digest,
            )?;
            let attribution = resolved_gate_attribution(
                &root,
                arch_app::attribution::AttributionOperation::Application,
                options.actor.clone(),
                None,
                options.applied_at.clone(),
            )?;
            let response = arch_app::planned_correspondence_gate::apply_planned_correspondence(
                &root,
                &plan,
                attribution.actor.clone(),
                attribution.timestamp,
            )?;
            write_primary_json(
                &serde_json::json!({"status": response.status, "resolved_actor": attribution.actor, "receipt": response.receipt}),
                stdout,
            )
        }
        PrimaryCorrespondenceCommand::Plan(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let record: arch_schema::CorrespondenceRevision = read_primary_gate_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
            )?;
            let plan = correspondence::plan_correspondence(&root, record)?;
            let status = if options.ephemeral {
                "previewed"
            } else {
                correspondence::retain_correspondence_plan(&root, &plan)?
            };
            write_primary_json(&serde_json::json!({"status": status, "plan": plan}), stdout)
        }
        PrimaryCorrespondenceCommand::Supersede(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let record: arch_schema::CorrespondenceRevision = read_primary_gate_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
            )?;
            if record.supersedes.is_none() {
                return Err(invalid(
                    "correspondence supersede requires an explicit predecessor anchor",
                ));
            }
            let plan = correspondence::plan_correspondence(&root, record)?;
            let status = if options.ephemeral {
                "previewed"
            } else {
                correspondence::retain_correspondence_plan(&root, &plan)?
            };
            write_primary_json(&serde_json::json!({"status": status, "plan": plan}), stdout)
        }
        PrimaryCorrespondenceCommand::Approve(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let digest = arch_schema::ContentWitness::new(&options.plan_digest)
                .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
            let plan = correspondence::retained_correspondence_plan(&root, &digest)?;
            let decision = match options.decision {
                PrimaryDecisionCli::Accept => {
                    correspondence::CorrespondenceDecisionDisposition::Accept
                }
                PrimaryDecisionCli::Reject => {
                    correspondence::CorrespondenceDecisionDisposition::Reject
                }
                PrimaryDecisionCli::Defer => {
                    correspondence::CorrespondenceDecisionDisposition::Defer
                }
            };
            let attribution = resolved_gate_attribution(
                &root,
                arch_app::attribution::AttributionOperation::Decision,
                options.actor.clone(),
                options.decided_at.clone(),
                None,
            )?;
            let record = correspondence::decide_correspondence(
                &root,
                &plan,
                decision,
                attribution.actor.clone(),
                options.reason.clone(),
                attribution.timestamp,
            )?;
            write_primary_json(
                &serde_json::json!({"status": "recorded", "resolved_actor": attribution.actor, "record": record}),
                stdout,
            )
        }
        PrimaryCorrespondenceCommand::Apply(options) => {
            let root = primary_gate_root(&options.repo, working_directory);
            let digest = arch_schema::ContentWitness::new(&options.plan_digest)
                .map_err(|error| invalid(&format!("invalid plan digest: {error}")))?;
            let plan = correspondence::retained_correspondence_plan(&root, &digest)?;
            let attribution = resolved_gate_attribution(
                &root,
                arch_app::attribution::AttributionOperation::Application,
                options.actor.clone(),
                None,
                options.applied_at.clone(),
            )?;
            let receipt = correspondence::apply_correspondence(
                &root,
                &plan,
                attribution.actor.clone(),
                attribution.timestamp,
            )?;
            write_primary_json(
                &serde_json::json!({"status": "applied", "resolved_actor": attribution.actor, "receipt": receipt}),
                stdout,
            )
        }
    }
}

#[allow(clippy::too_many_lines)] // Keep the candidate derivation as one auditable deterministic projection.
fn containment_placement_candidates(
    records: &[arch_schema::V6Record],
    applicability: &arch_schema::ApplicabilityContext,
    snapshot: &arch_schema::SnapshotWitness,
    limit: usize,
) -> serde_json::Value {
    let mut assertions = BTreeMap::new();
    let mut observed = BTreeMap::new();
    let mut relationships = BTreeMap::new();
    for record in records {
        match record {
            arch_schema::V6Record::PlannedAssertion(value) => {
                let replace = assertions.get(value.assertion_id.as_str()).is_none_or(
                    |current: &&arch_schema::PlannedArchitectureAssertion| {
                        (value.revision, value.id.as_str())
                            > (current.revision, current.id.as_str())
                    },
                );
                if replace {
                    assertions.insert(value.assertion_id.as_str(), value);
                }
            }
            arch_schema::V6Record::ObservedElement(value) => {
                let replace = observed.get(value.id.as_str()).is_none_or(
                    |current: &&arch_schema::ObservedElementRecord| {
                        (value.recorded_at.as_str(), value.revision_id.as_str())
                            > (current.recorded_at.as_str(), current.revision_id.as_str())
                    },
                );
                if replace {
                    observed.insert(value.id.as_str(), value);
                }
            }
            arch_schema::V6Record::ObservedRelationship(value) => {
                let replace = relationships.get(value.id.as_str()).is_none_or(
                    |current: &&arch_schema::ObservedRelationshipRecord| {
                        (value.recorded_at.as_str(), value.revision_id.as_str())
                            > (current.recorded_at.as_str(), current.revision_id.as_str())
                    },
                );
                if replace {
                    relationships.insert(value.id.as_str(), value);
                }
            }
            _ => {}
        }
    }
    let assertion_by_revision = assertions
        .values()
        .map(|value| (value.id.as_str(), *value))
        .collect::<BTreeMap<_, _>>();
    let intent_roots = assertions
        .values()
        .filter(|value| {
            value.lifecycle == arch_schema::AssertionLifecycle::Accepted
                && matches!(
                    &value.target,
                    arch_schema::PlannedAssertionTarget::Node { element_kind, .. }
                        if element_kind.as_str() == "semantic/codebase"
                )
        })
        .map(|value| value.assertion_id.as_str())
        .collect::<Vec<_>>();
    let mut correspondences = BTreeMap::new();
    for value in records.iter().filter_map(|record| match record {
        arch_schema::V6Record::Correspondence(value) => Some(value),
        _ => None,
    }) {
        if assertion_by_revision.contains_key(value.planned_assertion_revision_id.as_str()) {
            let replace = correspondences
                .get(value.planned_assertion_revision_id.as_str())
                .is_none_or(|current: &&arch_schema::CorrespondenceRevision| {
                    (
                        value.revision,
                        value.recorded_at.as_str(),
                        value.revision_id.as_str(),
                    ) > (
                        current.revision,
                        current.recorded_at.as_str(),
                        current.revision_id.as_str(),
                    )
                });
            if replace {
                correspondences.insert(value.planned_assertion_revision_id.as_str(), value);
            }
        }
    }
    let existing = assertions
        .values()
        .filter_map(|value| match &value.target {
            arch_schema::PlannedAssertionTarget::Placement {
                ancestor,
                descendant,
                ..
            } if value.lifecycle == arch_schema::AssertionLifecycle::Accepted => {
                match (
                    endpoint_planned_element_id(ancestor),
                    endpoint_planned_element_id(descendant),
                ) {
                    (Some(ancestor), Some(descendant)) => Some((ancestor, descendant)),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let reviewed = correspondences
        .values()
        .filter_map(|value| {
            let assertion =
                assertion_by_revision.get(value.planned_assertion_revision_id.as_str())?;
            let selected = value.selected_primary_element_id.as_ref()?;
            let observed = observed.get(selected.as_str())?;
            let selected_is_current_compatible = value.candidates.iter().any(|candidate| {
                candidate.observed_element_id == *selected
                    && candidate.observed_state_witness == observed.content_witness
                    && candidate.disposition
                        == arch_schema::CorrespondenceCandidateDisposition::Compatible
            });
            (assertion.lifecycle == arch_schema::AssertionLifecycle::Accepted
                && value.snapshot == *snapshot
                && observed.snapshot == *snapshot
                && !value.ambiguous
                && selected_is_current_compatible
                && value.applicability.project_id == applicability.project_id
                && observed.applicability.project_id == applicability.project_id)
                .then_some((
                    assertion.assertion_id.as_str(),
                    selected.clone(),
                    *value,
                    *observed,
                ))
        })
        .collect::<Vec<_>>();
    let planned_by_observed = reviewed.iter().fold(
        BTreeMap::<&str, Vec<&str>>::new(),
        |mut result, (planned, observed, _, _)| {
            result.entry(observed.as_str()).or_default().push(*planned);
            result
        },
    );
    let mut candidates = Vec::new();
    let mut skipped_existing = 0_u32;
    let mut skipped_unmapped = 0_u32;
    let root_binding_status = match intent_roots.len() {
        0 => "rootless_intent",
        1 => "bound",
        _ => "multiple_intent_roots",
    };
    if root_binding_status != "bound" {
        return serde_json::json!({
            "schema_version": "elements.intent_containment_candidates/1.0",
            "status": "no_candidates_unbound_intent_root",
            "requires_human_review": true,
            "source_is_observed_advisory_not_normative_intent": true,
            "root_binding_status": root_binding_status,
            "candidates": []
        });
    }
    for relationship in relationships.values().filter(|value| {
        value.relationship_type_id.as_str() == "elements.core/source_contains"
            && value.snapshot == *snapshot
            && value.applicability.project_id == applicability.project_id
    }) {
        let (Some(ancestor_candidates), Some(descendant_candidates)) = (
            planned_by_observed.get(relationship.source_element_id.as_str()),
            planned_by_observed.get(relationship.target_element_id.as_str()),
        ) else {
            skipped_unmapped = skipped_unmapped.saturating_add(1);
            continue;
        };
        if ancestor_candidates.len() != 1 || descendant_candidates.len() != 1 {
            skipped_unmapped = skipped_unmapped.saturating_add(1);
            continue;
        }
        let ancestor = ancestor_candidates[0];
        let descendant = descendant_candidates[0];
        if ancestor == descendant || existing.contains(&(ancestor, descendant)) {
            skipped_existing = skipped_existing.saturating_add(1);
            continue;
        }
        let ancestor_evidence = reviewed
            .iter()
            .find(|(id, _, _, _)| *id == ancestor)
            .expect("mapped ancestor");
        let descendant_evidence = reviewed
            .iter()
            .find(|(id, _, _, _)| *id == descendant)
            .expect("mapped descendant");
        candidates.push(serde_json::json!({
            "target": {
                "kind": "placement",
                "ancestor": {"planned_element_id": ancestor},
                "descendant": {"planned_element_id": descendant},
                "match": "direct",
                "composition_type_ids": ["elements.core/semantic_member_of"]
            },
            "observed_source_contains": {
                "relationship_id": relationship.id,
                "relationship_revision_id": relationship.revision_id,
                "content_witness": relationship.content_witness,
                "source_element_id": relationship.source_element_id,
                "target_element_id": relationship.target_element_id
            },
            "correspondence_evidence": [
                {"planned_assertion_id": ancestor, "correspondence_revision_id": ancestor_evidence.2.revision_id, "content_witness": ancestor_evidence.2.content_witness},
                {"planned_assertion_id": descendant, "correspondence_revision_id": descendant_evidence.2.revision_id, "content_witness": descendant_evidence.2.content_witness}
            ],
            "requires_human_review": true,
            "next_step": "Copy this target into canonical intent-addition-plan JSON and submit it to the existing architecture review gate."
        }));
    }
    candidates.sort_by(|left, right| {
        left["target"]["ancestor"]["planned_element_id"]
            .as_str()
            .cmp(&right["target"]["ancestor"]["planned_element_id"].as_str())
            .then_with(|| {
                left["target"]["descendant"]["planned_element_id"]
                    .as_str()
                    .cmp(&right["target"]["descendant"]["planned_element_id"].as_str())
            })
    });
    let total_candidate_count = candidates.len();
    candidates.truncate(limit);
    serde_json::json!({
        "schema_version": "elements.intent_containment_candidates/1.0",
        "status": "candidates_only_no_intent_mutation",
        "requires_human_review": true,
        "source_is_observed_advisory_not_normative_intent": true,
        "root_binding_status": root_binding_status,
        "snapshot": snapshot,
        "returned_candidate_count": candidates.len(),
        "omitted_candidate_count": total_candidate_count.saturating_sub(candidates.len()),
        "skipped_existing_placement_count": skipped_existing,
        "skipped_unmapped_or_ineligible_source_contains_count": skipped_unmapped,
        "candidates": candidates
    })
}

fn endpoint_planned_element_id(endpoint: &arch_schema::AssertionEndpoint) -> Option<&str> {
    match endpoint {
        arch_schema::AssertionEndpoint::PlannedElement(value) => {
            Some(value.planned_element_id.as_str())
        }
        arch_schema::AssertionEndpoint::Selector(_) => None,
    }
}

fn packet_selector(
    selector: &PrimaryReviewPacketSelectorCli,
    working_directory: &Path,
) -> Result<(PathBuf, ReviewPacketSelector), MachineError> {
    let packet_handle = arch_schema::ReviewPacketHandle::new(selector.packet_handle.clone())
        .map_err(|error| invalid(&format!("invalid packet handle: {error}")))?;
    let revision_handle = selector
        .revision_handle
        .as_ref()
        .map(|value| {
            arch_schema::ReviewPacketRevisionHandle::new(value.clone())
                .map_err(|error| invalid(&format!("invalid packet revision handle: {error}")))
        })
        .transpose()?;
    Ok((
        resolve_cli_path(&selector.repo, working_directory),
        ReviewPacketSelector {
            packet_handle,
            revision_handle,
        },
    ))
}

fn packet_principal(
    kind: ReviewPacketPrincipalKindCli,
    actor: &str,
) -> Result<arch_schema::ReviewPacketPrincipal, MachineError> {
    Ok(arch_schema::ReviewPacketPrincipal {
        kind: kind.into(),
        id: arch_schema::V6Identity::new(actor)
            .map_err(|error| invalid(&format!("invalid packet actor: {error}")))?,
    })
}

fn resolved_gate_attribution(
    repository_root: &Path,
    operation: arch_app::attribution::AttributionOperation,
    actor: Option<String>,
    decided_at: Option<String>,
    applied_at: Option<String>,
) -> Result<arch_app::attribution::ResolvedAttribution, MachineError> {
    let generated = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    arch_app::attribution::resolve(
        repository_root,
        operation,
        &arch_app::attribution::AttributionOverrides {
            actor,
            decided_at,
            applied_at,
        },
        &generated,
    )
}

fn packet_witness(value: &str, label: &str) -> Result<arch_schema::ContentWitness, MachineError> {
    arch_schema::ContentWitness::new(value)
        .map_err(|error| invalid(&format!("invalid packet {label}: {error}")))
}

#[allow(clippy::too_many_lines)]
fn run_primary_review_packet(
    options: &PrimaryReviewPacketCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    match &options.command {
        PrimaryReviewPacketCommand::Propose(options) => {
            let root = resolve_cli_path(&options.repo, working_directory);
            let packet: arch_schema::ReviewPacket = read_primary_gate_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
            )?;
            let projection = ReviewPacketService::propose(
                &root,
                ReviewPacketProposal { packet },
                options.role.into(),
            )?;
            write_primary_json(&projection, stdout)
        }
        PrimaryReviewPacketCommand::Show(options) => {
            let (root, selector) = packet_selector(&options.selector, working_directory)?;
            let witness = options
                .current_source_content_witness
                .as_deref()
                .map(|value| packet_witness(value, "source content witness"))
                .transpose()?;
            let projection = ReviewPacketService::summarize(
                &root,
                &selector,
                options.role.into(),
                witness.as_ref(),
            )?;
            write_primary_json(&projection, stdout)
        }
        PrimaryReviewPacketCommand::Explain(options) => {
            let (root, packet_selector) = packet_selector(&options.selector, working_directory)?;
            match options.detail {
                ReviewPacketDetailCli::Expert => {
                    if options.assertion_id.is_some() {
                        return Err(invalid("--assertion-id is only valid with --detail member"));
                    }
                    let detail = ReviewPacketService::expert(&root, &packet_selector)?;
                    write_primary_json(&detail, stdout)
                }
                ReviewPacketDetailCli::Member => {
                    let assertion_id = options.assertion_id.as_deref().ok_or_else(|| {
                        invalid("--assertion-id is required with --detail member")
                    })?;
                    let detail_selector = arch_schema::ReviewPacketDetailSelector::Member {
                        assertion_id: arch_schema::V6Identity::new(assertion_id)
                            .map_err(|error| invalid(&format!("invalid assertion ID: {error}")))?,
                    };
                    let detail =
                        ReviewPacketService::inspect(&root, &packet_selector, &detail_selector)?;
                    write_primary_json(&detail, stdout)
                }
                detail => {
                    if options.assertion_id.is_some() {
                        return Err(invalid("--assertion-id is only valid with --detail member"));
                    }
                    let detail = match detail {
                        ReviewPacketDetailCli::Membership => {
                            arch_schema::ReviewPacketDetailSelector::Membership
                        }
                        ReviewPacketDetailCli::Lineage => {
                            arch_schema::ReviewPacketDetailSelector::Lineage
                        }
                        ReviewPacketDetailCli::Attribution => {
                            arch_schema::ReviewPacketDetailSelector::Attribution
                        }
                        ReviewPacketDetailCli::SourceWitness => {
                            arch_schema::ReviewPacketDetailSelector::SourceWitness
                        }
                        ReviewPacketDetailCli::Expert | ReviewPacketDetailCli::Member => {
                            unreachable!("handled packet detail variants above")
                        }
                    };
                    let detail = ReviewPacketService::inspect(&root, &packet_selector, &detail)?;
                    write_primary_json(&detail, stdout)
                }
            }
        }
        PrimaryReviewPacketCommand::Impact(options) => {
            let (root, selector) = packet_selector(options, working_directory)?;
            let impact = ReviewPacketService::impact(&root, &selector)?;
            write_primary_json(&impact, stdout)
        }
        PrimaryReviewPacketCommand::Diff(options) => {
            let from = PrimaryReviewPacketSelectorCli {
                packet_handle: options.packet_handle.clone(),
                revision_handle: Some(options.from_revision_handle.clone()),
                repo: options.repo.clone(),
            };
            let to = PrimaryReviewPacketSelectorCli {
                packet_handle: options.packet_handle.clone(),
                revision_handle: Some(options.to_revision_handle.clone()),
                repo: options.repo.clone(),
            };
            let (root, from) = packet_selector(&from, working_directory)?;
            let (_, to) = packet_selector(&to, working_directory)?;
            let comparison = ReviewPacketService::compare(&root, &from, &to)?;
            write_primary_json(&comparison, stdout)
        }
        PrimaryReviewPacketCommand::Revise(options) => {
            let (root, selector) = packet_selector(&options.selector, working_directory)?;
            let replacement: arch_schema::ReviewPacket = read_primary_gate_request(
                options.input.as_deref(),
                options.stdin,
                working_directory,
            )?;
            let receipt =
                ReviewPacketService::revise(&root, &selector, replacement, options.role.into())?;
            write_primary_json(&receipt, stdout)
        }
        PrimaryReviewPacketCommand::Reject(options) => run_primary_review_packet_decision(
            options,
            arch_schema::ReviewPacketDisposition::Rejected,
            working_directory,
            stdout,
        ),
        PrimaryReviewPacketCommand::Defer(options) => run_primary_review_packet_decision(
            options,
            arch_schema::ReviewPacketDisposition::Deferred,
            working_directory,
            stdout,
        ),
        PrimaryReviewPacketCommand::Accept(options) => run_primary_review_packet_decision(
            options,
            arch_schema::ReviewPacketDisposition::Accepted,
            working_directory,
            stdout,
        ),
        PrimaryReviewPacketCommand::Apply(options) => {
            let (root, selector) = packet_selector(&options.selector, working_directory)?;
            let attribution = resolved_gate_attribution(
                &root,
                arch_app::attribution::AttributionOperation::Application,
                options.actor.clone(),
                None,
                options.applied_at.clone(),
            )?;
            let receipt = ReviewPacketService::apply(
                &root,
                &selector,
                ReviewPacketApplyInput {
                    actor: packet_principal(options.actor_kind, attribution.actor.as_str())?,
                    applied_at: attribution.timestamp,
                    current_source_content_witness: packet_witness(
                        &options.current_source_content_witness,
                        "source content witness",
                    )?,
                },
            )?;
            write_primary_json(&receipt, stdout)
        }
    }
}

fn run_primary_review_packet_decision(
    options: &PrimaryReviewPacketDecisionCli,
    disposition: arch_schema::ReviewPacketDisposition,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let (root, selector) = packet_selector(&options.selector, working_directory)?;
    let attribution = resolved_gate_attribution(
        &root,
        arch_app::attribution::AttributionOperation::Decision,
        options.actor.clone(),
        options.decided_at.clone(),
        None,
    )?;
    let receipt = ReviewPacketService::decide(
        &root,
        &selector,
        disposition,
        ReviewPacketDecisionInput {
            actor: packet_principal(options.actor_kind, attribution.actor.as_str())?,
            decided_at: attribution.timestamp,
            current_source_content_witness: packet_witness(
                &options.current_source_content_witness,
                "source content witness",
            )?,
            rationale: arch_schema::V6Identity::new(&options.rationale)
                .map_err(|error| invalid(&format!("invalid packet rationale: {error}")))?,
        },
    )?;
    write_primary_json(&receipt, stdout)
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
        PrimaryCommand::Enrich(_) => {
            let PrimaryCommand::Enrich(options) = cli.command else {
                unreachable!("matched enrich command")
            };
            return run_enrich(options, working_directory, stdout, stderr);
        }
        PrimaryCommand::Intent(options) => {
            return match run_primary_intent(options, working_directory, stdout) {
                Ok(status) => status,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Capabilities(options) => {
            return match run_primary_capabilities(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Snapshot(options) => {
            return match run_primary_snapshot(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Doctor(options) => {
            return run_primary_doctor(options, working_directory, stdout, stderr);
        }
        PrimaryCommand::ReviewPacket(options) => {
            return match run_primary_review_packet(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Init(options) => {
            return match run_primary_init(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::TypeUses(options) => {
            let repo = match options.repo.as_deref() {
                Some(path) => Ok(resolve_cli_path(path, working_directory)),
                None => arch_app::discover_dataset(None, working_directory).map(|(root, _)| root),
            };
            return match repo
                .and_then(|root| arch_app::type_uses::query(&root, &options.id, options.limit))
                .and_then(|response| write_primary_json(&response, stdout))
            {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Assertion(options) => {
            let result = match &options.command {
                PrimaryAssertionCommand::List(options) => {
                    run_primary_assertion_query_inner(None, &options.query, working_directory)
                }
                PrimaryAssertionCommand::Show(options) => run_primary_assertion_query_inner(
                    Some(&options.id),
                    &options.query,
                    working_directory,
                ),
            };
            return match result.and_then(|response| write_primary_json(&response, stdout)) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::AsBuiltProjection(options) => {
            let result = arch_app::DatasetContext::load_with_repository(
                options.dataset.as_deref(),
                working_directory,
                options.repo.as_deref(),
            )
            .and_then(|context| {
                context.repository_root.ok_or_else(|| {
                    invalid("as-built projection requires a repository-backed dataset")
                })
            })
            .and_then(|root| arch_app::as_built_projection::project_as_built_baselines(&root))
            .and_then(|rows| write_primary_json(&rows, stdout));
            return match result {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Relationship(options) => {
            let result = match &options.command {
                PrimaryRelationshipCommand::List(options) => {
                    run_primary_relationship_query_inner(&options.query, working_directory)
                }
            };
            return match result.and_then(|response| write_primary_json(&response, stdout)) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Plan(options) => {
            return match run_primary_plan(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::BatchPlan(options) => {
            return match run_primary_batch_plan(options, working_directory, stdout) {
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
        PrimaryCommand::BatchApprove(options) => {
            return match run_primary_batch_approve(options, working_directory, stdout) {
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
        PrimaryCommand::BatchApply(options) => {
            return match run_primary_batch_apply(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::ChangesetPlan(options) => {
            return match run_primary_changeset_plan(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::ChangesetApply(options) => {
            return match run_primary_changeset_apply(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentAdditionPlan(options) => {
            return match run_primary_intent_addition_plan(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentAdditionApply(options) => {
            return match run_primary_intent_addition_apply(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentWithdrawalPlan(options) => {
            return match run_primary_intent_withdrawal_plan(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentWithdrawalApply(options) => {
            return match run_primary_intent_withdrawal_apply(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentSetAddRootPlan(options) => {
            return match run_primary_intent_set_command(
                PrimaryIntentSetOperation::AddRootPlan,
                options,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentSetReplacePlan(options) => {
            return match run_primary_intent_set_command(
                PrimaryIntentSetOperation::ReplacePlan,
                options,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::AsBuiltBootstrapPlan(options) => {
            return match run_primary_intent_set_command(
                PrimaryIntentSetOperation::AsBuiltBootstrapPlan,
                options,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentSetTransactionPlan(options) => {
            return match run_primary_intent_set_command(
                PrimaryIntentSetOperation::RetainPlan,
                options,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentSetTransactionApprove(options) => {
            return match run_primary_intent_set_command(
                PrimaryIntentSetOperation::Approve,
                options,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::IntentSetTransactionApply(options) => {
            return match run_primary_intent_set_command(
                PrimaryIntentSetOperation::Apply,
                options,
                working_directory,
                stdout,
            ) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Correspondence(options) => {
            return match run_primary_correspondence(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Reconcile(options) => {
            return match run_primary_reconcile(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Explain(options) => {
            return match run_primary_explain(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        PrimaryCommand::Checkpoint(options) => {
            return match run_primary_checkpoint(options, working_directory, stdout) {
                Ok(()) => ExitStatus::Success,
                Err(error) => machine_failure(stderr, error),
            };
        }
        _ => {}
    }
    let command = match cli.command {
        PrimaryCommand::Scaffold(cli) => {
            let mut scaffold_arguments = vec![OsString::from("elr")];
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
        PrimaryCommand::Enrich(_)
        | PrimaryCommand::Intent(_)
        | PrimaryCommand::Capabilities(_)
        | PrimaryCommand::Snapshot(_)
        | PrimaryCommand::Doctor(_)
        | PrimaryCommand::ReviewPacket(_) => {
            unreachable!("capabilities, doctor, and enrich handled before structural dispatch")
        }
        PrimaryCommand::Init(_) => unreachable!("init handled before structural dispatch"),
        PrimaryCommand::Summary(read) => primary_invocation(
            StructuralCommand::Summary,
            "structural.summary",
            &read,
            working_directory,
        ),
        PrimaryCommand::Node(options) => primary_invocation(
            StructuralCommand::Node(options.id_or_path),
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
                StructuralCommand::Search(options.literal),
                "structural.search",
                &options.read,
                working_directory,
            )
        }
        PrimaryCommand::Graph(options) => primary_invocation(
            StructuralCommand::Graph(options.id_or_path),
            "structural.graph",
            &options.read,
            working_directory,
        ),
        PrimaryCommand::Cycles(mut read) => {
            read.limit
                .get_or_insert(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
            primary_invocation(
                StructuralCommand::Cycles,
                "structural.cycles",
                &read,
                working_directory,
            )
        }
        PrimaryCommand::Layers(mut read) => {
            read.limit
                .get_or_insert(arch_app::operation_registry::DEFAULT_PAGE_ITEMS);
            primary_invocation(
                StructuralCommand::Layers,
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
                StructuralCommand::Impact {
                    mode,
                    max_depth: options.max_depth,
                    require_current: options.require_current,
                },
                "structural.impact",
                &options.read,
                working_directory,
            )
        }
        PrimaryCommand::Current(options) => primary_invocation(
            StructuralCommand::Current {
                languages: if options.read.language.is_empty() {
                    BTreeSet::new()
                } else {
                    BTreeSet::from([options.read.language.clone()])
                },
            },
            "structural.current",
            &options.read,
            working_directory,
        ),
        PrimaryCommand::TypeUses(_) => unreachable!("type-uses handled before structural dispatch"),
        PrimaryCommand::Plan(_)
        | PrimaryCommand::Assertion(_)
        | PrimaryCommand::Relationship(_)
        | PrimaryCommand::Correspondence(_)
        | PrimaryCommand::BatchPlan(_)
        | PrimaryCommand::Approve(_)
        | PrimaryCommand::BatchApprove(_)
        | PrimaryCommand::Apply(_)
        | PrimaryCommand::BatchApply(_)
        | PrimaryCommand::ChangesetPlan(_)
        | PrimaryCommand::ChangesetApply(_)
        | PrimaryCommand::IntentAdditionPlan(_)
        | PrimaryCommand::IntentAdditionApply(_)
        | PrimaryCommand::IntentWithdrawalPlan(_)
        | PrimaryCommand::IntentWithdrawalApply(_)
        | PrimaryCommand::AsBuiltBootstrapPlan(_)
        | PrimaryCommand::AsBuiltProjection(_)
        | PrimaryCommand::IntentSetAddRootPlan(_)
        | PrimaryCommand::IntentSetReplacePlan(_)
        | PrimaryCommand::IntentSetTransactionPlan(_)
        | PrimaryCommand::IntentSetTransactionApprove(_)
        | PrimaryCommand::IntentSetTransactionApply(_)
        | PrimaryCommand::Reconcile(_)
        | PrimaryCommand::Explain(_)
        | PrimaryCommand::Checkpoint(_) => {
            unreachable!("architecture gate commands handled before structural dispatch")
        }
        PrimaryCommand::Scaffold(_) => unreachable!("scaffold handled before structural dispatch"),
    };
    match initialized.and_then(|(mut invocation, projection)| {
        primary_dispatch(&mut invocation, &projection, stdout, stderr)
    }) {
        Ok(()) => ExitStatus::Success,
        Err(error) => machine_failure(stderr, error),
    }
}

fn run_primary_init(
    options: &PrimaryInitCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let repository_root = if options.repo.is_absolute() {
        options.repo.clone()
    } else {
        working_directory.join(&options.repo)
    };
    let (project_id, generated) = if options.generate_project_id {
        (Some(arch_app::project_init::generate_project_id()?), true)
    } else {
        let project_id = options
            .project_id
            .as_ref()
            .map(|value| {
                arch_schema::ProjectId::new(value.clone()).map_err(|error| {
                    MachineError::new(
                        arch_app::ErrorKind::InvalidInput,
                        format!("invalid project identity: {error}"),
                        false,
                    )
                })
            })
            .transpose()?;
        (project_id, false)
    };
    let response =
        arch_app::project_init::initialize_with_identity(&repository_root, project_id, generated)?;
    serde_json::to_writer(&mut *stdout, &response).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("serialize project initialization response: {error}"),
            false,
        )
    })?;
    writeln!(stdout).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!("write project initialization response: {error}"),
            true,
        )
    })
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
    if let Some(message) = prefixed_subcommand_diagnostic(&arguments) {
        let _ = writeln!(stderr, "error: {message}");
        return ExitStatus::Failure;
    }
    let first = arguments.get(1).and_then(|value| value.to_str());
    match first {
        Some("merge") => run_merge(arguments, working_directory, stdout, stderr),
        Some("change") => run_change(arguments, working_directory, stdout, stderr),
        Some("intent")
            if arguments
                .get(2)
                .and_then(|value| value.to_str())
                .is_some_and(|command| {
                    matches!(command, "validate" | "export" | "import" | "upsert")
                }) =>
        {
            run_primary(arguments, working_directory, stdout, stderr)
        }
        Some("intent") => run_intent(arguments, working_directory, stdout, stderr),
        Some("intent-withdrawal-candidates") => {
            run_primary_withdrawal_candidates(arguments, working_directory, stdout, stderr)
        }
        Some("query") => run_primary_query(arguments, working_directory, stdout, stderr),
        Some(_) | None => run_primary(arguments, working_directory, stdout, stderr),
    }
}

fn prefixed_subcommand_diagnostic(arguments: &[OsString]) -> Option<String> {
    let command = PrimaryCli::command();
    let mut current = &command;
    let mut invocation = String::from("elr");
    for argument in arguments.iter().skip(1) {
        let argument = argument.to_str()?;
        if let Some(name) = argument.strip_prefix("--") {
            let subcommand = current.find_subcommand(name)?;
            return Some(format!(
                "'{name}' is a subcommand; run it without '--': `{invocation} {}`",
                subcommand.get_name()
            ));
        }
        // Only inspect the command path, never positional arguments or option values.
        current = current.find_subcommand(argument)?;
        invocation.push(' ');
        invocation.push_str(argument);
    }
    None
}

fn run_enrich(
    cli: EnrichCli,
    working_directory: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    match cli.command {
        EnrichCommand::Request(options) => {
            run_enrich_request(options, working_directory, stdout, stderr)
        }
        EnrichCommand::Pending(options) => {
            run_enrich_pending(options, working_directory, stdout, stderr)
        }
        EnrichCommand::Audit(options) => {
            run_enrich_audit(options, working_directory, stdout, stderr)
        }
        EnrichCommand::Import(options) => run_enrich_import(&options, working_directory, stderr),
        EnrichCommand::Upsert(options) => {
            run_enrich_upsert(options, working_directory, stdout, stderr)
        }
        EnrichCommand::Progress(options) => run_enrich_view(
            EnrichViewOptions::Progress(options),
            working_directory,
            stdout,
            stderr,
        ),
        EnrichCommand::Reconciliation(options) => run_enrich_view(
            EnrichViewOptions::Reconciliation(options),
            working_directory,
            stdout,
            stderr,
        ),
        EnrichCommand::Freshness(options) => run_enrich_view(
            EnrichViewOptions::Freshness(options),
            working_directory,
            stdout,
            stderr,
        ),
    }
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
        "resolve" => run_intent_resolve(arguments, cwd, stdout, stderr),
        "view" => run_intent_view(arguments, cwd, stdout, stderr),
        "derive" => run_primary_intent_derive_compat(arguments, cwd, stdout, stderr),
        "pin" => run_primary_intent_pin_compat(arguments, cwd, stdout, stderr),
        "accept" => run_primary_intent_accept_compat(arguments, cwd, stdout, stderr),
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
    "Manage the append-only Element change ledger\n\nUsage: elr change <COMMAND> [OPTIONS]\n\nCommands:\n  inspect     Inspect immutable and effective change history\n  resolve     Emit a read-only elements.change-resolution/1.0 snapshot\n  append      Append one immutable element_change record\n  correct     Append a correction amendment\n  invalidate  Append an invalidation amendment\n  supersede   Append a supersession amendment\n\nMutation input is one canonical JSON object supplied with --input or --stdin.\nLocal writes validate v4 bead_refs without contacting Beads.\n\nOptions:\n  -h, --help  Print help\n"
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

fn run_primary_snapshot(
    options: &PrimarySnapshotCli,
    cwd: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    match &options.command {
        PrimarySnapshotCommand::Capabilities => write_primary_json(
            &arch_app::chunked_snapshot_migration::capabilities(),
            stdout,
        ),
        PrimarySnapshotCommand::BulkUpload(options) => {
            run_primary_snapshot_bulk_upload(options, cwd, stdout)
        }
        PrimarySnapshotCommand::Migrate(options) => {
            let store = resolve_cli_path(&options.store, cwd);
            let project_id = arch_schema::ProjectId::new(options.project_id.clone())
                .map_err(|error| invalid(&format!("invalid migration project ID: {error}")))?;
            if let Some(source_option) = &options.source {
                let source = resolve_cli_path(source_option, cwd);
                let source_bytes = arch_app::bounded_input::read_file(
                    &source,
                    arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES,
                )?;
                let request = arch_app::chunked_snapshot_migration::MigrationRequest {
                    source_format: options.format.into(),
                    source_name: source.display().to_string(),
                    source_bytes: source_bytes.clone(),
                    project_id,
                };
                let plan = arch_app::chunked_snapshot_migration::plan(&request)?;
                if options.apply {
                    write_primary_json(
                        &arch_app::chunked_snapshot_migration::apply(&store, plan, &source_bytes)?,
                        stdout,
                    )
                } else {
                    write_primary_json(&plan, stdout)
                }
            } else {
                run_primary_snapshot_bulk(options, cwd, stdout, &store, project_id)?;
                Ok(())
            }
        }
        PrimarySnapshotCommand::Export(options) => {
            let format: arch_schema::SnapshotMigrationSourceFormat = options.format.into();
            let bytes = arch_app::chunked_snapshot_migration::export_selected(
                resolve_cli_path(&options.store, cwd),
                format.dataset(),
                format,
            )?;
            if options.out.as_os_str() == "-" {
                stdout.write_all(&bytes).map_err(|error| {
                    MachineError::new(
                        arch_app::ErrorKind::Internal,
                        format!("write migration export: {error}"),
                        true,
                    )
                })?;
                Ok(())
            } else {
                let output = resolve_cli_path(&options.out, cwd);
                if let Some(parent) = output.parent() {
                    fs::create_dir_all(parent).map_err(|error| {
                        MachineError::new(
                            arch_app::ErrorKind::Internal,
                            format!("create migration export directory: {error}"),
                            true,
                        )
                    })?;
                }
                fs::write(&output, bytes).map_err(|error| {
                    MachineError::new(
                        arch_app::ErrorKind::Internal,
                        format!("write migration export {}: {error}", output.display()),
                        true,
                    )
                })
            }
        }
    }
}

fn run_primary_snapshot_bulk_upload(
    options: &PrimarySnapshotBulkUploadCli,
    cwd: &Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let source = resolve_cli_path(&options.source, cwd);
    let metadata = fs::symlink_metadata(&source).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::NotFound,
            format!("read bulk upload source {}: {error}", source.display()),
            false,
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid("bulk upload source must be a regular file"));
    }
    let input = fs::File::open(&source).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::NotFound,
            format!("read bulk upload source {}: {error}", source.display()),
            false,
        )
    })?;
    let store = resolve_cli_path(&options.store, cwd);
    let bulk_store =
        arch_app::bulk_artifact::BulkArtifactStore::open(store.join("bulk-artifacts"))?;
    let upload_id = arch_schema::V6Identity::new(options.upload_id.clone())
        .map_err(|error| invalid(&format!("invalid bulk upload ID: {error}")))?;
    let artifact_id = arch_schema::V6Identity::new(options.artifact_id.clone())
        .map_err(|error| invalid(&format!("invalid bulk artifact ID: {error}")))?;
    let scope_id = arch_schema::V6Identity::new(options.scope_id.clone())
        .map_err(|error| invalid(&format!("invalid bulk artifact scope ID: {error}")))?;
    let manifest_id = arch_schema::V6Identity::new(options.manifest_id.clone())
        .map_err(|error| invalid(&format!("invalid bulk manifest ID: {error}")))?;
    let expected_content_witness = options
        .expected_content_witness
        .as_deref()
        .map(arch_schema::ContentWitness::new)
        .transpose()
        .map_err(|error| invalid(&format!("invalid expected content witness: {error}")))?;
    let limits = arch_schema::BulkArtifactLimits {
        max_artifact_bytes: options.max_artifact_bytes,
        max_chunk_bytes: options.max_chunk_bytes,
        max_line_bytes: options.max_line_bytes,
        max_chunks: options.max_chunks,
    };
    let mut upload = bulk_store.begin_upload(arch_app::bulk_artifact::BulkUploadRequest {
        upload_id,
        artifact_id,
        scope_id,
        expected_content_witness,
        limits,
    })?;
    upload.ingest(input)?;
    let manifest = upload.manifest(manifest_id)?;
    let handle = upload.finalize(&manifest)?;
    write_primary_json(&handle, stdout)
}

fn run_primary_snapshot_bulk(
    options: &PrimarySnapshotMigrateCli,
    cwd: &Path,
    stdout: &mut impl io::Write,
    store: &Path,
    project_id: arch_schema::ProjectId,
) -> Result<(), MachineError> {
    let handle_path = resolve_cli_path(
        options
            .bulk_handle
            .as_ref()
            .expect("bulk_handle is required when source is absent"),
        cwd,
    );
    let metadata = fs::metadata(&handle_path).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::NotFound,
            format!(
                "read bulk artifact handle {}: {error}",
                handle_path.display()
            ),
            false,
        )
    })?;
    if metadata.len() > arch_app::bulk_artifact::MAX_UPLOAD_STATE_BYTES as u64 {
        return Err(invalid("bulk artifact handle exceeds the metadata bound"));
    }
    let handle_bytes = fs::read(&handle_path).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::NotFound,
            format!(
                "read bulk artifact handle {}: {error}",
                handle_path.display()
            ),
            false,
        )
    })?;
    let handle: arch_schema::BulkArtifactHandle = serde_json::from_slice(&handle_bytes)
        .map_err(|error| invalid(&format!("decode bulk artifact handle: {error}")))?;
    let bulk_store =
        arch_app::bulk_artifact::BulkArtifactStore::open(store.join("bulk-artifacts"))?;
    let request = arch_app::chunked_snapshot_migration::BulkMigrationRequest {
        source_format: options.format.into(),
        source_name: handle_path.display().to_string(),
        artifact_store: &bulk_store,
        artifact_handle: &handle,
        project_id,
    };
    let plan = arch_app::chunked_snapshot_migration::plan_bulk(&request)?;
    if options.apply {
        write_primary_json(
            &arch_app::chunked_snapshot_migration::apply_bulk(store, plan, &bulk_store, &handle)?,
            stdout,
        )
    } else {
        write_primary_json(&plan, stdout)
    }
}

fn run_primary_capabilities(
    options: &PrimaryCapabilitiesCli,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
) -> Result<(), MachineError> {
    let root = primary_gate_root(&options.repo, cwd);
    let root = fs::canonicalize(&root).map_err(|error| {
        MachineError::new(
            arch_app::ErrorKind::InvalidInput,
            format!(
                "resolve capabilities repository {}: {error}",
                root.display()
            ),
            false,
        )
        .with_detail("repository", root.display().to_string())
    })?;
    if !root.is_dir() {
        return Err(invalid(&format!(
            "capabilities repository is not a directory: {}",
            root.display()
        )));
    }
    if let Some(version) = options.contract_version.as_deref() {
        let metadata = intent_path(&options.project_metadata, &root);
        let ledger = intent_path(&options.change_ledger, &root);
        return match version {
            "1.0" => {
                let response = arch_app::change_provider::capabilities(&metadata, &ledger)?;
                write_primary_json(&response, stdout)
            }
            "6.0" => {
                let response =
                    arch_app::change_provider::native_v6_capabilities(&metadata, &ledger)?;
                write_primary_json(&response, stdout)
            }
            version => Err(invalid(&format!(
                "unsupported Elements capabilities contract version {version:?}"
            ))),
        };
    }
    let document = arch_app::operation_registry::capability_document_for(
        options.detail.into(),
        options.operation.as_deref(),
        options.recipe.as_deref(),
    )
    .map_err(|error| invalid(&error))?;
    document.encoded_size().map_err(|error| {
        arch_app::MachineError::new(arch_app::ErrorKind::Internal, error, false)
    })?;
    write_primary_json(&document, stdout)
}

fn run_primary_doctor(
    options: &PrimaryDoctorCli,
    cwd: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let repository_root = resolve_cli_path(&options.repo, cwd);
    if let Some(PrimaryDoctorCommandCli::Repair(repair)) = &options.command {
        let selector = arch_app::doctor_repair::DoctorRepairSelector {
            finding_id: repair.finding_id.clone(),
            stable_assertion_id: repair.assertion_id.clone(),
        };
        let result = if repair.apply {
            let required = repair
                .plan_witness
                .as_ref()
                .zip(repair.actor.as_ref())
                .zip(repair.reason.as_ref())
                .zip(repair.applied_at.as_ref());
            let Some((((plan_witness, actor), reason), applied_at)) = required else {
                return machine_failure(
                    stderr,
                    invalid(
                        "doctor repair --apply requires --plan-witness, --actor, --reason, and --applied-at",
                    ),
                );
            };
            arch_app::doctor_repair::apply(
                &repository_root,
                &arch_app::doctor_repair::DoctorRepairApplyInput {
                    fixer_id: repair.fixer.clone(),
                    selector,
                    plan_witness: plan_witness.clone(),
                    actor: actor.clone(),
                    reason: reason.clone(),
                    applied_at: applied_at.clone(),
                },
            )
        } else {
            arch_app::doctor_repair::dry_run(&repository_root, &repair.fixer, &selector)
        };
        return match result.and_then(|response| write_primary_json(&response, stdout)) {
            Ok(()) => ExitStatus::Success,
            Err(error) => machine_failure(stderr, error),
        };
    }
    let report = match arch_app::doctor::audit(
        &repository_root,
        &arch_app::doctor::DoctorOptions {
            max_findings: options.max_findings,
            offset: options.offset,
            deep: options.deep,
        },
    ) {
        Ok(report) => report,
        Err(error) => return machine_failure(stderr, error),
    };
    let human = options.human || options.format == DoctorFormatCli::Human;
    let rendered = if human {
        let mut text = format!(
            "elr doctor: {} ({} finding{})\n",
            match report.health {
                arch_app::doctor::DoctorHealth::Healthy => "healthy",
                arch_app::doctor::DoctorHealth::Findings => "findings present",
            },
            report.total_findings,
            if report.total_findings == 1 { "" } else { "s" }
        );
        for finding in &report.findings {
            let _ = writeln!(
                &mut text,
                "{} [{}]: {}",
                finding.code, finding.finding_id, finding.message
            );
        }
        if report.truncated {
            text.push_str("findings truncated; use the continuation offset for more\n");
        }
        stdout.write_all(text.as_bytes()).map_err(|error| {
            MachineError::new(
                arch_app::ErrorKind::Internal,
                format!("write doctor report: {error}"),
                true,
            )
        })
    } else {
        write_primary_json(&report, stdout)
    };
    if let Err(error) = rendered {
        return machine_failure(stderr, error);
    }
    if report.ok {
        ExitStatus::Success
    } else {
        ExitStatus::Findings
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
    let operation = match command {
        "append" => arch_app::operation_registry::OperationId::ChangeAppend,
        "correct" => arch_app::operation_registry::OperationId::ChangeCorrect,
        "invalidate" => arch_app::operation_registry::OperationId::ChangeInvalidate,
        "supersede" => arch_app::operation_registry::OperationId::ChangeSupersede,
        _ => unreachable!("change command was validated by dispatcher"),
    };
    let bytes = match read_mutation_input(
        if cli.stdin {
            Some(stdin_path)
        } else {
            cli.input.as_deref()
        },
        cwd,
        operation.input_limit_profile().maximum_bytes(),
        "read change input",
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
    "Manage native Specification 8 working intent\n\nUsage: elr intent <COMMAND> [OPTIONS]\n\nCommands:\n  validate             Validate native Specification 8 working-intent records\n  view                 Inspect the effective native v8 view; add --working-intent for live intent\n  export               Export effective intents and their context for offline review\n  derive               Preview or save Specification 8 working intent from observations\n  pin                  Pin a Specification 8 working-intent view without accepting it\n  accept               Accept one exact Specification 8 intent pin\n  import               Atomically merge a working-intent batch\n  upsert               Atomically insert or replace one working-intent record\n\nOptions:\n  -h, --help  Print help\n"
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
    if cli.working_intent {
        let root = if cli.repo.is_absolute() {
            cli.repo
        } else {
            cwd.join(cli.repo)
        };
        let request = match (cli.input.as_deref(), cli.stdin) {
            (None, false) => arch_app::working_intent_workflow::WorkingIntentViewRequest::default(),
            (input, stdin) => match read_primary_gate_request(input, stdin, cwd) {
                Ok(request) => request,
                Err(error) => return mutation_error(stderr, &error.message),
            },
        };
        return match arch_app::working_intent_workflow::view(&root, &request) {
            Ok(response) => write_json_stdout(stdout, stderr, &response),
            Err(error) => mutation_error(stderr, &error.message),
        };
    }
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

fn run_primary_intent_derive_compat(
    arguments: Vec<OsString>,
    cwd: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match PrimaryIntentDeriveCompatCli::try_parse_from(arguments) {
        Ok(cli) => cli.options,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    match run_primary_intent(
        &PrimaryIntentCli {
            command: PrimaryIntentCommand::Derive(cli),
        },
        cwd,
        stdout,
    ) {
        Ok(status) => status,
        Err(error) => machine_failure(stderr, error),
    }
}

fn run_primary_intent_pin_compat(
    arguments: Vec<OsString>,
    cwd: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match PrimaryIntentMutationCompatCli::try_parse_from(arguments) {
        Ok(cli) => cli.options,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    match run_primary_intent(
        &PrimaryIntentCli {
            command: PrimaryIntentCommand::Pin(cli),
        },
        cwd,
        stdout,
    ) {
        Ok(status) => status,
        Err(error) => mutation_error(stderr, &error.message),
    }
}

fn run_primary_intent_accept_compat(
    arguments: Vec<OsString>,
    cwd: &Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let cli = match PrimaryIntentMutationCompatCli::try_parse_from(arguments) {
        Ok(cli) => cli.options,
        Err(error) => return clap_status(&error, stdout, stderr),
    };
    match run_primary_intent(
        &PrimaryIntentCli {
            command: PrimaryIntentCommand::Accept(cli),
        },
        cwd,
        stdout,
    ) {
        Ok(status) => status,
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
    let records = match read_bounded_file(
        &source,
        arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES,
        "read v5 migration audit source",
    )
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
            let bytes = read_bounded_file(
                &path,
                arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES,
                "read migration source",
            )?;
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
    // These are existing migration destinations, not request ingress. Their
    // complete bytes are required for exact retained-prefix comparisons, so
    // they are intentionally outside the request body limit contract.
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
    let bytes = read_bounded_file(
        &path,
        arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES,
        "read migration review decisions",
    )?;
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
    let audit_bytes = match read_bounded_file(
        &audit_path,
        arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES,
        "read reviewed migration audit",
    ) {
        Ok(bytes) => bytes,
        Err(error) => return mutation_error(stderr, &error),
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
    cli: EnrichPendingCli,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let kind = cli.kind.map(ElementKind::from);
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
    cli: EnrichAuditCli,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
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
    cli: EnrichRequestCli,
    working_directory: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let kind = cli.kind.map(ElementKind::from);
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
            let _ = writeln!(stderr, "elr: {}", error.message);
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
        let _ = writeln!(stderr, "elr: serialize enrichment request: {error}");
        ExitStatus::Failure
    } else {
        ExitStatus::Success
    }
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
    maximum_bytes: usize,
    description: &str,
) -> Result<Vec<u8>, String> {
    if let Some(path) = path.filter(|path| *path != std::path::Path::new("-")) {
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        };
        read_bounded_file(&path, maximum_bytes, description)
    } else {
        arch_app::bounded_input::read(io::stdin().lock(), maximum_bytes)
            .map_err(|error| format_bounded_input_error(description, &error, None))
    }
}

fn read_bounded_file(
    path: &Path,
    maximum_bytes: usize,
    description: &str,
) -> Result<Vec<u8>, String> {
    arch_app::bounded_input::read_file(path, maximum_bytes)
        .map_err(|error| format_bounded_input_error(description, &error, Some(path)))
}

fn format_bounded_input_error(
    description: &str,
    error: &MachineError,
    path: Option<&Path>,
) -> String {
    let location = path.map_or_else(String::new, |path| format!(" {}", path.display()));
    let details = if error.details.is_empty() {
        String::new()
    } else {
        let mut details = String::new();
        for (key, value) in &error.details {
            let _ = write!(details, " {key}={value}");
        }
        details
    };
    format!("{description}{location}: {}{details}", error.message)
}

fn run_enrich_import(
    cli: &EnrichImportCli,
    cwd: &std::path::Path,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let stdin_path = std::path::Path::new("-");
    let records = match read_mutation_input(
        if cli.stdin {
            Some(stdin_path)
        } else {
            cli.input.as_deref()
        },
        cwd,
        arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES,
        "read annotation input",
    )
    .and_then(|value| {
        arch_app::enrich_mutation::parse_annotation_input(&value).map_err(|error| error.message)
    }) {
        Ok(value) => value,
        Err(error) => return mutation_error(stderr, &error),
    };
    let context = match mutation_context(&cli.scaffold, cli.annotations.as_deref(), cwd) {
        Ok(value) => value,
        Err(error) => return mutation_error(stderr, &error.message),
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
    cli: EnrichUpsertCli,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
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
        read_mutation_input(
            Some(input),
            cwd,
            arch_app::operation_registry::MAX_OPERATION_INPUT_BYTES,
            "read annotation input",
        )
        .and_then(|value| {
            arch_app::enrich_mutation::parse_annotation_input(&value).map_err(|error| error.message)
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
            let context = mutation_context(&cli.scaffold, cli.annotations.as_deref(), cwd)
                .map_err(|error| error.message)?;
            arch_app::enrich_mutation::import_annotations(
                &context,
                vec![annotation.clone()],
                &options,
            )
            .map(|summary| (annotation, summary))
            .map_err(|error| error.message)
        })
    } else if let Some(id) = cli.id {
        let context = match mutation_context(&cli.scaffold, cli.annotations.as_deref(), cwd) {
            Ok(value) => value,
            Err(error) => return mutation_error(stderr, &error.message),
        };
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
    let _ = writeln!(stderr, "elr: {message}");
    ExitStatus::Failure
}

#[derive(Clone, Debug)]
enum EnrichViewOptions {
    Progress(EnrichProgressCli),
    Reconciliation(EnrichReconciliationCli),
    Freshness(EnrichFreshnessCli),
}

impl EnrichViewOptions {
    fn dataset(&self) -> &EnrichDatasetCli {
        match self {
            Self::Progress(cli) => &cli.dataset,
            Self::Reconciliation(cli) => &cli.dataset,
            Self::Freshness(cli) => &cli.dataset,
        }
    }

    const fn compact(&self) -> bool {
        match self {
            Self::Progress(cli) => cli.compact,
            Self::Reconciliation(cli) => cli.compact,
            Self::Freshness(cli) => cli.compact,
        }
    }
}

#[allow(clippy::too_many_lines)] // one parser-to-service mapping for related view commands
fn run_enrich_view(
    cli: EnrichViewOptions,
    cwd: &std::path::Path,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> ExitStatus {
    let dataset = cli.dataset();
    let context = match mutation_context(&dataset.scaffold, dataset.annotations.as_deref(), cwd) {
        Ok(value) => value,
        Err(error) => return mutation_error(stderr, &error.message),
    };
    let compact = cli.compact();
    let value = match cli {
        EnrichViewOptions::Progress(cli) => {
            let options = arch_app::enrich_selection::PendingOptions {
                scope: enrichment_scope(cli.scope),
                status: match cli.status {
                    Some(CoverageCli::Missing) => {
                        arch_app::enrich_selection::CoverageFilter::Missing
                    }
                    Some(CoverageCli::Partial) => {
                        arch_app::enrich_selection::CoverageFilter::Partial
                    }
                    None => arch_app::enrich_selection::CoverageFilter::Pending,
                },
                limit: cli.limit,
                ..arch_app::enrich_selection::PendingOptions::default()
            };
            serde_json::to_value(arch_app::enrich_views::progress(&context, &options)).map_err(
                |error| MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false),
            )
        }
        EnrichViewOptions::Freshness(cli) => {
            let intent = arch_app::enrich_views::intent_options(
                cli.applicability.repository,
                cli.applicability.branch,
                cli.applicability.profile,
                cli.applicability.environment,
                cli.applicability.changed_ids.into_iter().collect(),
            );
            serde_json::to_value(arch_app::freshness::assess(
                &context,
                &arch_app::freshness::FreshnessOptions {
                    intent,
                    assessment_path: cli.assessments,
                    derived_outputs: cli.derived_outputs,
                },
            ))
            .map_err(|error| {
                MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false)
            })
        }
        EnrichViewOptions::Reconciliation(cli) => {
            let intent = arch_app::enrich_views::intent_options(
                cli.applicability.repository,
                cli.applicability.branch,
                cli.applicability.profile,
                cli.applicability.environment,
                cli.applicability.changed_ids.into_iter().collect(),
            );
            arch_app::enrich_views::reconciliation(&context, &intent).and_then(|value| {
                serde_json::to_value(value).map_err(|error| {
                    MachineError::new(arch_app::ErrorKind::Internal, error.to_string(), false)
                })
            })
        }
    };
    match value {
        Ok(value) => {
            let serialized = if compact {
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

fn generate_scaffold_for_command(
    repo: &std::path::Path,
    options: &arch_app::scaffold::ScaffoldOptions,
    registry: &std::path::Path,
    read_only: bool,
) -> Result<arch_app::scaffold::ScaffoldOutput, arch_app::scaffold::ScaffoldError> {
    if read_only {
        arch_app::scaffold::generate_with_registry_read_only(repo, options, registry)
    } else {
        arch_app::scaffold::generate_with_registry(repo, options, registry)
    }
}

#[cfg(test)]
fn artifact_witness(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

struct ArtifactWitnessWriter(Sha256);

impl ArtifactWitnessWriter {
    fn new() -> Self {
        Self(Sha256::new())
    }

    fn finish(self) -> String {
        format!("sha256:{:x}", self.0.finalize())
    }
}

impl io::Write for ArtifactWitnessWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn scaffold_artifact_witness(
    output: &arch_app::scaffold::ScaffoldOutput,
) -> Result<String, arch_app::scaffold::ScaffoldError> {
    let mut writer = ArtifactWitnessWriter::new();
    output.write_jsonl(&mut writer)?;
    Ok(writer.finish())
}

fn semantic_artifact_witness(
    output: &arch_app::scaffold::ScaffoldOutput,
) -> Result<String, arch_app::scaffold::ScaffoldError> {
    let mut writer = ArtifactWitnessWriter::new();
    output.write_semantic_jsonl(&mut writer)?;
    Ok(writer.finish())
}

fn file_artifact_witness(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut writer = ArtifactWitnessWriter::new();
    io::copy(&mut file, &mut writer).ok()?;
    Some(writer.finish())
}

#[allow(clippy::too_many_lines)] // Keep one ordered Git porcelain classification boundary.
fn scaffold_source_state(repo: &Path, source_inputs: &[String]) -> serde_json::Value {
    let inside = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output();
    if !inside.is_ok_and(|output| output.status.success()) {
        return serde_json::json!({
            "vcs": "none",
            "reproducible_from_head": null,
            "action_code": "non_git_working_tree_snapshot"
        });
    }
    let head_exists = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .is_ok_and(|output| output.status.success());
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignored=matching",
        ])
        .output();
    let Ok(status) = status else {
        return serde_json::json!({
            "vcs": "git",
            "reproducible_from_head": null,
            "action_code": "git_status_unavailable"
        });
    };
    if !status.status.success() {
        return serde_json::json!({
            "vcs": "git",
            "reproducible_from_head": null,
            "action_code": "git_status_unavailable"
        });
    }
    let source_inputs = source_inputs
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let affects_source = |path: &str| {
        source_inputs.contains(path)
            || path.strip_suffix('/').is_some_and(|directory| {
                source_inputs.iter().any(|source| {
                    source.starts_with(directory)
                        && source.as_bytes().get(directory.len()) == Some(&b'/')
                })
            })
    };
    let entries = status
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .collect::<Vec<_>>();
    let mut modified = BTreeSet::new();
    let mut untracked = BTreeSet::new();
    let mut ignored = BTreeSet::new();
    let mut index = 0;
    while index < entries.len() {
        let entry = entries[index];
        if entry.len() < 4 {
            index += 1;
            continue;
        }
        let code = &entry[..2];
        let path = String::from_utf8_lossy(&entry[3..]).replace('\\', "/");
        if affects_source(&path) {
            match code {
                b"??" => {
                    untracked.insert(path);
                }
                b"!!" => {
                    ignored.insert(path);
                }
                _ => {
                    modified.insert(path);
                }
            }
        }
        if code.iter().any(|value| matches!(value, b'R' | b'C')) {
            index += 1;
        }
        index += 1;
    }
    let dirty = !modified.is_empty() || !untracked.is_empty() || !ignored.is_empty();
    let bounded = |values: &BTreeSet<String>| values.iter().take(128).cloned().collect::<Vec<_>>();
    serde_json::json!({
        "vcs": "git",
        "head_available": head_exists,
        "reproducible_from_head": head_exists && !dirty,
        "modified": {"count": modified.len(), "paths": bounded(&modified), "truncated": modified.len() > 128},
        "untracked": {"count": untracked.len(), "paths": bounded(&untracked), "truncated": untracked.len() > 128},
        "ignored": {"count": ignored.len(), "paths": bounded(&ignored), "truncated": ignored.len() > 128},
        "action_code": if dirty {"commit_or_remove_uncommitted_source_inputs"} else if head_exists {"none"} else {"commit_source_inputs"}
    })
}

#[allow(clippy::too_many_arguments)] // Receipt binds three exact artifacts and their freshness.
fn scaffold_receipt(
    repo: &Path,
    out: &Path,
    observations: &Path,
    registry: &Path,
    output: &arch_app::scaffold::ScaffoldOutput,
    mode: &str,
    scaffold_fresh: bool,
    observations_fresh: bool,
) -> Result<serde_json::Value, arch_app::scaffold::ScaffoldError> {
    let scaffold_witness = scaffold_artifact_witness(output)?;
    let observation_witness = semantic_artifact_witness(output)?;
    let observed_elements = output
        .semantic_records
        .iter()
        .filter(|record| matches!(record, arch_schema::V6Record::ObservedElement(_)))
        .count();
    let observed_relationships = output
        .semantic_records
        .iter()
        .filter(|record| matches!(record, arch_schema::V6Record::ObservedRelationship(_)))
        .count();
    let registry_witness = file_artifact_witness(registry);
    Ok(serde_json::json!({
        "schema_version": "elements.scaffold-receipt/1.0",
        "operation": "structural.scaffold.refresh",
        "mode": mode,
        "repository": repo.display().to_string(),
        "source_snapshot": output.source_snapshot,
        "source_state": scaffold_source_state(repo, &output.source_inputs),
        "artifacts": {
            "scaffold": {
                "path": out.display().to_string(),
                "status": if scaffold_fresh {"fresh"} else {"stale"},
                "record_count": output.records.len(),
                "content_witness": scaffold_witness
            },
            "observations": {
                "path": observations.display().to_string(),
                "status": if observations_fresh {"fresh"} else {"stale"},
                "record_count": output.semantic_records.len(),
                "element_count": observed_elements,
                "relationship_count": observed_relationships,
                "content_witness": observation_witness
            },
            "registry": {
                "path": registry.display().to_string(),
                "content_witness": registry_witness,
                "before_count": output.registry.before_count,
                "after_count": output.registry.after_count,
                "created_count": output.registry.created_count,
                "reused_count": output.registry.reused_count,
                "changed_count": output.registry.changed_count,
                "persisted": output.registry.persisted
            }
        },
        "warnings": output.warnings
    }))
}

fn scaffold_write_failure(
    stderr: &mut impl io::Write,
    operation: &str,
    path: &Path,
    error: &arch_app::scaffold::ScaffoldError,
    partial_write: bool,
) -> ExitStatus {
    machine_failure(
        stderr,
        MachineError::new(
            arch_app::ErrorKind::Internal,
            format!(
                "scaffold {operation} failed for {}: {error}",
                path.display()
            ),
            true,
        )
        .with_detail("operation", operation)
        .with_detail("path", path.display().to_string())
        .with_detail("partial_write", partial_write.to_string())
        .with_detail("next_action", "inspect_artifacts_and_rerun_scaffold"),
    )
}

#[allow(clippy::too_many_lines)] // One command keeps generation, check, and write outcomes aligned.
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
    let observations = repo.join(arch_app::scaffold::DEFAULT_OBSERVATIONS_OUTPUT);
    let metadata_path = repo.join(arch_app::change_provider::DEFAULT_PROJECT_METADATA);
    let metadata = match arch_app::change_provider::load_project_metadata(&metadata_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = writeln!(
                stderr,
                "elr: scaffold refresh requires initialized project metadata: {}",
                error.message
            );
            return ExitStatus::Failure;
        }
    };
    let options = arch_app::scaffold::ScaffoldOptions {
        languages: cli.language.into_iter().collect(),
    };
    if !cli.check {
        let cache_path = repo.join(arch_app::structural_cache::DEFAULT_CACHE_PATH);
        if let Ok(mut cache) = arch_app::structural_cache::StructuralCache::open(&cache_path) {
            match arch_app::scaffold::refresh_with_registry_and_cache(
                &repo,
                &options,
                &registry,
                &out,
                &observations,
                &mut cache,
            ) {
                Ok((output, _, _)) => match scaffold_receipt(
                    &repo,
                    &out,
                    &observations,
                    &registry,
                    &output,
                    "write",
                    true,
                    true,
                ) {
                    Ok(receipt) => {
                        let _ = serde_json::to_writer(&mut *stdout, &receipt);
                        let _ = writeln!(stdout);
                        return ExitStatus::Success;
                    }
                    Err(error) => {
                        let _ = writeln!(stderr, "elr: {error}");
                        return ExitStatus::Failure;
                    }
                },
                Err(error) => {
                    let _ = writeln!(stderr, "elr: {error}");
                    return ExitStatus::Failure;
                }
            }
        }
    }
    let output = match generate_scaffold_for_command(&repo, &options, &registry, cli.check) {
        Ok(output) => output,
        Err(error) => {
            let _ = writeln!(stderr, "elr: {error}");
            return ExitStatus::Failure;
        }
    };
    if let Err(error) = output.validate_project_id(metadata.project_id()) {
        let _ = writeln!(stderr, "elr: {error}");
        return ExitStatus::Failure;
    }
    let scaffold_fresh = match arch_app::scaffold::is_fresh(&output, &out) {
        Ok(value) => value,
        Err(error) => {
            let _ = writeln!(stderr, "elr: {error}");
            return ExitStatus::Failure;
        }
    };
    let observations_fresh = match arch_app::scaffold::is_observations_fresh(&output, &observations)
    {
        Ok(value) => value,
        Err(error) => {
            let _ = writeln!(stderr, "elr: {error}");
            return ExitStatus::Failure;
        }
    };
    if cli.check {
        match scaffold_receipt(
            &repo,
            &out,
            &observations,
            &registry,
            &output,
            "check",
            scaffold_fresh,
            observations_fresh,
        ) {
            Ok(receipt) => {
                let _ = serde_json::to_writer(&mut *stdout, &receipt);
                let _ = writeln!(stdout);
                if scaffold_fresh && observations_fresh {
                    ExitStatus::Success
                } else {
                    ExitStatus::Failure
                }
            }
            Err(error) => {
                let _ = writeln!(stderr, "elr: {error}");
                ExitStatus::Failure
            }
        }
    } else {
        match (
            arch_app::scaffold::write_artifact(&output, &out),
            arch_app::scaffold::write_semantic_artifact(&output, &observations),
        ) {
            (Ok(()), Ok(())) => {
                match scaffold_receipt(
                    &repo,
                    &out,
                    &observations,
                    &registry,
                    &output,
                    "write",
                    true,
                    true,
                ) {
                    Ok(receipt) => {
                        let _ = serde_json::to_writer(&mut *stdout, &receipt);
                        let _ = writeln!(stdout);
                        ExitStatus::Success
                    }
                    Err(error) => {
                        let _ = writeln!(stderr, "elr: {error}");
                        ExitStatus::Failure
                    }
                }
            }
            (Err(error), _) => scaffold_write_failure(
                stderr,
                "write_scaffold",
                &out,
                &error,
                output.registry.persisted,
            ),
            (Ok(()), Err(error)) => {
                scaffold_write_failure(stderr, "write_observations", &observations, &error, true)
            }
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
        "elr: warning: `elr merge` exports a presentation artifact only; it is not a canonical dataset"
    );
    let (bytes, result) = match arch_app::merge::export(&scaffold, annotations.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            let _ = writeln!(stderr, "elr merge: {}", error.message);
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
        let _ = writeln!(stderr, "elr merge: {}", error.message);
        return ExitStatus::Failure;
    }
    for warning in result.warnings {
        let _ = writeln!(stderr, "elr merge: warning: {warning}");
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

/// Runs the `elr` command-line entry point.
///
/// # Panics
///
/// Panics only if an internal [`ExitStatus`] value cannot be represented as a
/// process exit byte; the enum's defined variants are all within that range.
pub fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "session")
    {
        let working_directory = match std::env::current_dir() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("elr: determine current directory: {error}");
                return ExitCode::FAILURE;
            }
        };
        let stdin = io::stdin();
        let stdout = io::stdout();
        let result = if std::env::var_os("ELEMENTS_SESSION_PROFILE").is_some() {
            let stderr = io::stderr();
            arch_session_server::Server::with_performance_writer(
                stdout.lock(),
                working_directory,
                stderr.lock(),
            )
            .run(&mut io::BufReader::new(stdin))
        } else {
            arch_session_server::Server::new(stdout.lock(), working_directory)
                .run(&mut io::BufReader::new(stdin))
        };
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("elr session: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let working_directory = match std::env::current_dir() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("elr: determine current directory: {error}");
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

    use clap::CommandFactory;

    use super::*;

    fn change_record(id: &str) -> String {
        format!(
            r#"{{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"{id}","revision":1,"action":"modify","reason":"CLI fixture","element_ids":["el:api"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{{}},"outcome":"completed"}}"#
        )
    }

    #[test]
    fn primary_json_writer_accepts_the_boundary_and_rejects_oversize() {
        let maximum = arch_app::operation_registry::MAX_OPERATION_OUTPUT_BYTES;
        let empty = serde_json::to_vec(&serde_json::json!({"payload": ""})).unwrap();
        let at_boundary_payload = "x".repeat(maximum - empty.len() - 1);
        let at_boundary = serde_json::json!({"payload": at_boundary_payload});
        assert_eq!(serde_json::to_vec(&at_boundary).unwrap().len() + 1, maximum);
        let mut stdout = Vec::new();
        write_primary_json(&at_boundary, &mut stdout).unwrap();
        assert_eq!(stdout.len(), maximum);
        assert_eq!(stdout.last(), Some(&b'\n'));

        let oversize = serde_json::json!({"payload": "x".repeat(maximum - empty.len())});
        let mut stdout = Vec::new();
        let error = write_primary_json(&oversize, &mut stdout).unwrap_err();
        assert_eq!(error.kind, arch_app::ErrorKind::InvalidInput);
        let maximum_text = maximum.to_string();
        assert_eq!(
            error
                .details
                .get("maximum_output_bytes")
                .map(String::as_str),
            Some(maximum_text.as_str())
        );
        assert!(stdout.is_empty());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn advertised_correspondence_cli_routes_execute_the_production_workflow() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        let mut authority = String::new();
        let mut observations = String::new();
        for line in include_str!("../../../testdata/specification-v6/wire-contracts.jsonl").lines()
        {
            match arch_schema::decode_v6_record(line).unwrap() {
                arch_schema::V6Record::PlannedAssertion(_) => {
                    authority.push_str(line);
                    authority.push('\n');
                }
                arch_schema::V6Record::Correspondence(_)
                | arch_schema::V6Record::Reconciliation(_) => {}
                _ => {
                    observations.push_str(line);
                    observations.push('\n');
                }
            }
        }
        fs::write(root.path().join(".elements/elements.v6.jsonl"), authority).unwrap();
        fs::write(
            root.path().join(".elements/elements.observations.jsonl"),
            observations,
        )
        .unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "capabilities", "--detail", "expert"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let capabilities: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let operations = capabilities["operations"].as_array().unwrap();
        for (operation_id, selector) in [
            ("architecture.correspondence.candidates", "candidates"),
            ("architecture.correspondence.plan", "plan"),
            ("architecture.correspondence.approve", "approve"),
            ("architecture.correspondence.apply", "apply"),
        ] {
            assert!(
                !operations
                    .iter()
                    .any(|operation| operation["operation_id"] == operation_id)
            );
            stdout.clear();
            assert_eq!(
                run_from(
                    [
                        "x",
                        "capabilities",
                        "--detail",
                        "expert",
                        "--operation",
                        operation_id,
                    ],
                    root.path(),
                    &mut stdout,
                    &mut stderr,
                ),
                ExitStatus::Success
            );
            let selected: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(selected["operations"][0]["legacy_only"], true);
            let route = &selected["operations"][0]["routes"][0];
            assert_eq!(route["route"], "correspondence");
            assert_eq!(route["selector"], selector);
        }
        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--detail",
                    "expert",
                    "--operation",
                    "architecture.correspondence.plan",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let explicit_plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let contract = &explicit_plan["operations"][0]["contract"];
        let resolved = contract["examples"]
            .as_array()
            .unwrap()
            .iter()
            .find(|example| example["variant"] == "resolved")
            .unwrap();
        fs::write(
            root.path().join("correspondence.json"),
            serde_json::to_vec(&resolved["record"]).unwrap(),
        )
        .unwrap();
        let assertion_id = resolved["record"]["planned_assertion_id"].as_str().unwrap();

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "correspondence", "candidates", assertion_id],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap()["status"],
            "candidates_only_no_selection"
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "correspondence",
                    "plan",
                    "--input",
                    "correspondence.json",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let digest = plan["plan"]["plan_digest"].as_str().unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "correspondence",
                    "approve",
                    digest,
                    "--actor",
                    "user:reviewer",
                    "--reason",
                    "reviewed advertised route",
                    "--decided-at",
                    "2026-08-05T05:00:00Z",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "correspondence",
                    "apply",
                    digest,
                    "--actor",
                    "user:reviewer",
                    "--applied-at",
                    "2026-08-05T05:01:00Z",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap()["status"],
            "applied"
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn atomic_intent_builders_emit_their_strict_workflow_requests() {
        let root = tempfile::tempdir().unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-addition-plan",
                    "--node-id",
                    "plan:new",
                    "--recorded-at",
                    "2026-08-05T12:00:00Z",
                    "--emit-request",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let addition: arch_app::atomic_intent_addition::AtomicIntentAdditionRequest =
            serde_json::from_slice(&stdout).unwrap();
        assert_eq!(addition.proposals[0].assertion_id.as_str(), "plan:new");
        assert_eq!(
            addition.proposals[0].revision_id.as_str(),
            "assertion-revision:new:1"
        );
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.3.0");

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-withdrawal-plan",
                    "--assertion-id",
                    "plan:system",
                    "--expected-revision-id",
                    "assertion-revision:system:1",
                    "--expected-content-witness",
                    "sha256:acae41cc4d20efe1fddcee6ce4c980eba327c5d73da9920e8dc16c2de98b3f22",
                    "--revision-id",
                    "assertion-revision:system:2",
                    "--authority-witness",
                    "sha256:9999999999999999999999999999999999999999999999999999999999999999",
                    "--recorded-at",
                    "2026-08-05T12:00:00Z",
                    "--emit-request",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let withdrawal: arch_app::atomic_intent_withdrawal::AtomicIntentWithdrawalRequest =
            serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            withdrawal.withdrawals[0].assertion_id.as_str(),
            "plan:system"
        );
        assert!(withdrawal.expansion.is_empty());
        assert!(stderr.is_empty());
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
                    "elr",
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
        assert_eq!(capabilities["schema_version"], "elements.capabilities/4.0");
        assert_eq!(
            capabilities["registry_schema_version"],
            arch_app::operation_registry::REGISTRY_SCHEMA_VERSION
        );
        assert_eq!(capabilities["provider"], "elements");
        assert_eq!(capabilities["requested_detail"], "concise");
        assert_eq!(
            capabilities["supported_detail_modes"],
            serde_json::json!(["concise", "targeted", "expert"])
        );
        let operations = capabilities["operations"].as_array().unwrap();
        assert_eq!(
            operations.len(),
            arch_app::operation_registry::operations()
                .iter()
                .filter(|operation| {
                    !arch_app::operation_registry::legacy_only_operation(operation.id)
                })
                .count()
        );
        assert!(operations.iter().any(|operation| {
            operation["operation_id"] == "structural.summary"
                && operation["input_schema"]
                    .as_str()
                    .is_some_and(|schema| schema.starts_with("elements."))
                && operation["bounds"]["maximum_output_bytes"].as_u64() == Some(8 * 1024 * 1024)
        }));
        assert!(operations.iter().any(|operation| {
            operation["operation_id"] == "structural.type_uses"
                && operation["output_schema"] == "elements.type-uses/1.0"
                && operation["bounds"]["supports_continuation"] == false
                && operation["evidence"] == "intrinsic"
        }));
        assert!(
            capabilities["bounds"]["maximum_output_bytes"]
                .as_u64()
                .unwrap()
                <= 256 * 1024
        );
        let primary_bytes = stdout.clone();
        let mutation_operation = operations
            .iter()
            .find(|operation| operation["operation_id"] == "architecture.intent.view")
            .unwrap();
        assert!(mutation_operation.get("contract").is_none());

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--detail",
                    "targeted",
                    "--operation",
                    "architecture.mutation.plan",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let targeted: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let targeted_contract = targeted["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|operation| operation["operation_id"] == "architecture.mutation.plan")
            .and_then(|operation| operation.get("contract"))
            .unwrap();
        assert_eq!(
            targeted_contract["schema_version"],
            "elements.architecture.mutation-plan.request/1.0"
        );
        assert!(targeted_contract["examples"].as_array().unwrap().is_empty());
        assert_eq!(
            targeted_contract["discovery_route"],
            "elr capabilities --detail expert --operation architecture.mutation.plan"
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--detail",
                    "targeted",
                    "--operation",
                    "structural.type_uses",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let type_uses_capability: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let selected_type_uses = &type_uses_capability["operations"][0];
        assert_eq!(
            type_uses_capability["operations"].as_array().unwrap().len(),
            1
        );
        assert_eq!(selected_type_uses["operation_id"], "structural.type_uses");
        assert_eq!(
            selected_type_uses["output_schema"],
            "elements.type-uses/1.0"
        );
        assert_eq!(selected_type_uses["bounds"]["default_items"], 100);
        assert_eq!(selected_type_uses["bounds"]["maximum_items"], 1000);
        assert_eq!(selected_type_uses["freshness"], "require_current");
        assert_eq!(
            selected_type_uses["source_query"]["supported_roles"],
            serde_json::json!(["accepts", "returns", "stores", "constructs"])
        );
        assert_eq!(
            selected_type_uses["source_query"]["supported_languages"],
            serde_json::json!(["rust", "go", "python"])
        );
        let anchors = selected_type_uses["source_query"]["supported_anchors"]
            .as_array()
            .unwrap();
        assert!(anchors.iter().any(|a| {
            a["language"] == "go"
                && a["element_kinds"] == serde_json::json!(["type", "interface"])
                && a["coverage"]
                    .as_str()
                    .is_some_and(|s| s.contains("composite literals"))
        }));

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--detail",
                    "expert",
                    "--operation",
                    "structural.type_uses",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let expert_type_uses: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            expert_type_uses["operations"][0]["routes"][0]["route"],
            "type-uses"
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--detail",
                    "targeted",
                    "--operation",
                    "structural.node",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let selected: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(selected["operations"].as_array().unwrap().len(), 1);
        assert_eq!(selected["operations"][0]["operation_id"], "structural.node");
        assert!(selected["operations"][0].get("routes").is_none());
        assert!(
            selected["operations"][0]
                .get("compatibility_aliases")
                .is_none()
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--recipe",
                    "working-intent.live-correspondence",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let selected_recipe: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(selected_recipe["recipes"].as_array().unwrap().len(), 1);

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--detail",
                    "targeted",
                    "--operation",
                    "not.a.real.operation",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(String::from_utf8_lossy(&stderr).contains("unknown canonical operation"));

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--detail",
                    "expert",
                    "--operation",
                    "architecture.mutation.plan",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let expert: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let expert_contract = expert["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|operation| operation["operation_id"] == "architecture.mutation.plan")
            .and_then(|operation| operation.get("contract"))
            .unwrap();
        assert_eq!(expert_contract["bounds"]["maximum_examples"], 12);
        assert_eq!(expert_contract["examples"].as_array().unwrap().len(), 12);
        for example in expert_contract["examples"].as_array().unwrap() {
            arch_app::architecture_request::parse_request(&example["request"])
                .expect("capability example must use the production parser");
        }
        assert!(
            serde_json::to_vec(&expert).unwrap().len()
                <= arch_app::operation_registry::MAX_CAPABILITY_DISCOVERY_BYTES
        );

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "capabilities", "--contract-version", "1.0"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let legacy: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(legacy["schema_version"], "elements.capabilities/1.0");
        assert_eq!(legacy["reference_versions"], serde_json::json!(["4.0"]));
        assert_eq!(legacy["capabilities"].as_array().unwrap().len(), 1);
        assert_eq!(
            fs::read(&ledger_path).unwrap(),
            original,
            "capability discovery must remain read-only"
        );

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
            "semantic_graph.records",
            "relationship_registry.records",
            "observation_coverage.records",
            "correspondence.records",
            "reconciliation.records",
            "change_anchor.records",
            "lens_registry.records",
        ] {
            assert!(operations.contains(operation), "missing {operation}");
        }
        assert_eq!(operations.len(), 8);
        assert!(operations.iter().all(|operation| {
            !operation.starts_with("workflow.")
                && !operation.starts_with("migration.")
                && !operation.starts_with("legacy.")
        }));

        assert_ne!(primary_bytes, stdout);
        let structural_operations = native["structural_operations"].as_array().unwrap();
        for (operation, route) in [
            ("architecture.reconcile", "reconcile"),
            ("architecture.explain", "explain"),
        ] {
            let operation = structural_operations
                .iter()
                .find(|candidate| candidate["id"] == operation)
                .unwrap();
            assert!(
                operation["transports"].as_array().unwrap().iter().any(
                    |binding| binding["transport"] == "direct_cli" && binding["route"] == route
                )
            );
        }

        stdout.clear();
        assert_eq!(
            run_from(["x", "capabilities"], root.path(), &mut stdout, &mut stderr,),
            ExitStatus::Success
        );
        assert_eq!(
            primary_bytes, stdout,
            "registry discovery must be byte-stable"
        );

        stdout.clear();
        stderr.clear();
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
    fn capabilities_accept_explicit_repository_without_changing_static_registry_data() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let mut implicit = Vec::new();
        let mut explicit = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "capabilities"],
                first.path(),
                &mut implicit,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert_eq!(
            run_from(
                [
                    "x",
                    "capabilities",
                    "--repo",
                    second.path().to_str().unwrap(),
                ],
                first.path(),
                &mut explicit,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert_eq!(implicit, explicit);

        explicit.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "capabilities", "--repo", "missing"],
                first.path(),
                &mut explicit,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        let error: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(error["error"]["kind"], "invalid_input");
        assert!(explicit.is_empty());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn specification_8_cli_matches_canonical_view_and_derive_results() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        let element = serde_json::from_value(serde_json::json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": "intent:cli",
            "revision_id": "revision:cli:1",
            "content_witness": format!("sha256:{}", "a".repeat(64)),
            "lifecycle": "working",
            "kind": "semantic/service",
            "name": "cli",
            "content": {"purpose": "transport parity"},
            "recorded_at": "2026-08-19T00:00:00Z"
        }))
        .unwrap();
        let mut workspace =
            arch_app::working_intent::WorkingIntentWorkspace::in_memory(root.path(), [element])
                .unwrap();
        workspace.replace_all(workspace.elements().clone()).unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "intent", "view", "--working-intent", "--repo", ".",],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        let direct_view = arch_app::working_intent_workflow::view(
            root.path(),
            &arch_app::working_intent_workflow::WorkingIntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap(),
            serde_json::to_value(direct_view).unwrap()
        );

        let pin = arch_app::working_intent_workflow::pin(
            root.path(),
            &arch_app::working_intent_workflow::WorkingIntentPinRequest {
                view: arch_app::working_intent_workflow::WorkingIntentViewRequest::default(),
                provenance: arch_app::intent_pinning::IntentPinProvenance {
                    actor: arch_schema::V6Identity::new("agent:cli-test").unwrap(),
                    pinned_at: arch_schema::V6Identity::new("2026-08-19T00:01:00Z").unwrap(),
                },
            },
        )
        .unwrap();
        let mismatched_view = serde_json::json!({
            "pin_id": pin.pin_id,
            "version": {
                "mode": "pinned",
                "revision_id": "intent-pin:unrelated",
                "witness": pin.view_witness,
                "object_id": pin.object_id
            }
        });
        fs::write(
            root.path().join("mismatched-view.json"),
            serde_json::to_vec(&mismatched_view).unwrap(),
        )
        .unwrap();
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "view",
                    "--working-intent",
                    "--repo",
                    ".",
                    "--input",
                    "mismatched-view.json",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        assert!(
            String::from_utf8(stderr.clone())
                .unwrap()
                .contains("revision mismatch")
        );

        let derive_request = serde_json::json!({
            "schema_version": "elements.as-built-working-derivation/1.0",
            "derivation_id": "derivation:cli",
            "policy": {
                "policy_id": "policy:as-built",
                "policy_version": "policy:as-built:1",
                "source_scope": {
                    "scope_id": "scope:source",
                    "production_sources": "include",
                    "tests": "exclude",
                    "generated_code": "exclude",
                    "third_party_code": "exclude",
                    "unsupported_languages": "omit"
                }
            }
        });
        fs::write(
            root.path().join("derive.json"),
            serde_json::to_vec(&derive_request).unwrap(),
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "derive",
                    "--repo",
                    ".",
                    "--input",
                    "derive.json",
                    "--detail",
                    "full",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let direct_derive = arch_app::working_intent_workflow::derive(
            root.path(),
            &arch_app::working_intent_workflow::WorkingIntentDeriveRequest {
                request: serde_json::from_value(derive_request).unwrap(),
                save: false,
            },
        )
        .unwrap();
        let mut cli_derive = serde_json::from_slice::<serde_json::Value>(&stdout).unwrap();
        let projection = cli_derive
            .as_object_mut()
            .unwrap()
            .remove("projection")
            .unwrap();
        assert_eq!(projection["detail"], "full");
        assert_eq!(cli_derive, serde_json::to_value(direct_derive).unwrap());
    }

    #[test]
    fn node_builder_emits_canonical_request_and_preserves_plan_digest_parity() {
        let root = tempfile::tempdir().unwrap();
        let arguments = [
            "x",
            "plan",
            "--node-id",
            "assertion:cli-node",
            "--node-name",
            "CLI node",
            "--project-id",
            "project:cli",
            "--element-kind",
            "semantic/package",
            "--direct-realization",
            "permitted",
            "--actor",
            "user:architect",
            "--recorded-at",
            "2026-08-05T12:00:00Z",
            "--rationale",
            "Keep the CLI node explicit",
            "--emit-request",
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(arguments, root.path(), &mut stdout, &mut stderr),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        let request: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        arch_app::architecture_request::parse_request(&request).unwrap();
        fs::write(
            root.path().join("node-request.json"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "plan",
                    "--node-id",
                    "assertion:cli-node",
                    "--node-name",
                    "CLI node",
                    "--project-id",
                    "project:cli",
                    "--element-kind",
                    "semantic/package",
                    "--direct-realization",
                    "permitted",
                    "--actor",
                    "user:architect",
                    "--recorded-at",
                    "2026-08-05T12:00:00Z",
                    "--rationale",
                    "Keep the CLI node explicit",
                    "--ephemeral",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let convenience_plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "plan", "--input", "node-request.json", "--ephemeral"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let canonical_plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            convenience_plan["plan_digest"],
            canonical_plan["plan_digest"]
        );
        assert!(
            !root
                .path()
                .join(".elements/elements.architecture-decisions.jsonl")
                .exists()
        );
    }

    #[allow(clippy::too_many_lines)] // One end-to-end test keeps request and digest parity together.
    #[test]
    fn placement_builder_emits_canonical_request_and_preserves_plan_digest_parity() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir_all(&elements).unwrap();
        fs::write(
            elements.join("elements.v6.jsonl"),
            include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl"),
        )
        .unwrap();
        let direct = [
            "x",
            "intent-addition-plan",
            "--placement-id",
            "assertion:cli-placement",
            "--placement-ancestor-id",
            "plan:system",
            "--placement-descendant-id",
            "plan:system",
            "--project-id",
            "project:cli",
            "--actor",
            "user:architect",
            "--recorded-at",
            "2026-08-05T12:00:00Z",
            "--rationale",
            "Keep the service directly contained",
            "--emit-request",
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(direct, root.path(), &mut stdout, &mut stderr),
            ExitStatus::Success
        );
        assert!(stderr.is_empty());
        let request: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let expected = serde_json::json!({
            "schema_version": "elements.atomic_intent_addition/1.0",
            "proposals": [{
                "assertion_id": "assertion:cli-placement",
                "revision_id": "assertion-revision:assertion:cli-placement:1",
                "recorded_at": "2026-08-05T12:00:00Z",
                "project_id": "project:cli",
                "applicability": {"project_id": "project:cli", "semantic_plane": "semantic"},
                "provenance": {"kind": "declared", "actor": "user:architect"},
                "rationale": "Keep the service directly contained",
                "target": {
                    "kind": "placement",
                    "ancestor": {"planned_element_id": "plan:system"},
                    "descendant": {"planned_element_id": "plan:system"},
                    "match": "direct",
                    "composition_type_ids": ["elements.core/semantic_member_of"]
                },
                "realization_work_refs": []
            }],
            "correspondences": []
        });
        assert_eq!(request, expected);
        fs::write(
            root.path().join("placement-request.json"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-addition-plan",
                    "--placement-id",
                    "assertion:cli-placement",
                    "--placement-ancestor-id",
                    "plan:system",
                    "--placement-descendant-id",
                    "plan:system",
                    "--project-id",
                    "project:cli",
                    "--actor",
                    "user:architect",
                    "--recorded-at",
                    "2026-08-05T12:00:00Z",
                    "--rationale",
                    "Keep the service directly contained",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let convenience_plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-addition-plan",
                    "--input",
                    "placement-request.json",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let canonical_plan: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            convenience_plan["plan_digest"],
            canonical_plan["plan_digest"]
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-addition-plan",
                    "--placement-id",
                    "assertion:cli-descendant-placement",
                    "--placement-ancestor-id",
                    "plan:system",
                    "--placement-descendant-id",
                    "plan:system",
                    "--placement-match",
                    "descendant-path",
                    "--recorded-at",
                    "2026-08-05T12:00:00Z",
                    "--emit-request",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let descendant: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            descendant["proposals"][0]["target"]["match"],
            "descendant_path"
        );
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

    fn working_intent_element(id: &str, revision: &str, name: &str) -> String {
        serde_json::json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": id,
            "revision_id": revision,
            "lifecycle": "working",
            "kind": "semantic/service",
            "name": name,
            "content": {"purpose": name},
            "recorded_at": "2026-09-01T00:00:00Z"
        })
        .to_string()
    }

    #[test]
    fn intent_dry_run_emits_json_without_writing() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join("input.json"),
            working_intent_element("intent:one", "revision:one:1", "one"),
        )
        .unwrap();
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
        assert!(
            !root
                .path()
                .join(arch_app::working_intent::DEFAULT_WORKING_INTENT_STORE)
                .exists()
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn intent_export_cannot_create_a_repository_authority() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path()
                .join(arch_app::working_intent::DEFAULT_WORKING_INTENT_STORE),
            working_intent_element("intent:one", "revision:one:1", "one"),
        )
        .unwrap();
        let destination = ".elements/elements.registry.jsonl";
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_ne!(
            run_from(
                ["elr", "intent", "export", "--out", destination],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert!(String::from_utf8_lossy(&stderr).contains("outside .elements"));
        assert!(stdout.is_empty());
        assert!(!root.path().join(destination).exists());
    }

    #[test]
    fn intent_import_and_upsert_preserve_unrelated_records() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join("import.json"),
            format!(
                "[{},{}]",
                working_intent_element("intent:one", "revision:one:1", "one"),
                working_intent_element("intent:two", "revision:two:1", "two")
            ),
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
        fs::write(
            root.path().join("update.json"),
            working_intent_element("intent:one", "revision:one:2", "updated one"),
        )
        .unwrap();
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
        assert_eq!(response["summary"]["element_count"], 2);

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "intent", "view", "--working-intent", "--repo", "."],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let view: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(view["view"]["elements"].as_array().unwrap().len(), 2);
        assert_eq!(view["view"]["elements"][0]["name"], "updated one");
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
    fn invalid_intent_upsert_is_atomic_and_input_conflict_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path()
                .join(arch_app::working_intent::DEFAULT_WORKING_INTENT_STORE),
            format!(
                "{}\n",
                working_intent_element("intent:one", "revision:one:1", "one")
            ),
        )
        .unwrap();
        fs::write(
            root.path().join("invalid.json"),
            r#"{"schema_version":"elements.intent-element/8.0","record_type":"intent_element","intent_element_id":"intent:one","revision_id":"revision:one:2","lifecycle":"working","kind":""}"#,
        )
        .unwrap();
        let working_path = root
            .path()
            .join(arch_app::working_intent::DEFAULT_WORKING_INTENT_STORE);
        let before = fs::read(&working_path).unwrap();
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
        assert!(String::from_utf8_lossy(&stderr).contains("identity must not be blank"));
        assert_eq!(fs::read(&working_path).unwrap(), before);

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

    #[test]
    fn directory_kind_is_accepted_and_expands_exactly() {
        let parsed = "directory".parse::<KindSet>().unwrap();
        assert_eq!(
            explicit_kinds(&parsed),
            BTreeSet::from([ElementKind::Directory])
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
                    "elr",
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
                    "elr",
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
    fn prefixed_subcommands_explain_correct_invocation() {
        let cases = [
            (vec!["elr", "--doctor"], "doctor", "elr doctor"),
            (vec!["elr", "--summary"], "summary", "elr summary"),
            (
                vec!["elr", "doctor", "--repair"],
                "repair",
                "elr doctor repair",
            ),
            (vec!["elr", "intent", "--view"], "view", "elr intent view"),
        ];
        for (arguments, name, invocation) in cases {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                run_from(arguments, Path::new("."), &mut stdout, &mut stderr),
                ExitStatus::Failure
            );
            assert!(stdout.is_empty());
            assert_eq!(
                String::from_utf8(stderr).unwrap(),
                format!("error: '{name}' is a subcommand; run it without '--': `{invocation}`\n")
            );
        }
    }

    #[test]
    fn subcommand_diagnostic_ignores_options_and_values() {
        for arguments in [
            vec!["elr", "--help"],
            vec!["elr", "--version"],
            vec!["elr", "--unknown"],
            vec!["elr", "doctor", "--human"],
            vec!["elr", "doctor", "--repo", "--repair"],
            vec!["elr", "search", "--", "--doctor"],
            vec!["elr", "search", "doctor", "--summary"],
        ] {
            let arguments: Vec<OsString> = arguments.into_iter().map(Into::into).collect();
            assert_eq!(prefixed_subcommand_diagnostic(&arguments), None);
        }
    }

    #[test]
    fn canonical_commands_use_subcommands_and_named_dataset_input() {
        assert!(matches!(
            PrimaryCli::try_parse_from([
                "elr",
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
            PrimaryCli::try_parse_from(["elr", "search", "literal"])
                .unwrap()
                .command,
            PrimaryCommand::Search(_)
        ));
        assert!(matches!(
            PrimaryCli::try_parse_from([
                "elr",
                "type-uses",
                "type:Widget",
            ])
            .unwrap()
            .command,
            PrimaryCommand::TypeUses(PrimaryTypeUsesCli { id, limit: 100, repo: None })
                if id == "type:Widget"
        ));
        assert!(
            PrimaryCli::try_parse_from([
                "elr",
                "type-uses",
                "type:Widget",
                "--repo",
                "fixture",
                "--limit",
                "1001",
            ])
            .is_err()
        );
        assert!(
            PrimaryCli::try_parse_from(["elr", "summary", "data.jsonl"]).is_err(),
            "canonical commands must not accept a positional scaffold"
        );
    }

    #[test]
    fn containment_candidate_planner_is_a_bounded_correspondence_subcommand() {
        assert!(matches!(
            PrimaryCli::try_parse_from([
                "elr",
                "correspondence",
                "containment-plan",
                "--repo",
                "fixture",
                "--limit",
                "2",
            ])
            .unwrap()
            .command,
            PrimaryCommand::Correspondence(PrimaryCorrespondenceCli {
                command: PrimaryCorrespondenceCommand::ContainmentPlan(_)
            })
        ));
        assert!(
            PrimaryCli::try_parse_from([
                "elr",
                "correspondence",
                "containment-plan",
                "--limit",
                "0",
            ])
            .is_err()
        );
    }

    #[test]
    fn superseded_intent_routes_remain_explicitly_parseable() {
        for command in [
            "intent-set-add-root-plan",
            "intent-set-replace-plan",
            "as-built-bootstrap-plan",
            "intent-set-transaction-plan",
            "intent-set-transaction-approve",
            "intent-set-transaction-apply",
        ] {
            assert!(
                PrimaryCli::try_parse_from(["elr", command, "--stdin"]).is_ok(),
                "missing intent-set command {command}"
            );
        }
        assert!(PrimaryCli::try_parse_from(["elr", "as-built-projection"]).is_ok());
    }

    #[test]
    fn primary_help_hides_superseded_routes_but_keeps_native_v8_entry_points() {
        let help = PrimaryCli::command().render_help().to_string();
        let lists_command = |text: &str, command: &str| {
            text.lines().any(|line| {
                line.strip_prefix("  ")
                    .and_then(|line| line.split_whitespace().next())
                    == Some(command)
            })
        };
        for command in [
            "assertion",
            "relationship",
            "intent-addition-plan",
            "intent-withdrawal-plan",
            "intent-set-add-root-plan",
            "as-built-bootstrap-plan",
            "as-built-projection",
            "intent-set-transaction-plan",
            "checkpoint",
            "explain",
        ] {
            assert!(
                !lists_command(&help, command),
                "superseded route leaked into help: {command}"
            );
        }
        for command in ["capabilities", "intent", "correspondence", "reconcile"] {
            assert!(
                lists_command(&help, command),
                "native route missing from help: {command}"
            );
        }

        let correspondence_help = PrimaryCli::command()
            .find_subcommand_mut("correspondence")
            .expect("correspondence command")
            .render_long_help()
            .to_string();
        for guidance in [
            "native Specification 8 working intent",
            "read-only",
            "resolve-batch",
            "intent validate",
            "compatibility-only",
        ] {
            assert!(
                correspondence_help.contains(guidance),
                "correspondence help omitted authoring boundary {guidance:?}"
            );
        }
        for command in [
            "candidates",
            "containment-plan",
            "planned-template",
            "resolve-planned",
            "resolve-planned-batch",
            "plan-planned",
            "approve-planned",
            "apply-planned",
            "plan",
            "supersede",
            "approve",
            "apply",
        ] {
            assert!(
                !lists_command(&correspondence_help, command),
                "superseded correspondence route leaked into help: {command}"
            );
        }
        for command in ["resolve", "resolve-batch"] {
            assert!(
                lists_command(&correspondence_help, command),
                "native correspondence route missing from help: {command}"
            );
        }
        let planned_template_help = PrimaryCli::command()
            .find_subcommand_mut("correspondence")
            .and_then(|command| command.find_subcommand_mut("planned-template"))
            .expect("hidden compatibility authoring command")
            .render_long_help()
            .to_string();
        assert!(planned_template_help.contains("Compatibility/recovery"));
    }

    #[test]
    fn review_packet_cli_exposes_bounded_lifecycle_subcommands() {
        assert!(matches!(
            PrimaryCli::try_parse_from(["elr", "review-packet", "propose", "--stdin"])
                .unwrap()
                .command,
            PrimaryCommand::ReviewPacket(PrimaryReviewPacketCli {
                command: PrimaryReviewPacketCommand::Propose(_)
            })
        ));
        assert!(matches!(
            PrimaryCli::try_parse_from([
                "elr",
                "review-packet",
                "accept",
                "packet:demo",
                "--revision-handle",
                "packet:demo:1",
                "--actor",
                "user:reviewer",
                "--current-source-content-witness",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--rationale",
                "reviewed"
            ])
            .unwrap()
            .command,
            PrimaryCommand::ReviewPacket(PrimaryReviewPacketCli {
                command: PrimaryReviewPacketCommand::Accept(_)
            })
        ));
        assert!(
            PrimaryCli::try_parse_from([
                "elr",
                "review-packet",
                "show",
                "packet:demo",
                "--role",
                "reviewer"
            ])
            .is_ok()
        );
    }

    #[test]
    fn review_packet_cli_rejects_preaccepted_proposal_without_writing() {
        let root = tempfile::tempdir().unwrap();
        let mut record: arch_schema::PlannedArchitectureAssertion = serde_json::from_value(
            serde_json::json!({
                "schema_version": "elements.intent/4.0",
                "record_type": "planned_architecture_assertion",
                "id": "assertion-revision:cli:1",
                "assertion_id": "plan:cli",
                "revision": 1,
                "content_witness": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                "recorded_at": "2026-08-03T20:30:00Z",
                "project_id": "project:test",
                "lifecycle": "proposed",
                "applicability": {"project_id":"project:test"},
                "provenance": {"kind":"declared","actor":"agent:test"},
                "rationale": "review CLI",
                "target": {"kind":"node","name":"CLI","description":"CLI","element_kind":"file","direct_realization":"required"}
            }),
        )
        .unwrap();
        record.content_witness = arch_schema::compute_v6_content_witness(
            &arch_schema::V6Record::PlannedAssertion(record.clone()),
        )
        .unwrap();
        let append_jsonl = format!("{}\n", serde_json::to_string(&record).unwrap());
        let mut packet: arch_schema::ReviewPacket = serde_json::from_value(serde_json::json!({
            "schema_version": arch_schema::REVIEW_PACKET_SCHEMA_VERSION,
            "lineage": {"packet_handle":"packet:cli","revision_handle":"packet:cli:1","revision":1},
            "source_content_witness": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "project_id": "project:test",
            "title": "CLI review",
            "summary": "Review the CLI placement",
            "atomicity": "all_members_or_none",
            "disposition": "accepted",
            "attribution": {
                "proposer": {"kind":"agent","id":"agent:test"},
                "approver": {"kind":"human","id":"user:reviewer"}
            },
            "discussion_references": [],
            "members": [{
                "assertion_id": record.assertion_id,
                "assertion_revision_id": record.id,
                "assertion_content_witness": record.content_witness,
                "plan_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "append_jsonl": append_jsonl,
                "record": record
            }],
            "recorded_at": "2026-08-03T20:31:00Z",
            "content_witness": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        }))
        .unwrap();
        packet.content_witness =
            arch_schema::compute_review_packet_content_witness(&packet).unwrap();
        fs::write(
            root.path().join("packet.json"),
            serde_json::to_vec(&packet).unwrap(),
        )
        .unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["elr", "review-packet", "propose", "--input", "packet.json",],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        assert!(String::from_utf8_lossy(&stderr).contains("proposal must be revision 1"));
        assert!(
            !root
                .path()
                .join(arch_app::review_packet::DEFAULT_REVIEW_PACKET_STORE)
                .exists()
        );
    }

    #[test]
    fn canonical_collection_bounds_are_enforced_by_clap() {
        assert!(PrimaryCli::try_parse_from(["elr", "search", "literal", "--limit", "0"]).is_err());
        assert!(
            PrimaryCli::try_parse_from(["elr", "search", "literal", "--limit", "129"]).is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn native_query_routes_are_bounded_typed_and_filterable() {
        let root = v6_workflow_fixture();
        extend_native_query_fixture(root.path());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "assertion", "list", "--repo", ".", "--limit", "1"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let list: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            list["data"]["schema_version"],
            "elements.architecture.assertion-query/1.0"
        );
        assert_eq!(list["data"]["items"].as_array().unwrap().len(), 1);
        assert!(list["next_page_token"].as_str().is_some());
        assert!(
            list["data"]["items"][0]["raw_assertion"]["content_witness"]
                .as_str()
                .is_some()
        );

        let continuation = list["next_page_token"].as_str().unwrap().to_owned();
        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "assertion",
                    "list",
                    "--repo",
                    ".",
                    "--limit",
                    "1",
                    "--continuation",
                    continuation.as_str(),
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let second_page: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(second_page["data"]["items"].as_array().unwrap().len(), 1);
        assert_ne!(
            list["data"]["items"][0]["projection"]["id"],
            second_page["data"]["items"][0]["projection"]["id"]
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "assertion",
                    "list",
                    "--repo",
                    ".",
                    "--limit",
                    "2",
                    "--continuation",
                    continuation.as_str(),
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        let stale_page: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(stale_page["error"]["kind"], "stale_state");

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "assertion",
                    "list",
                    "--repo",
                    ".",
                    "--limit",
                    "1",
                    "--lifecycle",
                    "accepted",
                    "--continuation",
                    continuation.as_str(),
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stderr).unwrap()["error"]["kind"],
            "stale_state"
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "assertion",
                    "list",
                    "--repo",
                    ".",
                    "--lifecycle",
                    "not-a-lifecycle",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(String::from_utf8_lossy(&stderr).contains("invalid lifecycle filter value"));

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "assertion", "show", "plan:api", "--repo", "."],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let show: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert!(!show["data"]["items"].as_array().unwrap().is_empty());

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "relationship",
                    "list",
                    "--repo",
                    ".",
                    "--relationship-type-id",
                    "elements.core/depends_on",
                    "--limit",
                    "1",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let relationships: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            relationships["schema_version"],
            "elements.architecture.relationship-list.response/1.0"
        );
        assert!(relationships["source_content_witness"].is_string());
        assert_eq!(relationships["records"].as_array().unwrap().len(), 1);
        assert_eq!(
            relationships["records"][0]["record_type"],
            "relationship_type_definition"
        );
        let relationship_token = relationships["next_page_token"]
            .as_str()
            .expect("fixture has two depends_on revisions")
            .to_owned();

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "relationship",
                    "list",
                    "--repo",
                    ".",
                    "--relationship-type-id",
                    "elements.core/depends_on",
                    "--limit",
                    "2",
                    "--continuation",
                    relationship_token.as_str(),
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stderr).unwrap()["error"]["kind"],
            "stale_state"
        );

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-withdrawal-candidates",
                    "--repo",
                    ".",
                    "--lifecycle",
                    "accepted",
                    "--target-kind",
                    "placement",
                    "--limit",
                    "1",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let candidates: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            candidates["schema_version"],
            "elements.atomic-intent-withdrawal-candidates/1.0"
        );
        assert_eq!(candidates["candidates"].as_array().unwrap().len(), 1);
        assert!(candidates["source_content_witness"].as_str().is_some());
        assert!(
            candidates["candidates"][0]["authority_witness"]
                .as_str()
                .is_some()
        );
        let withdrawal_token = candidates["next_page_token"]
            .as_str()
            .expect("fixture has multiple accepted placement candidates")
            .to_owned();
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-withdrawal-candidates",
                    "--repo",
                    ".",
                    "--lifecycle",
                    "accepted",
                    "--target-kind",
                    "placement",
                    "--limit",
                    "1",
                    "--continuation",
                    withdrawal_token.as_str(),
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let second_candidates: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_ne!(
            candidates["candidates"][0]["assertion_id"],
            second_candidates["candidates"][0]["assertion_id"]
        );

        append_native_assertion(root.path(), "stale-head");
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent-withdrawal-candidates",
                    "--repo",
                    ".",
                    "--lifecycle",
                    "accepted",
                    "--target-kind",
                    "placement",
                    "--limit",
                    "1",
                    "--continuation",
                    withdrawal_token.as_str(),
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stderr).unwrap()["error"]["kind"],
            "stale_state"
        );
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "assertion",
                    "list",
                    "--repo",
                    ".",
                    "--limit",
                    "1",
                    "--continuation",
                    continuation.as_str(),
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stderr).unwrap()["error"]["kind"],
            "stale_state"
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "query",
                    "observation-coverage",
                    "--repo",
                    ".",
                    "--limit",
                    "1",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let coverage: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            coverage["schema_version"],
            "elements.architecture.observation-coverage-list.response/1.0"
        );
        assert_eq!(coverage["items"].as_array().unwrap().len(), 1);
        assert!(coverage["items"][0]["applicability_state"].is_string());
        let coverage_token = coverage["next_page_token"]
            .as_str()
            .expect("fixture has multiple coverage records");
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "query",
                    "observation-coverage",
                    "--repo",
                    ".",
                    "--limit",
                    "1",
                    "--continuation",
                    coverage_token,
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let coverage_second: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_ne!(
            coverage["items"][0]["record"]["revision_id"],
            coverage_second["items"][0]["record"]["revision_id"]
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "query",
                    "reconciliation",
                    "--repo",
                    ".",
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
        assert_eq!(reconciliation["authority"], "native_v6");
        assert!(reconciliation["items"].is_array());
        if let Some(item) = reconciliation["items"].as_array().unwrap().first() {
            assert_eq!(item["snapshot_state"], "current");
            assert_eq!(item["applicability_state"], "not_requested");
        }
        let reconciliation_token = reconciliation["next_page_token"]
            .as_str()
            .expect("fixture has multiple reconciliation records");
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "query",
                    "reconciliation",
                    "--repo",
                    ".",
                    "--limit",
                    "1",
                    "--states",
                    "missing",
                    "--continuation",
                    reconciliation_token,
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stderr).unwrap()["error"]["kind"],
            "stale_state"
        );

        append_native_assertion(root.path(), "query-authority-change");
        for arguments in [
            vec![
                "x",
                "query",
                "observation-coverage",
                "--repo",
                ".",
                "--limit",
                "1",
                "--continuation",
                coverage_token,
            ],
            vec![
                "x",
                "query",
                "reconciliation",
                "--repo",
                ".",
                "--limit",
                "1",
                "--continuation",
                reconciliation_token,
            ],
        ] {
            stdout.clear();
            stderr.clear();
            assert_eq!(
                run_from(arguments, root.path(), &mut stdout, &mut stderr),
                ExitStatus::Failure
            );
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&stderr).unwrap()["error"]["kind"],
                "stale_state"
            );
        }
    }

    fn append_v6_record(root: &Path, mut record: arch_schema::V6Record) {
        use std::io::Write as _;

        let witness = arch_schema::compute_v6_content_witness(&record).unwrap();
        match &mut record {
            arch_schema::V6Record::PlannedAssertion(value) => value.content_witness = witness,
            arch_schema::V6Record::ObservationCoverage(value) => value.content_witness = witness,
            arch_schema::V6Record::Reconciliation(value) => value.content_witness = witness,
            arch_schema::V6Record::RelationshipType(value) => value.content_witness = witness,
            _ => panic!("unsupported query fixture record"),
        }
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(root.join(".elements/elements.v6.jsonl"))
            .unwrap();
        writeln!(file, "{}", serde_json::to_string(&record).unwrap()).unwrap();
    }

    fn append_native_assertion(root: &Path, suffix: &str) {
        let records = fs::read_to_string(root.join(".elements/elements.v6.jsonl")).unwrap();
        let mut assertion = records
            .lines()
            .filter_map(|line| serde_json::from_str::<arch_schema::V6Record>(line).ok())
            .find_map(|record| match record {
                arch_schema::V6Record::PlannedAssertion(value)
                    if matches!(
                        value.target,
                        arch_schema::PlannedAssertionTarget::Placement { .. }
                    ) =>
                {
                    Some(value)
                }
                _ => None,
            })
            .unwrap();
        assertion.id =
            arch_schema::V6Identity::new(format!("assertion-revision:{suffix}:1")).unwrap();
        assertion.assertion_id =
            arch_schema::V6Identity::new(format!("assertion:{suffix}")).unwrap();
        append_v6_record(root, arch_schema::V6Record::PlannedAssertion(assertion));
    }

    fn extend_native_query_fixture(root: &Path) {
        let records = fs::read_to_string(root.join(".elements/elements.v6.jsonl")).unwrap();
        let parsed = records
            .lines()
            .map(|line| serde_json::from_str::<arch_schema::V6Record>(line).unwrap())
            .collect::<Vec<_>>();
        append_native_assertion(root, "second-placement");
        let mut relationship = parsed
            .iter()
            .find_map(|record| match record {
                arch_schema::V6Record::RelationshipType(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        relationship.id =
            arch_schema::V6Identity::new("relationship-definition:depends-on:2").unwrap();
        relationship.revision = 2;
        append_v6_record(root, arch_schema::V6Record::RelationshipType(relationship));
        let mut coverage = parsed
            .iter()
            .find_map(|record| match record {
                arch_schema::V6Record::ObservationCoverage(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        coverage.coverage_id = arch_schema::V6Identity::new("coverage:second").unwrap();
        coverage.revision_id = arch_schema::V6Identity::new("coverage-revision:second:1").unwrap();
        append_v6_record(root, arch_schema::V6Record::ObservationCoverage(coverage));
        let mut reconciliation = parsed
            .iter()
            .find_map(|record| match record {
                arch_schema::V6Record::Reconciliation(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        reconciliation.reconciliation_id =
            arch_schema::V6Identity::new("reconciliation:second").unwrap();
        reconciliation.revision_id =
            arch_schema::V6Identity::new("reconciliation-revision:second:1").unwrap();
        append_v6_record(root, arch_schema::V6Record::Reconciliation(reconciliation));
    }

    fn v6_workflow_fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::create_dir(root.path().join("nested")).unwrap();
        fs::write(
            root.path().join(".elements/elements.v6.jsonl"),
            include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl"),
        )
        .unwrap();
        fs::write(
            root.path().join(".elements/elements.changes.jsonl"),
            include_bytes!("../../../testdata/specification-v6/change-anchors.jsonl"),
        )
        .unwrap();
        fs::write(
            root.path().join(".elements/elements.project.json"),
            br#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:test"}"#,
        )
        .unwrap();
        root
    }

    #[test]
    fn canonical_reconcile_defaults_repository_owned_witnesses() {
        let root = v6_workflow_fixture();
        let expected_snapshot = arch_app::scaffold::reconciliation_snapshot_for_repository(
            root.path(),
            &BTreeSet::new(),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "reconcile"],
                &root.path().join("nested"),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let response: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["operation"], "reconcile");
        let record = &response["items"][0]["value"]["record"];
        assert_eq!(
            record["applicability"]["project_id"],
            serde_json::json!("project:test")
        );
        assert_eq!(
            record["snapshot"]["content_witness"],
            expected_snapshot.content_witness.as_str()
        );
        assert_eq!(
            record["snapshot"]["input_witnesses"],
            serde_json::to_value(expected_snapshot.input_witnesses).unwrap()
        );
        assert_eq!(
            record["producer_version"],
            arch_schema::V6_RECONCILIATION_SCHEMA_VERSION
        );
        assert!(
            record["evaluated_at"]
                .as_str()
                .is_some_and(|value| value.ends_with('Z'))
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn canonical_reconcile_uses_only_the_strict_v6_evaluator_workflow() {
        let root = v6_workflow_fixture();
        fs::write(
            root.path().join("nested/request.json"),
            br#"{
                "schema_version":"elements.workflow/2.0",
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
                ["x", "reconcile", "--input", "request.json",],
                &root.path().join("nested"),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let response: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["schema_version"], "elements.workflow/2.0");
        assert_eq!(response["operation"], "reconcile");
        assert!(response["items"].is_array());
        assert!(stderr.is_empty());

        fs::write(
            root.path().join("nested/request.json"),
            br#"{"schema_version":"elements.workflow/2.0","operation":"orient","focus_element_ids":[]}"#,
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
                &root.path().join("nested"),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(error["error"]["kind"], "invalid_input");
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("invalid primary v6 workflow request")
        );
    }

    #[test]
    fn canonical_explain_accepts_positional_id_and_strict_override() {
        let root = v6_workflow_fixture();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "reconcile", "--retain"],
                &root.path().join("nested"),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let retained: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let retained_revision_id = retained["reconciliation_mappings"][0]["retained_revision_id"]
            .as_str()
            .unwrap()
            .to_owned();
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "explain", &retained_revision_id],
                &root.path().join("nested"),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let response: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(response["authority"], "retained_checkpoint_revision");
        assert_eq!(
            response["selected"]["retained_revision_id"],
            retained_revision_id
        );
        assert_eq!(response["explanation"]["operation"], "explain_violation");
        assert!(
            !response["explanation"]["retrieval_trace"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(stderr.is_empty());

        fs::write(
            root.path().join("nested/request.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": "elements.workflow/2.0",
                "operation": "explain_violation",
                "reconciliation_revision_id": retained_revision_id
            }))
            .unwrap(),
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "explain", "--input", "request.json"],
                &root.path().join("nested"),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );

        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "explain", "reconciliation-revision:not-retained:1"],
                &root.path().join("nested"),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(stdout.is_empty());
        let missing: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(missing["error"]["kind"], "not_found");
        assert_eq!(
            missing["error"]["details"]["reconciliation_revision_id"],
            "reconciliation-revision:not-retained:1"
        );
        assert_eq!(
            missing["error"]["details"]["selected_authority"],
            "retained_checkpoint_revision"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One auditable reconcile-to-explain product scenario.
    fn ephemeral_bundle_round_trip_is_explicit_isolated_and_noclobber() {
        let root = v6_workflow_fixture();
        let nested = root.path().join("nested");
        let bundle_path = nested.join("reconcile.bundle.json");

        let mut bare_stdout = Vec::new();
        let mut stderr = Vec::new();
        let before = fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            run_from(["x", "reconcile"], &nested, &mut bare_stdout, &mut stderr),
            ExitStatus::Success
        );
        let after = fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>();
        assert_eq!(after, before, "bare reconcile created a root artifact");
        assert!(!bundle_path.exists());
        assert!(stderr.is_empty());

        let bare: serde_json::Value = serde_json::from_slice(&bare_stdout).unwrap();
        let mut bundled_stdout = Vec::new();
        assert_eq!(
            run_from(
                ["x", "reconcile", "--bundle", "reconcile.bundle.json"],
                &nested,
                &mut bundled_stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let bundled: serde_json::Value = serde_json::from_slice(&bundled_stdout).unwrap();
        assert_eq!(bundled["schema_version"], bare["schema_version"]);
        assert_eq!(bundled["operation"], bare["operation"]);
        assert_eq!(bundled["bundle"]["retention"], "ephemeral");
        assert_eq!(bundled["bundle"]["path"], bundle_path.display().to_string());
        assert!(bundled["bundle"]["content_witness"].is_string());
        assert!(bundled["bundle"]["source_content_witness"].is_string());
        assert!(bundled["bundle"]["run_id"].is_string());
        assert_eq!(bundled["bundle"]["project_id"], "project:test");
        assert!(bundle_path.is_file());
        let original_bundle_bytes = fs::read(&bundle_path).unwrap();

        let record = bundled["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["kind"] == "reconciliation_projection")
            .and_then(|item| item["value"]["record"].as_object())
            .cloned()
            .expect("reconcile emitted a reconciliation record");
        let revision_id = record["revision_id"].as_str().unwrap().to_owned();
        let record_witness = record["content_witness"].clone();

        let mut collision_stdout = Vec::new();
        assert_eq!(
            run_from(
                ["x", "reconcile", "--bundle", "reconcile.bundle.json"],
                &nested,
                &mut collision_stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(collision_stdout.is_empty());
        let collision: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(collision["error"]["kind"], "conflict");
        assert_eq!(fs::read(&bundle_path).unwrap(), original_bundle_bytes);

        fs::rename(
            root.path().join(".elements"),
            root.path().join("authority-unavailable"),
        )
        .unwrap();
        let mut explain_stdout = Vec::new();
        stderr.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "explain",
                    revision_id.as_str(),
                    "--from",
                    "reconcile.bundle.json",
                ],
                &nested,
                &mut explain_stdout,
                &mut stderr,
            ),
            ExitStatus::Success,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let explained: serde_json::Value = serde_json::from_slice(&explain_stdout).unwrap();
        assert_eq!(explained["operation"], "explain_violation");
        assert_eq!(
            explained["bundle"]["content_witness"],
            bundled["bundle"]["content_witness"]
        );
        assert_eq!(explained["bundle"]["run_id"], bundled["bundle"]["run_id"]);
        let explained_record = explained["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["kind"] == "reconciliation")
            .expect("bundle explanation retained exact record");
        assert_eq!(explained_record["value"]["revision_id"], revision_id);
        assert_eq!(explained_record["value"]["content_witness"], record_witness);
        assert!(
            explained["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["kind"] == "planned_assertion"),
            "expert explanation omitted supporting evidence"
        );
        assert!(!explained["retrieval_trace"].as_array().unwrap().is_empty());
        assert!(stderr.is_empty());

        explain_stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "explain",
                    "reconciliation-revision:not-in-bundle:1",
                    "--from",
                    "reconcile.bundle.json",
                ],
                &nested,
                &mut explain_stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        assert!(explain_stdout.is_empty());
        let missing: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(missing["error"]["kind"], "not_found");
        assert_eq!(
            missing["error"]["details"]["selected_authority"],
            "ephemeral_reconciliation_bundle"
        );
        assert_eq!(
            missing["error"]["details"]["bundle_run_id"],
            bundled["bundle"]["run_id"]
        );
        assert_eq!(
            missing["error"]["details"]["bundle_content_witness"],
            bundled["bundle"]["content_witness"]
        );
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
        let plan_digest = plan["plan_digest"].as_str().unwrap().to_owned();
        assert!(
            root.path()
                .join(".elements/elements.architecture-decisions.jsonl")
                .is_file()
        );
        assert!(!root.path().join(".elements/elements.intent.jsonl").exists());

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
                vec![
                    "x".to_owned(),
                    "approve".to_owned(),
                    plan_digest.clone(),
                    "--actor".to_owned(),
                    "user:local".to_owned(),
                    "--reason".to_owned(),
                    "Reviewed the complete exact plan".to_owned(),
                    "--decided-at".to_owned(),
                    "2026-07-29T17:01:00Z".to_owned(),
                    "--repo".to_owned(),
                    ".".to_owned(),
                ],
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
            "already_recorded"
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
                vec![
                    "x".to_owned(),
                    "apply".to_owned(),
                    plan_digest,
                    "--actor".to_owned(),
                    "user:local".to_owned(),
                    "--applied-at".to_owned(),
                    "2026-07-29T17:02:00Z".to_owned(),
                    "--repo".to_owned(),
                    ".".to_owned(),
                ],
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
        let audit = arch_app::architecture_decision_gate::audit(root.path()).unwrap();
        assert_eq!(
            (audit.plan_count, audit.decision_count, audit.receipt_count),
            (1, 1, 1)
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn ephemeral_plan_remains_a_write_free_preview() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("plan.json"),
            serde_json::to_vec(&serde_json::json!({
                "operation": "proposal",
                "attribution": {
                    "revision_id": "assertion-revision:ephemeral:1",
                    "recorded_at": "2026-07-30T04:00:00Z",
                    "provenance": {
                        "kind": "declared",
                        "actor": "user:local"
                    }
                },
                "proposal": {
                    "assertion_id": "assertion:ephemeral",
                    "project_id": "project:test",
                    "applicability": {
                        "project_id": "project:test",
                        "semantic_plane": "semantic"
                    },
                    "rationale": "Preview without retained review evidence",
                    "target": {
                        "kind": "node",
                        "name": "Ephemeral",
                        "element_kind": "semantic/package",
                        "direct_realization": "required"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "plan", "--input", "plan.json", "--ephemeral"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        assert!(serde_json::from_slice::<serde_json::Value>(&stdout).is_ok());
        assert!(!root.path().join(".elements").exists());
        assert!(stderr.is_empty());
    }

    #[test]
    fn parse_and_load_failures_never_pollute_stdout() {
        let root = tempfile::tempdir().unwrap();
        for args in [
            vec!["x", "summary", "--scope", "wrong"],
            vec!["x", "summary", "--dataset", "missing.jsonl"],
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
    fn graph_limit_pages_preserve_all_relationships_and_endpoints() {
        let root = tempfile::tempdir().unwrap();
        let dataset =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
        let mut token = None;
        let mut nodes = BTreeSet::new();
        let mut edges = 0;
        let mut containments = 0;
        let mut pages = 0;
        loop {
            let mut args = vec![
                "x".to_owned(),
                "graph".into(),
                "file:pkg/loader/ccsm.go".into(),
                "--dataset".into(),
                dataset.to_string_lossy().into_owned(),
                "--limit".into(),
                "2".into(),
            ];
            if let Some(token) = token {
                args.extend(["--continuation-token".into(), token]);
            }
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                run_from(args, root.path(), &mut stdout, &mut stderr),
                ExitStatus::Success,
                "{}",
                String::from_utf8_lossy(&stderr)
            );
            let response: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            let graph = &response["result"];
            let page_nodes = graph["nodes"].as_array().unwrap();
            let present = page_nodes
                .iter()
                .map(|node| node["id"].as_str().unwrap())
                .collect::<BTreeSet<_>>();
            for edge in graph["edges"].as_array().unwrap() {
                assert!(present.contains(edge["source_id"].as_str().unwrap()));
                assert!(present.contains(edge["target_id"].as_str().unwrap()));
                edges += 1;
            }
            for edge in graph["containments"].as_array().unwrap() {
                assert!(present.contains(edge["parent_id"].as_str().unwrap()));
                assert!(present.contains(edge["child_id"].as_str().unwrap()));
                containments += 1;
            }
            for node in page_nodes {
                if node["page_role"] == "node_page" {
                    assert!(nodes.insert(node["id"].as_str().unwrap().to_owned()));
                }
            }
            assert_eq!(graph["total_nodes"], 3);
            assert_eq!(graph["total_edges"], 1);
            assert_eq!(graph["total_containments"], 1);
            pages += 1;
            assert!(pages <= 3);
            token = response["continuation"].as_str().map(str::to_owned);
            if token.is_none() {
                break;
            }
        }
        assert_eq!((nodes.len(), edges, containments, pages), (3, 1, 1, 3));
    }

    #[test]
    fn compact_graph_preserves_endpoints_and_continuation() {
        let root = tempfile::tempdir().unwrap();
        let mut records = vec![
            serde_json::json!({"record_type":"element","id":"anchor","kind":"file","name":"anchor.py","semantic_locator":{"kind":"file","language":"python","repo_relative_path":"anchor.py"}}).to_string(),
        ];
        for index in 0..30 {
            records.push(
                serde_json::json!({"record_type":"element","id":format!("node-{index:02}"),"kind":"file","name":format!("node_{index:02}.py"),"semantic_locator":{"kind":"file","language":"python","repo_relative_path":format!("node_{index:02}.py")}}).to_string(),
            );
            records.push(
                serde_json::json!({"record_type":"dependency","id":format!("edge-{index:02}"),"source":"anchor","target":format!("node-{index:02}"),"kind":"import"}).to_string(),
            );
        }
        fs::write(root.path().join("data.jsonl"), records.join("\n")).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = run_from(
            [
                "x",
                "graph",
                "anchor",
                "--dataset",
                "data.jsonl",
                "--compact",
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
        let graph: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert!(graph["continuation"].is_string());
        assert_eq!(graph["bounds"]["total_items"], 61);
        assert_eq!(graph["bounds"]["returned_items"], 25);
        let graph = &graph["result"];
        assert_eq!(graph["total_nodes"], 31);
        assert_eq!(graph["total_edges"], 30);
        assert_eq!(graph["total_containments"], 0);
        assert_eq!(graph["truncated"], true);
        assert_eq!(graph["returned_nodes"], 1);
        assert_eq!(graph["nodes"].as_array().unwrap().len(), 25);
        assert_eq!(graph["edges"].as_array().unwrap().len(), 24);
        assert!(stderr.is_empty());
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
            "capabilities",
            "summary",
            "node",
            "search",
            "graph",
            "cycles",
            "layers",
            "impact",
            "enrich",
            "intent",
            "correspondence",
            "plan",
            "reconcile",
            "scaffold",
            "approve",
            "apply",
        ] {
            assert!(help.contains(command), "top-level help omitted {command}");
        }
        assert!(
            help.lines().any(|line| {
                line.split_whitespace().next() == Some("intent") && line.contains("export")
            }),
            "top-level intent help omitted export"
        );
        for retired in ["--robot-", "context", "hotspots", "rollup"] {
            assert!(
                !help.contains(retired),
                "primary help exposed compatibility surface {retired}"
            );
        }
        assert!(stderr.is_empty());

        stdout = Vec::new();
        assert_eq!(
            run_from(
                ["x", "capabilities", "--help"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let capabilities_help = String::from_utf8(stdout).unwrap();
        for limit in ["4 MiB", "8 MiB", "16 MiB"] {
            assert!(
                capabilities_help.contains(limit),
                "capabilities help omitted request-limit contract value {limit}"
            );
        }
        assert!(stderr.is_empty());

        stdout = Vec::new();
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
        for command in [
            "validate", "view", "export", "derive", "pin", "accept", "import", "upsert",
        ] {
            assert!(help.contains(command), "intent help omitted {command}");
        }
        for command in [
            "resolve",
            "mapping",
            "promotion",
            "promote",
            "migrate-v4",
            "migration-check",
            "migration-audit-v5",
            "migration-v6-audit",
            "migration-v6-apply",
        ] {
            assert!(
                !help.contains(command),
                "legacy intent route leaked into help: {command}"
            );
        }
        assert!(stderr.is_empty());
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Keeps the complete help/authority matrix together.
    fn reconciliation_help_and_parser_make_ephemeral_authority_explicit() {
        let root = tempfile::tempdir().unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "reconcile", "--help"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let help = String::from_utf8(stdout).unwrap();
        for required in [
            "Bare reconcile is read-only",
            "--explainable",
            "--bundle <PATH>",
            "ephemeral evidence write",
        ] {
            assert!(
                help.contains(required),
                "reconcile help omitted lifecycle text {required:?}"
            );
        }
        assert!(stderr.is_empty());

        stdout = Vec::new();
        assert_eq!(
            run_from(
                ["x", "explain", "--help"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        let help = String::from_utf8(stdout).unwrap();
        for required in [
            "default authority is canonical retained checkpoint history",
            "--from <BUNDLE>",
            "authorities are never merged",
        ] {
            assert!(
                help.contains(required),
                "explain help omitted authority text {required:?}"
            );
        }
        assert!(stderr.is_empty());

        for conflicting in [
            [
                "x",
                "explain",
                "revision:one",
                "--from",
                "bundle.json",
                "--repo",
                ".",
            ]
            .as_slice(),
            [
                "x",
                "explain",
                "revision:one",
                "--from",
                "bundle.json",
                "--v6-records",
                "records.jsonl",
            ]
            .as_slice(),
            [
                "x",
                "explain",
                "revision:one",
                "--from",
                "bundle.json",
                "--change-ledger",
                "changes.jsonl",
            ]
            .as_slice(),
            [
                "x",
                "explain",
                "--input",
                "request.json",
                "--from",
                "bundle.json",
            ]
            .as_slice(),
        ] {
            assert!(
                PrimaryCli::try_parse_from(conflicting).is_err(),
                "bundle authority accepted a mixed source: {conflicting:?}"
            );
        }
        assert!(
            PrimaryCli::try_parse_from([
                "x",
                "reconcile",
                "--explainable",
                "--bundle",
                "bundle.json"
            ])
            .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One lifecycle proves fresh, stale-read-only, and refresh modes together.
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
                ["x", "init", "--project-id", "project:scaffold-test"],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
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
        let write_receipt: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            write_receipt["schema_version"],
            "elements.scaffold-receipt/1.0"
        );
        assert_eq!(write_receipt["mode"], "write");
        assert!(
            write_receipt["artifacts"]["scaffold"]["record_count"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(
            write_receipt["artifacts"]["registry"]["created_count"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(write_receipt["source_state"]["vcs"], "none");
        assert!(write_receipt["source_state"]["reproducible_from_head"].is_null());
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
        assert!(
            root.path()
                .join(".elements/elements.observations.jsonl")
                .is_file()
        );
        for (artifact, receipt_key) in [
            ("elements.scaffold.jsonl", "scaffold"),
            ("elements.observations.jsonl", "observations"),
            ("elements.registry.jsonl", "registry"),
        ] {
            let bytes = fs::read(root.path().join(".elements").join(artifact)).unwrap();
            assert_eq!(
                write_receipt["artifacts"][receipt_key]["content_witness"],
                artifact_witness(&bytes),
                "streamed receipt witness must match persisted {artifact} bytes"
            );
        }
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
        let check_receipt: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(check_receipt["mode"], "check");
        assert_eq!(check_receipt["artifacts"]["scaffold"]["status"], "fresh");
        assert_eq!(
            check_receipt["artifacts"]["observations"]["status"],
            "fresh"
        );
        let registry = root.path().join(".elements/elements.registry.jsonl");
        let registry_before_stale_check = fs::read(&registry).unwrap();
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
        assert_eq!(
            fs::read(&registry).unwrap(),
            registry_before_stale_check,
            "check mode must not retain identities discovered while detecting staleness"
        );
        let stale_receipt: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(stale_receipt["artifacts"]["scaffold"]["status"], "stale");
        assert_eq!(
            stale_receipt["artifacts"]["observations"]["status"],
            "stale"
        );
        assert!(stderr.is_empty());
        stdout = Vec::new();
        stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "scaffold", "--repo", root.path().to_str().unwrap()],
                root.path(),
                &mut stdout,
                &mut stderr
            ),
            ExitStatus::Success
        );
        assert_ne!(
            fs::read(&registry).unwrap(),
            registry_before_stale_check,
            "refresh mode must persist the newly discovered identity"
        );
    }

    #[test]
    fn scaffold_receipt_discloses_modified_and_untracked_source_inputs() {
        let root = tempfile::tempdir().unwrap();
        let git = |arguments: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(root.path())
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?}: {}",
                arguments,
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "tests@example.invalid"]);
        git(&["config", "user.name", "Elements Tests"]);
        fs::write(root.path().join(".gitignore"), ".elements/\nignored.go\n").unwrap();
        fs::write(root.path().join("go.mod"), "module example.com/state\n").unwrap();
        fs::write(root.path().join("main.go"), "package state\n").unwrap();
        git(&["add", ".gitignore", "go.mod", "main.go"]);
        git(&["commit", "-q", "-m", "fixture"]);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "init", "--project-id", "project:source-state"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        stdout.clear();
        assert_eq!(
            run_from(["x", "scaffold"], root.path(), &mut stdout, &mut stderr,),
            ExitStatus::Success
        );
        let clean: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            clean["source_state"]["reproducible_from_head"], true,
            "{clean:#}"
        );
        assert_eq!(clean["source_state"]["ignored"]["count"], 0, "{clean:#}");

        fs::write(
            root.path().join("main.go"),
            "package state\nfunc Changed() {}\n",
        )
        .unwrap();
        fs::write(root.path().join("new.go"), "package state\nfunc New() {}\n").unwrap();
        fs::write(
            root.path().join("ignored.go"),
            "package state\nfunc Ignored() {}\n",
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(["x", "scaffold"], root.path(), &mut stdout, &mut stderr,),
            ExitStatus::Success
        );
        let dirty: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(dirty["source_state"]["reproducible_from_head"], false);
        assert_eq!(dirty["source_state"]["modified"]["count"], 1);
        assert_eq!(dirty["source_state"]["untracked"]["count"], 1);
        assert_eq!(dirty["source_state"]["ignored"]["count"], 1);
        assert_eq!(
            dirty["source_state"]["action_code"],
            "commit_or_remove_uncommitted_source_inputs"
        );
        assert!(stderr.is_empty());
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One end-to-end test covers the derive CLI contract.
    fn intent_derive_help_summary_full_and_bound_errors_are_actionable() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("go.mod"), "module example.com/app\n").unwrap();
        fs::write(
            root.path().join("main.go"),
            "package main\nfunc main() {}\nfunc Run() {}\n",
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(
                ["x", "intent", "derive", "--help"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let help = String::from_utf8(stdout.clone()).unwrap();
        assert!(help.contains("elements.as-built-working-derivation/1.0"));
        assert!(help.contains("architecture.intent.derive"));
        assert!(help.contains("Usage: elr intent derive"));
        assert!(help.contains("--input <PATH>"));
        assert!(help.contains("--stdin"));
        assert!(!help.contains("--input <PATH>  \n"));
        assert!(PrimaryIntentDeriveCompatCli::try_parse_from(["x"]).is_err());
        assert!(
            PrimaryIntentDeriveCompatCli::try_parse_from([
                "x",
                "--input",
                "derive.json",
                "--stdin"
            ])
            .is_err()
        );
        assert!(PrimaryIntentDeriveCompatCli::try_parse_from(["x", "--stdin"]).is_ok());

        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "init", "--project-id", "project:derive-test"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        stdout.clear();
        assert_eq!(
            run_from(["x", "scaffold"], root.path(), &mut stdout, &mut stderr,),
            ExitStatus::Success
        );
        let request = serde_json::json!({
            "schema_version": "elements.as-built-working-derivation/1.0",
            "derivation_id": "derivation:test",
            "policy": {
                "policy_id": "policy:as-built",
                "policy_version": "policy:as-built:1",
                "source_scope": {
                    "scope_id": "scope:production",
                    "production_sources": "include",
                    "tests": "exclude",
                    "generated_code": "exclude",
                    "third_party_code": "exclude",
                    "unsupported_languages": "omit"
                }
            },
            "max_elements": 32
        });
        fs::write(
            root.path().join("derive.json"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        stdout.clear();
        assert_eq!(
            run_from(
                ["x", "intent", "derive", "--input", "derive.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let summary: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(summary["projection"]["detail"], "summary");
        assert!(summary["plan"].get("elements").is_none());
        assert!(summary["projection"]["selected_count"].as_u64().unwrap() > 1);

        stdout.clear();
        assert_eq!(
            run_from(
                [
                    "x",
                    "intent",
                    "derive",
                    "--input",
                    "derive.json",
                    "--detail",
                    "full",
                    "--omission-limit",
                    "1",
                ],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Success
        );
        let full: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(full["projection"]["detail"], "full");
        assert!(full["plan"]["elements"].as_array().is_some());

        let mut bounded = request;
        bounded["max_elements"] = serde_json::json!(1);
        fs::write(
            root.path().join("bounded.json"),
            serde_json::to_vec(&bounded).unwrap(),
        )
        .unwrap();
        stdout.clear();
        stderr.clear();
        assert_eq!(
            run_from(
                ["x", "intent", "derive", "--input", "bounded.json"],
                root.path(),
                &mut stdout,
                &mut stderr,
            ),
            ExitStatus::Failure
        );
        let error: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(error["error"]["details"]["requested_max_elements"], "1");
        assert_eq!(
            error["error"]["details"]["next_action"],
            "narrow_scope_with_path_patterns_or_choose_supported_max_elements"
        );
        assert!(
            error["error"]["details"]["selected_count"]
                .as_str()
                .is_some()
        );
        assert!(
            !root
                .path()
                .join(".elements/elements.working-intent.jsonl")
                .exists()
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
