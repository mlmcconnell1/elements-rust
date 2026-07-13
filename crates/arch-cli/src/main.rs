use std::{
    collections::BTreeSet,
    ffi::OsString,
    io,
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
};

use arch_app::robot_analysis::{
    shortest_path_response, topological_sort_response, violations_response,
};
use arch_app::robot_graph::{GraphFilter, cycles_response, graph_response, hotspots_response};
use arch_app::robot_impact::{ChangeMode, ImpactService};
use arch_app::robot_layers::{
    LayersOptions, RollupOptions, layers as layers_response, rollup as rollup_response,
};
use arch_app::robot_read::{RobotFilter, node, search, summary};
use arch_app::{DatasetContext, ExitStatus, MachineError};
use arch_schema::ElementKind;
use clap::{ArgGroup, Parser, ValueEnum};

#[derive(Clone, Debug, Parser)]
#[command(name = "arch-rust scaffold")]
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
    name = "arch-rust",
    version,
    about = "Architecture engine for agents and automation"
)]
#[command(group(ArgGroup::new("robot_command").required(true).multiple(false).args([
    "robot_help", "robot_summary", "robot_node", "robot_graph", "robot_cycles",
    "robot_hotspots", "robot_layers", "robot_violations", "robot_search",
    "robot_topo_sort", "robot_shortest_path", "robot_diff", "robot_progress",
    "robot_rollup", "robot_impact"
])))]
#[allow(clippy::struct_excessive_bools)] // mirrors the established Go flag surface
struct Cli {
    /// Architecture JSONL dataset. Options may appear before or after this value.
    dataset: Option<PathBuf>,

    /// Git worktree for repository-aware commands such as impact analysis.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    #[arg(long)]
    robot_help: bool,
    #[arg(long)]
    robot_summary: bool,
    #[arg(long, value_name = "ID_OR_PATH")]
    robot_node: Option<String>,
    #[arg(long)]
    robot_graph: bool,
    #[arg(long)]
    robot_cycles: bool,
    #[arg(long)]
    robot_hotspots: bool,
    #[arg(long)]
    robot_layers: bool,
    #[arg(long)]
    robot_violations: bool,
    #[arg(long, value_name = "QUERY")]
    robot_search: Option<String>,
    #[arg(long)]
    robot_topo_sort: bool,
    #[arg(long, num_args = 2, value_names = ["FROM", "TO"])]
    robot_shortest_path: Option<Vec<String>>,
    #[arg(long)]
    robot_diff: bool,
    #[arg(long)]
    robot_progress: bool,
    #[arg(long)]
    robot_rollup: bool,
    #[arg(long)]
    robot_impact: bool,

    #[arg(long, value_enum, default_value_t = Scope::All)]
    scope: Scope,
    #[arg(long, default_value = "all")]
    kinds: KindSet,
    #[arg(long, value_parser = clap::value_parser!(usize))]
    limit: Option<usize>,
    #[arg(long)]
    compact: bool,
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
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RobotCommand {
    Help,
    Summary,
    Node(String),
    Graph,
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
}

fn invalid(message: &str) -> MachineError {
    MachineError::new(arch_app::ErrorKind::InvalidInput, message, true)
}

fn initialize(cli: Cli, working_directory: &std::path::Path) -> Result<Invocation, MachineError> {
    let command = cli.command()?;
    let dataset = match command {
        RobotCommand::Help | RobotCommand::Diff { .. } => None,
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
        },
        dataset,
    })
}

/// Dispatch shell. Robot output implementations plug into this typed invocation.
#[allow(clippy::unnecessary_wraps)] // implementations will return typed failures
fn dispatch(
    invocation: &Invocation,
    stdout: &mut impl io::Write,
    stderr: &mut impl io::Write,
) -> Result<(), MachineError> {
    let filter = graph_filter(&invocation.options);
    let context = invocation.dataset.as_ref();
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
        RobotCommand::Graph => Some(serde_json::to_value(graph_response(
            &context.expect("dataset initialized").model,
            &filter,
        ))),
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
            },
        ))),
        RobotCommand::Rollup => Some(serde_json::to_value(rollup_response(
            context.expect("dataset initialized"),
            &RollupOptions {
                scope: scope_name(invocation.options.scope).into(),
                kinds: explicit_kinds(&invocation.options.kinds),
                limit: invocation.options.limit,
                compact: invocation.options.compact,
            },
        ))),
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
        RobotCommand::Violations => Some(serde_json::to_value(violations_response())),
        _ => None,
    };
    if let Some(value) = value {
        let value = value.map_err(|e| {
            MachineError::new(
                arch_app::ErrorKind::Internal,
                format!("serialize robot response: {e}"),
                false,
            )
        })?;
        write_output(&value, invocation.options.format, stdout, stderr)?;
    }
    Ok(())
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
                    "arch-rust: tru encoding failed; falling back to JSON"
                )
                .map_err(|e| output_error(&e))?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                writeln!(stderr, "arch-rust: tru not found; falling back to JSON")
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

fn capability_manifest() -> serde_json::Value {
    let commands = [
        ("--robot-help", "capability.manifest"),
        ("--robot-summary", "robot.summary"),
        ("--robot-node", "robot.node"),
        ("--robot-search", "robot.search"),
        ("--robot-graph", "robot.graph"),
        ("--robot-cycles", "robot.cycles"),
        ("--robot-hotspots", "robot.hotspots"),
        ("--robot-layers", "robot.layers"),
        ("--robot-rollup", "robot.rollup"),
        ("--robot-impact", "robot.impact"),
        ("--robot-shortest-path", "robot.shortest_path"),
        ("--robot-topo-sort", "robot.topo_sort"),
        ("--robot-violations", "robot.violations"),
    ];
    serde_json::json!({
        "manifest_version":"1", "engine":{"name":"arch-rust","version":env!("CARGO_PKG_VERSION")},
        "discovery_command":"arch-rust --robot-help",
        "robot_shared_filters":[
            {"name":"--scope","type":"string","values":["all","production","tests"]},
            {"name":"--kinds","type":"string","values":["file,package,symbol,module,crate_target"]},
            {"name":"--limit","type":"integer"}, {"name":"--compact","type":"boolean"},
            {"name":"--format","type":"string","values":["json","toon"]}
        ],
        "commands":commands.into_iter().map(|(name,schema)| serde_json::json!({
            "name":format!("arch-rust {name}"),"category":"robot","schema":schema,"formats":["json","toon"],
            "capabilities": if name == "--robot-cycles" {
                vec!["cycle_relation_kinds", "cycle_granularity", "cycle_interpretation"]
            } else { Vec::<&str>::new() }
        })).collect::<Vec<_>>()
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
    }
}

fn graph_filter(options: &CommonOptions) -> GraphFilter {
    let mut kinds: BTreeSet<ElementKind> = options
        .kinds
        .0
        .iter()
        .filter_map(|value| match value.as_str() {
            "file" => Some(ElementKind::File),
            "package" => Some(ElementKind::Package),
            "symbol" => Some(ElementKind::Function),
            "module" => Some(ElementKind::Module),
            "crate_target" => Some(ElementKind::CrateTarget),
            _ => None,
        })
        .collect();
    if kinds.is_empty() {
        kinds.extend([ElementKind::File, ElementKind::Package]);
    }
    GraphFilter {
        production_only: options.scope == Scope::Production,
        tests_only: options.scope == Scope::Tests,
        kinds,
        limit: options.limit,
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
    kinds
        .0
        .iter()
        .filter_map(|value| match value.as_str() {
            "file" => Some(ElementKind::File),
            "package" => Some(ElementKind::Package),
            "symbol" => Some(ElementKind::Function),
            "module" => Some(ElementKind::Module),
            "crate_target" => Some(ElementKind::CrateTarget),
            _ => None,
        })
        .collect()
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
    if arguments
        .get(1)
        .is_some_and(|argument| argument == "scaffold")
    {
        return run_scaffold(arguments, working_directory, stdout, stderr);
    }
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
        let _ = writeln!(stderr, "arch-rust: {error}");
        return ExitStatus::Failure;
    }
    match initialize(cli, working_directory).and_then(|value| dispatch(&value, stdout, stderr)) {
        Ok(()) => ExitStatus::Success,
        Err(error) => {
            let _ = writeln!(stderr, "arch-rust: {}", error.message);
            ExitStatus::Failure
        }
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
            .is_some_and(|name| name == "arch.scaffold.jsonl"))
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
            "arch-rust: warning: scaffold {} looks stale; re-run with --scaffold-check refresh",
            artifact.display()
        )
        .map_err(|error| error.to_string()),
        ScaffoldCheck::Refresh => {
            writeln!(
                stderr,
                "arch-rust: refreshing stale scaffold {}",
                artifact.display()
            )
            .map_err(|error| error.to_string())?;
            let registry = repo.join(arch_app::scaffold::DEFAULT_REGISTRY);
            let output = arch_app::scaffold::generate_with_registry(
                &repo,
                &arch_app::scaffold::ScaffoldOptions::default(),
                &registry,
            )
            .map_err(|error| error.to_string())?;
            arch_app::scaffold::write_artifact(&output, &artifact)
                .map_err(|error| error.to_string())?;
            writeln!(stderr, "arch-rust: refreshed {}", artifact.display())
                .map_err(|error| error.to_string())
        }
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
                let _ = writeln!(stderr, "arch-rust: scaffold is stale: {}", out.display());
                ExitStatus::Failure
            }
            Err(error) => {
                let _ = writeln!(stderr, "arch-rust: {error}");
                ExitStatus::Failure
            }
        },
        Ok(output) => match arch_app::scaffold::write_artifact(&output, &out) {
            Ok(()) => {
                let _ = writeln!(stdout, "{}", out.display());
                ExitStatus::Success
            }
            Err(error) => {
                let _ = writeln!(stderr, "arch-rust: {error}");
                ExitStatus::Failure
            }
        },
        Err(error) => {
            let _ = writeln!(stderr, "arch-rust: {error}");
            ExitStatus::Failure
        }
    }
}

fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "session")
    {
        let working_directory = match std::env::current_dir() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("arch-rust: determine current directory: {error}");
                return ExitCode::FAILURE;
            }
        };
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut server = arch_session_server::Server::new(stdout.lock(), working_directory);
        return match server.run(&mut io::BufReader::new(stdin.lock())) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("arch-rust session: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let working_directory = match std::env::current_dir() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("arch-rust: determine current directory: {error}");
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

    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".arch")).unwrap();
        fs::write(
            root.path().join(".arch/arch.scaffold.jsonl"),
            format!(
                "{{\"record_type\":\"model\",\"id\":\"model\",\"name\":\"test\",\"version\":\"{}\"}}\n",
                arch_app::schema_crate_name().replace("arch-schema", "0.1.0")
            ),
        )
        .unwrap();
        root
    }

    #[test]
    fn accepts_dataset_before_or_after_robot_flag_and_common_options() {
        for args in [
            vec![
                "arch-rust",
                "data.jsonl",
                "--robot-summary",
                "--scope=production",
            ],
            vec![
                "arch-rust",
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
    fn discovers_default_from_subdirectory_and_loads_adjacent_annotations() {
        let root = fixture();
        let nested = root.path().join("a/b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.path().join(".arch/arch.annotations.jsonl"), "").unwrap();
        let cli = Cli::try_parse_from(["x", "--robot-summary"]).unwrap();
        let invocation = initialize(cli, &nested).unwrap();
        let context = invocation.dataset.unwrap();
        assert_eq!(context.artifact_root, root.path());
        assert_eq!(
            context.annotation_path,
            root.path().join(".arch/arch.annotations.jsonl")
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
        assert!(!stdout.is_empty());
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
        assert!(root.path().join(".arch/arch.scaffold.jsonl").is_file());
        assert!(root.path().join(".arch/arch.registry.jsonl").is_file());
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
            ExitStatus::Success
        );
        let refreshed_summary: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(refreshed_summary["scaffold_status"], "fresh");
        assert!(String::from_utf8_lossy(&stderr).contains("refreshed"));
        assert_eq!(
            arch_app::scaffold::freshness_status(
                Some(root.path()),
                &root.path().join(arch_app::DEFAULT_SCAFFOLD)
            ),
            "fresh"
        );
    }
}
