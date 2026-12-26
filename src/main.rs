use chrono::Utc;
use clap::{Parser, Subcommand};
use config::EccConfig;
use email_connectivity_checker::{config, error, logging, models, report, runtime};
use error::{EccError, EccResult};
use std::path::{Path, PathBuf};
use std::process;

#[derive(Parser)]
#[command(
    name = "ectool",
    version,
    about = "Email Connectivity Checker foundation CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    profile: Option<String>,
    #[arg(long, global = true, default_value = "info")]
    log_level: String,
    #[arg(long, global = true, value_enum, default_value_t = logging::LogFormat::Json)]
    log_format: logging::LogFormat,
    #[arg(long, global = true, default_value = "json")]
    report_format: String,
    #[arg(long, global = true)]
    include_sensitive: bool,
    #[arg(long, global = true)]
    output_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Perform one read-only HTTPS check against an explicitly authorized service.
    MailApi {
        #[arg(value_enum)]
        protocol: email_connectivity_checker::mail_api::Kind,
        /// JMAP Session or EWS URL; Graph uses its fixed public-cloud URL.
        #[arg(long)]
        endpoint: Option<String>,
        /// Read one already-issued access token from piped stdin (never from arguments).
        #[arg(long)]
        token_stdin: bool,
        /// After JMAP Session validation, test a same-origin Mailbox/get with no IDs.
        #[arg(long)]
        jmap_method: bool,
    },
    /// Check one authorized plaintext TCP endpoint, optionally upgrading SMTP with STARTTLS.
    Probe {
        #[arg(value_enum)]
        protocol: CapabilityProtocol,
        /// One explicitly authorized DNS name or IP address.
        #[arg(long)]
        host: String,
        /// Plaintext protocol port (not an implicit TLS endpoint).
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    Run(RunCommand),
    List(ListCommand),
    Batch(BatchCommand),
    Config(ConfigCommand),
    Report(ReportCommand),
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum CapabilityProtocol {
    Smtp,
    SmtpStarttls,
    Imap,
    Pop3,
}

#[derive(clap::Args)]
struct RunCommand {
    #[arg(long)]
    suite: String,
    #[arg(long)]
    scenario: String,
    #[arg(long)]
    tenant: Option<String>,
    #[arg(long)]
    format: Option<report::ReportFormat>,
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ListCommand {
    #[arg(long)]
    suite: Option<String>,
}

#[derive(clap::Args)]
struct BatchCommand {
    #[arg(long)]
    file: PathBuf,
    #[arg(long)]
    parallel: Option<u16>,
    #[arg(long)]
    max_workers: Option<u16>,
}

#[derive(clap::Args)]
struct ConfigCommand {
    #[command(subcommand)]
    command: ConfigSubCommand,
}

#[derive(Subcommand)]
enum ConfigSubCommand {
    /// list profiles
    List,
    /// print active profile
    Show {
        #[arg(long)]
        profile: Option<String>,
    },
    /// write default config file at path
    Init {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(clap::Args)]
struct ReportCommand {
    #[command(subcommand)]
    command: ReportSubCommand,
}

#[derive(Subcommand)]
enum ReportSubCommand {
    /// print report contents in a specific format
    View {
        file: PathBuf,
        #[arg(long)]
        format: Option<report::ReportFormat>,
    },
    /// compare two reports
    Diff { left: PathBuf, right: PathBuf },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct BatchManifest {
    runs: Vec<RunManifestItem>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RunManifestItem {
    suite: String,
    scenario: String,
    tenant: Option<String>,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("failure: {}", err);
        process::exit(1);
    }
}

fn run() -> EccResult<()> {
    let args = Cli::parse();
    let config = EccConfig::load(args.config.as_deref())?;
    let mut logging_cfg = config
        .resolve_profile(args.profile.as_deref())
        .logging
        .clone();
    logging_cfg.log_level = args.log_level.clone();
    logging_cfg.log_format = args.log_format.clone();
    logging_cfg.include_sensitive = args.include_sensitive;
    logging::bootstrap_logging(&logging_cfg)?;
    logging::init_trace_fields();

    match &args.command {
        Command::MailApi {
            protocol,
            endpoint,
            token_stdin,
            jmap_method,
        } => {
            use std::io::{IsTerminal, Read};
            let mut raw = String::new();
            if *token_stdin {
                if std::io::stdin().is_terminal() {
                    return Err(EccError::Config {message:"Pipe a token from your credential manager; interactive echo is not supported".into(),details:None});
                }
                std::io::stdin()
                    .take(16385)
                    .read_to_string(&mut raw)
                    .map_err(|_| EccError::Config {
                        message: "Could not read token".into(),
                        details: None,
                    })?;
                if raw.len() > 16384 {
                    return Err(EccError::Config {
                        message: "Token input exceeds 16 KiB".into(),
                        details: None,
                    });
                }
            }
            let msg = email_connectivity_checker::mail_api::check_with_jmap_method(
                *protocol,
                endpoint.as_deref(),
                token_stdin.then(|| raw.trim_end_matches(['\r', '\n'])),
                *jmap_method,
            )
            .map_err(|s| EccError::Transport {
                message: s.into(),
                code: None,
            })?;
            println!("{msg}");
        }
        Command::Probe {
            protocol,
            host,
            port,
        } => capability_probe(*protocol, host, *port)?,
        Command::Run(cmd) => run_command(&config, &args, cmd)?,
        Command::List(cmd) => list_command(cmd)?,
        Command::Batch(cmd) => batch_command(&config, cmd)?,
        Command::Config(cmd) => config_command(cmd)?,
        Command::Report(cmd) => report_command(cmd)?,
    }
    Ok(())
}

fn capability_probe(protocol: CapabilityProtocol, host: &str, port: u16) -> EccResult<()> {
    use email_connectivity_checker::transport::{imap, pop3, smtp, QueryStatus, RetryPolicy};
    use std::time::Duration;

    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        || (host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err())
    {
        return Err(EccError::Config {
            message: "Expected one DNS name or IP address, not a URL".into(),
            details: None,
        });
    }
    let retry = RetryPolicy {
        enabled: false,
        max_attempts: 1,
        ..RetryPolicy::default()
    };
    let failed = |message: String| EccError::Transport {
        message,
        code: None,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| failed("Could not start capability probe".into()))?;
    let (label, status, capabilities, tls_version) = rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(8), async {
                match protocol {
                    CapabilityProtocol::Smtp | CapabilityProtocol::SmtpStarttls => {
                        let config = smtp::SmtpProbeConfig {
                            host: host.into(),
                            port,
                            retry,
                            ..Default::default()
                        };
                        let explicit_tls = matches!(protocol, CapabilityProtocol::SmtpStarttls);
                        let result = if explicit_tls {
                            smtp::probe_starttls(&config).await
                        } else {
                            smtp::probe(&config).await
                        };
                        let tls_version = if explicit_tls {
                            result
                                .raw_txt
                                .last()
                                .and_then(|line| line.strip_prefix("starttls_verified="))
                                .map(str::to_owned)
                        } else {
                            None
                        };
                        (
                            if explicit_tls {
                                "SMTP STARTTLS"
                            } else {
                                "SMTP"
                            },
                            result.query_status,
                            result.capabilities,
                            tls_version,
                        )
                    }
                    CapabilityProtocol::Imap => {
                        let result = imap::probe(&imap::ImapProbeConfig {
                            host: host.into(),
                            port,
                            retry,
                            ..Default::default()
                        })
                        .await;
                        ("IMAP", result.query_status, result.capabilities, None)
                    }
                    CapabilityProtocol::Pop3 => {
                        let result = pop3::probe(&pop3::Pop3ProbeConfig {
                            host: host.into(),
                            port,
                            retry,
                            ..Default::default()
                        })
                        .await;
                        ("POP3", result.query_status, result.capabilities, None)
                    }
                }
            })
            .await
        })
        .map_err(|_| failed("Capability probe timed out".into()))?;
    if status != QueryStatus::Success {
        return Err(failed(format!(
            "{label} capability exchange not verified ({status:?})"
        )));
    }
    if matches!(protocol, CapabilityProtocol::SmtpStarttls) {
        let version = tls_version.ok_or_else(|| failed("SMTP STARTTLS version missing".into()))?;
        println!("{label} verified certificate and post-upgrade EHLO ({version}). Login and mail delivery were not tested.");
    } else {
        println!("{label} plaintext capability exchange passed. TLS, login and mail delivery were not tested.");
    }
    // Debug-format server strings so control characters cannot reach the terminal.
    println!("Advertisements (not negotiated): {capabilities:?}");
    Ok(())
}

fn run_command(config: &EccConfig, cli: &Cli, cmd: &RunCommand) -> EccResult<()> {
    let profile = config.resolve_profile(cli.profile.as_deref()).clone();
    let suite = cmd.suite.clone();
    let scenario = cmd.scenario.clone();
    let tenant = cmd.tenant.clone();

    let mut session = runtime::RunSession::new(
        format!("run-{}", Utc::now().timestamp_millis()),
        suite.clone(),
        scenario.clone(),
        tenant,
        None,
        profile,
        runtime::RunMode::Single,
    );
    let plan = runtime::RunPlan::default_for(&suite, &scenario);
    let run = runtime::execute_run(&mut session, plan, &runtime::NoopHooks)?;
    let format = cmd
        .format
        .or_else(|| parse_report_format(&cli.report_format))
        .unwrap_or(report::ReportFormat::Json);

    let report = report::emit_bundle(run.clone(), vec![], std::collections::BTreeMap::new());
    let output_path = cmd.output.clone();
    let path = report::write_report(&report, format, output_path.clone())?;
    let rendered = if output_path.is_none() {
        report::serialize_report(&report, format)?
    } else {
        String::new()
    };
    if output_path.is_none() {
        println!("{}", rendered);
    } else {
        println!("report written to {}", path.display());
    }
    if !matches!(run.status, models::RunStatus::Success) {
        return Err(EccError::Aborted {
            message: "No verified connectivity success; see the report.".into(),
        });
    }
    Ok(())
}

fn list_command(cmd: &ListCommand) -> EccResult<()> {
    let suites = [
        "exchange-online",
        "exchange-server",
        "internet-email",
        "exchange-web-services",
        "outlook-connectivity",
    ];
    println!("Available suites:");
    for suite in suites {
        if cmd.suite.as_ref().is_none_or(|value| value == suite) {
            println!(" - {}", suite);
        }
    }
    Ok(())
}

fn batch_command(config: &EccConfig, cmd: &BatchCommand) -> EccResult<()> {
    let data = std::fs::read_to_string(&cmd.file)?;
    let manifest = if is_yaml_path(&cmd.file) {
        serde_yaml::from_str::<BatchManifest>(&data).map_err(|err| EccError::Config {
            message: err.to_string(),
            details: None,
        })?
    } else {
        serde_json::from_str::<BatchManifest>(&data).map_err(|err| EccError::Config {
            message: err.to_string(),
            details: None,
        })?
    };

    let mut verified_all = !manifest.runs.is_empty();
    for item in manifest.runs {
        let item_tenant = item.tenant.clone();
        println!(
            "running {}::{} tenant={:?} workers={:?} parallel={:?}",
            item.suite, item.scenario, item_tenant, cmd.max_workers, cmd.parallel
        );
        let mut session = runtime::RunSession::new(
            format!("run-{}", Utc::now().timestamp_millis()),
            item.suite.clone(),
            item.scenario.clone(),
            item_tenant,
            None,
            config
                .resolve_profile(Some(config.active_profile.as_str()))
                .clone(),
            runtime::RunMode::Batch,
        );
        let plan = runtime::RunPlan::default_for(&item.suite, &item.scenario);
        let run = runtime::execute_run(&mut session, plan, &runtime::NoopHooks)?;
        verified_all &= matches!(run.status, models::RunStatus::Success);
        let bundle = report::emit_bundle(run, vec![], std::collections::BTreeMap::new());
        let _ = report::write_report(&bundle, report::ReportFormat::Json, None)?;
    }
    if !verified_all {
        return Err(EccError::Aborted {
            message: "Batch contains no verified success for one or more requested runs.".into(),
        });
    }
    Ok(())
}

fn config_command(cmd: &ConfigCommand) -> EccResult<()> {
    let current = EccConfig::load(None)?;
    match &cmd.command {
        ConfigSubCommand::List => {
            println!("active profile: {}", current.active_profile);
            for (name, profile) in current.profiles {
                println!(
                    "{} -> aliases={} credentials={} output={:?}",
                    name,
                    profile.endpoint_aliases.len(),
                    profile.credential_references.len(),
                    profile.default_output_folder
                );
            }
        }
        ConfigSubCommand::Show { profile } => {
            let p = current.resolve_profile(profile.as_deref());
            println!(
                "{}",
                serde_json::to_string_pretty(p).map_err(|err| EccError::Config {
                    message: err.to_string(),
                    details: None,
                })?
            );
        }
        ConfigSubCommand::Init { file } => {
            config::generate_default_profile_file(file)?;
            println!("default config written to {}", file.display());
        }
    }
    Ok(())
}

fn report_command(cmd: &ReportCommand) -> EccResult<()> {
    match &cmd.command {
        ReportSubCommand::View { file, format } => {
            let report = report::parse_report(file)?;
            let fmt = format.unwrap_or_else(|| report::detect_format(file));
            println!("{}", report::serialize_report(&report, fmt)?);
        }
        ReportSubCommand::Diff { left, right } => {
            let left_report = report::parse_report(left)?;
            let right_report = report::parse_report(right)?;
            println!("{}", report::run_diff(&left_report.run, &right_report.run));
        }
    }
    Ok(())
}

fn parse_report_format(value: &str) -> Option<report::ReportFormat> {
    match value.to_lowercase().as_str() {
        "json" => Some(report::ReportFormat::Json),
        "yaml" | "yml" => Some(report::ReportFormat::Yaml),
        "html" => Some(report::ReportFormat::Html),
        "markdown" | "md" => Some(report::ReportFormat::Markdown),
        _ => None,
    }
}

fn is_yaml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

#[test]
fn capability_command_help_is_explicit_and_requires_one_endpoint() {
    use clap::CommandFactory;
    let mut command = Cli::command();
    let probe = command.find_subcommand_mut("probe").unwrap();
    let help = probe.render_long_help().to_string();
    assert!(help.contains("plaintext TCP endpoint"));
    assert!(Cli::try_parse_from(["ectool", "probe", "smtp", "--host", "localhost"]).is_err());
    assert!(Cli::try_parse_from([
        "ectool",
        "probe",
        "smtp",
        "--host",
        "localhost",
        "--port",
        "25"
    ])
    .is_ok());
}
