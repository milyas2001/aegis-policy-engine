//! AEGIS Profiler - eBPF Behavioral Profiler for Kubernetes
//!
//! Entry point for the profiler daemon. Attaches eBPF programs to trace
//! syscalls, network connections, and file access, then builds behavioral
//! profiles for security policy synthesis.

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

use aegis_profiler::{OutputFormat, Profiler, ProfilerConfig};

#[derive(Parser, Debug)]
#[command(
    name = "aegis-profiler",
    about = "AEGIS eBPF Behavioral Profiler for Kubernetes",
    version,
    long_about = "Traces syscalls, network connections, and file access patterns \
                  of Kubernetes workloads using eBPF. Constructs behavioral profiles \
                  for automated security policy synthesis."
)]
struct Cli {
    /// Target Kubernetes namespace (empty = all namespaces)
    #[arg(short, long, default_value = "")]
    namespace: String,

    /// Kubernetes label selector for target pods
    #[arg(short, long, default_value = "")]
    selector: String,

    /// Profiling duration in seconds (0 = continuous)
    #[arg(short, long, default_value = "300")]
    duration: u64,

    /// Enable syscall tracing
    #[arg(long, default_value = "true")]
    syscall: bool,

    /// Enable network tracing
    #[arg(long, default_value = "true")]
    network: bool,

    /// Enable file access tracing
    #[arg(long, default_value = "true")]
    file: bool,

    /// Sampling rate (0.0-1.0)
    #[arg(long, default_value = "1.0")]
    sampling_rate: f64,

    /// Output format: json, yaml, grpc
    #[arg(short, long, default_value = "json")]
    output: String,

    /// gRPC endpoint of the synthesizer service
    #[arg(long, default_value = "http://localhost:50051")]
    synthesizer_endpoint: String,

    /// Prometheus metrics port
    #[arg(long, default_value = "9090")]
    metrics_port: u16,

    /// Output file path (stdout if not specified)
    #[arg(short = 'f', long)]
    output_file: Option<String>,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    log_level: String,

    /// JSON structured logging
    #[arg(long)]
    json_logs: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize tracing/logging
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&cli.log_level));

    if cli.json_logs {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().with_target(true).with_thread_ids(true))
            .init();
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "Starting AEGIS Profiler"
    );

    let output_format = match cli.output.as_str() {
        "yaml" => OutputFormat::Yaml,
        "grpc" => OutputFormat::Grpc,
        _ => OutputFormat::Json,
    };

    let config = ProfilerConfig {
        target_namespace: cli.namespace,
        label_selector: cli.selector,
        duration_secs: cli.duration,
        enable_syscall_tracing: cli.syscall,
        enable_network_tracing: cli.network,
        enable_file_tracing: cli.file,
        sampling_rate: cli.sampling_rate,
        output_format,
        synthesizer_endpoint: cli.synthesizer_endpoint,
        metrics_port: cli.metrics_port,
    };

    // Create and start the profiler
    let profiler = Profiler::new(config)?;

    // Start profiling
    profiler.start().await?;

    // Export results
    let profiles = profiler.export_profiles().await?;

    tracing::info!(
        profile_count = profiles.len(),
        "Profiling complete, exporting profiles"
    );

    let output = match &cli.output.as_str() {
        &"yaml" => serde_yaml::to_string(&profiles)?,
        _ => serde_json::to_string_pretty(&profiles)?,
    };

    match &cli.output_file {
        Some(path) => {
            tokio::fs::write(path, &output).await?;
            tracing::info!(path = %path, "Profiles written to file");
        }
        None => {
            println!("{}", output);
        }
    }

    Ok(())
}
