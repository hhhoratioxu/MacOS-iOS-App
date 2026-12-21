use aether_core::{generate_token, import_config, AppConfig, EngineHandle};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "aether", about = "AetherRoute 本地网络引擎")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Run {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long)]
        token: Option<String>,
    },
    Check {
        #[arg(short, long)]
        config: PathBuf,
    },
    Import {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(long)]
        format: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    match Cli::parse().command {
        Command::Run { config, token } => {
            let cfg = AppConfig::load(&config)?;
            let token = token.unwrap_or_else(generate_token);
            let handle = EngineHandle::start(cfg, token.clone()).await?;
            let status = handle.status().await;
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                "mixed": status.mixed_addr,
                "control": status.control_addr,
                "token": token,
            }))?);
            tokio::signal::ctrl_c().await?;
            handle.stop().await;
        }
        Command::Check { config } => {
            let cfg = AppConfig::load(&config)?;
            let rules = aether_core::RuleEngine::compile(&cfg)?;
            println!(
                "配置有效：{} 个代理，{} 条规则",
                cfg.proxy.len(),
                rules.len()
            );
            for note in rules.conflicts() {
                println!("{note}");
            }
        }
        Command::Import { input, format } => {
            let text = std::fs::read_to_string(input)?;
            let report = import_config(&text, format.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
