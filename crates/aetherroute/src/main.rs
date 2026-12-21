use aether_config::{import_text, load_yaml, to_yaml, ImportSource};
use aether_engine::start_yaml;
use aether_rules::{router_from_document, FlowQuery, Transport};
use clap::{Parser, Subcommand};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "aetherroute", about = "AetherRoute Phase 1 engine")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Validate {
        path: PathBuf,
    },
    Import {
        #[arg(long)]
        from: String,
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Explain {
        path: PathBuf,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        dst: Option<IpAddr>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, default_value = "tcp")]
        protocol: String,
    },
    Run {
        path: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    if let Err(err) = dispatch(cli).await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn dispatch(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Validate { path } => {
            let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let (_, report) = load_yaml(&text).map_err(|e| format!("{e:?}"))?;
            println!("valid");
            for issue in report.warnings() {
                println!("warning: {}: {}", issue.path, issue.message);
            }
            Ok(())
        }
        Command::Import { from, path, output } => {
            let source =
                ImportSource::parse(&from).ok_or_else(|| format!("unknown source {from}"))?;
            let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let outcome = import_text(source, &text).map_err(|e| e.to_string())?;
            let yaml = to_yaml(&outcome.document).map_err(|e| e.to_string())?;
            if let Some(output) = output {
                fs::write(output, &yaml).map_err(|e| e.to_string())?;
            } else {
                print!("{yaml}");
            }
            eprintln!("{}", serde_json::to_string_pretty(&outcome.report).unwrap());
            if outcome.validation.has_errors() {
                return Err(format!("{:?}", outcome.validation));
            }
            Ok(())
        }
        Command::Explain {
            path,
            host,
            dst,
            port,
            protocol,
        } => {
            let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let (doc, _) = load_yaml(&text).map_err(|e| format!("{e:?}"))?;
            let router = router_from_document(&doc).map_err(|e| e.to_string())?;
            let transport = if protocol.eq_ignore_ascii_case("udp") {
                Transport::Udp
            } else {
                Transport::Tcp
            };
            let decision = router.decide(&FlowQuery {
                host,
                dst_ip: dst,
                dst_port: port,
                transport: Some(transport),
                ..FlowQuery::default()
            });
            println!("{}", serde_json::to_string_pretty(&decision).unwrap());
            Ok(())
        }
        Command::Run { path } => {
            let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let engine = start_yaml(&text).await.map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&engine.status).unwrap());
            if engine.status.tun.requested && !engine.status.tun.opened {
                eprintln!("TUN requested but not opened: {}", engine.status.tun.detail);
            }
            tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
            engine.shutdown().await;
            Ok(())
        }
    }
}
