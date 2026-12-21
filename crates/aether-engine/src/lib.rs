//! Runtime that binds real listeners and optional TUN.

use aether_config::{load_yaml, Document, ListenerProtocol};
use aether_proxy::{serve_http, serve_socks5, OutboundTable, ProxyContext};
use aether_rules::router_from_document;
use aether_tun::{run_icmp_gateway, TunConfig, TunDevice};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Config(#[from] aether_config::ConfigError),
    #[error(transparent)]
    Rules(#[from] aether_rules::RuleError),
    #[error("listener {name} failed to bind {bind}:{port}: {source}")]
    Bind {
        name: String,
        bind: String,
        port: u16,
        source: std::io::Error,
    },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize)]
pub struct ListenerStatus {
    pub name: String,
    pub protocol: String,
    pub bound: SocketAddr,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunStatus {
    pub requested: bool,
    pub opened: bool,
    pub interface: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub profile: String,
    pub listeners: Vec<ListenerStatus>,
    pub tun: TunStatus,
}

pub struct RunningEngine {
    pub status: EngineStatus,
    tasks: Vec<JoinHandle<()>>,
    tun_stop: Arc<AtomicBool>,
}

impl RunningEngine {
    pub async fn shutdown(self) {
        self.tun_stop.store(true, Ordering::Relaxed);
        for task in self.tasks {
            task.abort();
        }
    }
}

pub async fn start_yaml(text: &str) -> Result<RunningEngine, EngineError> {
    let (document, _) = load_yaml(text)?;
    start(document).await
}

pub async fn start(document: Document) -> Result<RunningEngine, EngineError> {
    let router = Arc::new(router_from_document(&document)?);
    let outbounds = Arc::new(OutboundTable::from_outbounds(&document.outbounds));
    let mut tasks = Vec::new();
    let mut listeners = Vec::new();

    for listener in &document.listeners {
        let bind_host = if listener.bind == "localhost" {
            "127.0.0.1"
        } else {
            listener.bind.as_str()
        };
        let addr: SocketAddr = format!("{bind_host}:{}", listener.port)
            .parse()
            .map_err(|err| EngineError::Bind {
                name: listener.name.clone(),
                bind: listener.bind.clone(),
                port: listener.port,
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{err}")),
            })?;
        let tcp = TcpListener::bind(addr)
            .await
            .map_err(|source| EngineError::Bind {
                name: listener.name.clone(),
                bind: listener.bind.clone(),
                port: listener.port,
                source,
            })?;
        let bound = tcp.local_addr()?;
        let ctx = ProxyContext {
            router: Arc::clone(&router),
            outbounds: Arc::clone(&outbounds),
            listener_auth: listener.auth.clone(),
        };
        let protocol = match listener.protocol {
            ListenerProtocol::Http => {
                tasks.push(tokio::spawn(async move {
                    let _ = serve_http(tcp, ctx).await;
                }));
                "http"
            }
            ListenerProtocol::Socks5 => {
                tasks.push(tokio::spawn(async move {
                    let _ = serve_socks5(tcp, ctx).await;
                }));
                "socks5"
            }
        };
        listeners.push(ListenerStatus {
            name: listener.name.clone(),
            protocol: protocol.into(),
            bound,
        });
    }

    let tun_stop = Arc::new(AtomicBool::new(false));
    let tun = if document.capture.tun.enabled {
        match TunDevice::create(&TunConfig {
            name: document.capture.tun.interface.clone(),
            ipv4: document.capture.tun.ipv4.clone(),
            mtu: document.capture.tun.mtu,
        }) {
            Ok(device) => {
                let name = device.name.clone();
                let stop = Arc::clone(&tun_stop);
                // TUN reads block; run them off the async worker.
                std::thread::spawn(move || {
                    let _ = run_icmp_gateway(device, stop);
                });
                TunStatus {
                    requested: true,
                    opened: true,
                    interface: Some(name),
                    detail: "TUN device opened; ICMP echo is answered in userspace. TCP termination over TUN is not claimed by this loop.".into(),
                }
            }
            Err(err) => TunStatus {
                requested: true,
                opened: false,
                interface: None,
                detail: err.to_string(),
            },
        }
    } else {
        TunStatus {
            requested: false,
            opened: false,
            interface: None,
            detail: "TUN capture is disabled in the profile".into(),
        }
    };

    Ok(RunningEngine {
        status: EngineStatus {
            profile: document.profile.name,
            listeners,
            tun,
        },
        tasks,
        tun_stop,
    })
}
