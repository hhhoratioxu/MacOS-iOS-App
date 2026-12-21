use crate::config::{AppConfig, Mode, ProxyConfig};
use crate::error::{EngineError, Result};
use crate::inbound::{
    read_inbound, reply_http_connect_ok, reply_http_error, reply_socks5, InboundRequest,
};
use crate::outbound::connect_via;
use crate::rules::{MatchContext, RuleEngine};
use crate::session::SessionStore;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, RwLock};
use tracing::{info, warn};

#[derive(Clone)]
pub struct EngineHandle {
    inner: Arc<EngineInner>,
}

struct EngineInner {
    config: RwLock<AppConfig>,
    rules: RwLock<Arc<RuleEngine>>,
    sessions: SessionStore,
    shutdown: watch::Sender<bool>,
    mixed_addr: RwLock<Option<SocketAddr>>,
    control_addr: RwLock<Option<SocketAddr>>,
    token: String,
}

#[derive(Debug, Serialize)]
pub struct EngineStatus {
    pub running: bool,
    pub mode: String,
    pub mixed_addr: Option<String>,
    pub control_addr: Option<String>,
    pub rule_count: usize,
    pub conflicts: Vec<String>,
    pub active_connections: u64,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
}

impl EngineHandle {
    pub async fn start(config: AppConfig, token: String) -> Result<Self> {
        let rules = Arc::new(RuleEngine::compile(&config)?);
        let (shutdown, _) = watch::channel(false);
        let handle = Self {
            inner: Arc::new(EngineInner {
                config: RwLock::new(config.clone()),
                rules: RwLock::new(rules),
                sessions: SessionStore::default(),
                shutdown,
                mixed_addr: RwLock::new(None),
                control_addr: RwLock::new(None),
                token,
            }),
        };

        let mixed = TcpListener::bind(("127.0.0.1", config.general.mixed_port)).await?;
        let control = TcpListener::bind(("127.0.0.1", config.general.control_port)).await?;
        *handle.inner.mixed_addr.write().await = Some(mixed.local_addr()?);
        *handle.inner.control_addr.write().await = Some(control.local_addr()?);
        info!(
            "AetherRoute mixed proxy listening on {}",
            mixed.local_addr()?
        );

        let mixed_handle = handle.clone();
        let mut mixed_shutdown = handle.inner.shutdown.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = mixed_shutdown.changed() => {
                        if *mixed_shutdown.borrow() { break; }
                    }
                    accepted = mixed.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let worker = mixed_handle.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = worker.serve_client(stream, peer).await {
                                        warn!("connection ended: {err}");
                                    }
                                });
                            }
                            Err(err) => warn!("mixed accept failed: {err}"),
                        }
                    }
                }
            }
        });

        let control_handle = handle.clone();
        let mut control_shutdown = handle.inner.shutdown.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = control_shutdown.changed() => {
                        if *control_shutdown.borrow() { break; }
                    }
                    accepted = control.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let worker = control_handle.clone();
                                tokio::spawn(async move {
                                    let _ = worker.serve_control(stream).await;
                                });
                            }
                            Err(err) => warn!("control accept failed: {err}"),
                        }
                    }
                }
            }
        });

        Ok(handle)
    }

    pub async fn stop(&self) {
        let _ = self.inner.shutdown.send(true);
    }

    pub fn token(&self) -> &str {
        &self.inner.token
    }

    pub async fn status(&self) -> EngineStatus {
        let running = !*self.inner.shutdown.borrow();
        let config = self.inner.config.read().await;
        let rules = self.inner.rules.read().await;
        let snap = self.inner.sessions.snapshot().await;
        EngineStatus {
            running,
            mode: format!("{:?}", config.general.mode).to_ascii_lowercase(),
            mixed_addr: self.inner.mixed_addr.read().await.map(|a| a.to_string()),
            control_addr: self.inner.control_addr.read().await.map(|a| a.to_string()),
            rule_count: rules.len(),
            conflicts: rules.conflicts(),
            active_connections: snap.active,
            uplink_bytes: snap.uplink_bytes,
            downlink_bytes: snap.downlink_bytes,
        }
    }

    pub async fn connections(&self) -> crate::session::SessionSnapshot {
        self.inner.sessions.snapshot().await
    }

    pub async fn explain(&self, host: &str, port: u16) -> Result<crate::rules::RuleHit> {
        let target = crate::target::Target::new(crate::target::Host::parse(host), port);
        let rules = self.inner.rules.read().await;
        rules.explain(&MatchContext {
            target: &target,
            resolved_ip: None,
            network: "tcp",
        })
    }

    async fn serve_client(&self, mut client: TcpStream, peer: SocketAddr) -> Result<()> {
        client.set_nodelay(true).ok();
        let request = match read_inbound(&mut client).await {
            Ok(req) => req,
            Err(err) => {
                let _ = reply_http_error(&mut client, "400 Bad Request", &err.to_string()).await;
                return Err(err);
            }
        };

        let (inbound_name, target, preface) = match request {
            InboundRequest::Socks5 { target } => ("socks5", target, None),
            InboundRequest::HttpConnect { target } => ("http-connect", target, None),
            InboundRequest::HttpForward { target, head } => ("http", target, Some(head)),
        };
        let handshake_bytes = preface.as_ref().map(|head| head.len() as u64).unwrap_or(0);

        let policy = match self.select_policy(&target).await {
            Ok(hit) => hit,
            Err(err) => {
                self.fail_inbound(&mut client, inbound_name, &err).await;
                return Err(err);
            }
        };

        if self.targets_self(&target).await {
            let err = EngineError::Proxy("拒绝把代理端口再次作为目标，避免连接回环".into());
            self.fail_inbound(&mut client, inbound_name, &err).await;
            return Err(err);
        }

        let proxy = self.lookup_proxy(&policy.policy).await?;
        let id = self.inner.sessions.begin(
            inbound_name,
            &target.to_string(),
            &policy.policy,
            &policy.raw,
        );

        let mut remote = match connect_via(&proxy, &target).await {
            Ok(stream) => stream,
            Err(err) => {
                self.fail_inbound(&mut client, inbound_name, &err).await;
                self.inner
                    .sessions
                    .finish(id, 0, 0, Some(err.to_string()));
                return Err(err);
            }
        };

        match inbound_name {
            "socks5" => reply_socks5(&mut client, true).await?,
            "http-connect" => reply_http_connect_ok(&mut client).await?,
            "http" => {
                if let Some(head) = preface {
                    remote.write_all(&head).await?;
                }
            }
            _ => {}
        }

        match relay(client, remote).await {
            Ok((up, down)) => {
                self.inner.sessions.finish(id, up + handshake_bytes, down, None);
                info!(%peer, target = %target, policy = %policy.policy, "closed");
                Ok(())
            }
            Err(err) => {
                self.inner
                    .sessions
                    .finish(id, 0, 0, Some(err.to_string()));
                Err(err.into())
            }
        }
    }

    async fn targets_self(&self, target: &crate::target::Target) -> bool {
        let Some(mixed) = *self.inner.mixed_addr.read().await else {
            return false;
        };
        if target.port != mixed.port() {
            return false;
        }
        match &target.host {
            crate::target::Host::Ip(ip) => ip.is_loopback() || *ip == mixed.ip(),
            crate::target::Host::Domain(name) => {
                name == "localhost" || name == "127.0.0.1" || name == "::1"
            }
        }
    }

    async fn fail_inbound(&self, client: &mut TcpStream, inbound: &str, err: &EngineError) {
        match inbound {
            "socks5" => {
                let _ = reply_socks5(client, false).await;
            }
            _ => {
                let status = if matches!(err, EngineError::Rejected) {
                    "403 Forbidden"
                } else {
                    "502 Bad Gateway"
                };
                let _ = reply_http_error(client, status, &err.to_string()).await;
            }
        }
    }

    async fn select_policy(&self, target: &crate::target::Target) -> Result<crate::rules::RuleHit> {
        let config = self.inner.config.read().await;
        match config.general.mode {
            Mode::Direct => Ok(crate::rules::RuleHit {
                index: 0,
                raw: "MODE,DIRECT".into(),
                policy: "DIRECT".into(),
                explanation: "当前为直连模式".into(),
            }),
            Mode::Global => Ok(crate::rules::RuleHit {
                index: 0,
                raw: "MODE,GLOBAL".into(),
                policy: config.general.global_proxy.clone(),
                explanation: "当前为全局代理模式".into(),
            }),
            Mode::Rule => {
                let rules = self.inner.rules.read().await;
                rules.explain(&MatchContext {
                    target,
                    resolved_ip: None,
                    network: "tcp",
                })
            }
        }
    }

    async fn lookup_proxy(&self, name: &str) -> Result<ProxyConfig> {
        let config = self.inner.config.read().await;
        if let Some(proxy) = config.proxy.get(name) {
            return Ok(proxy.clone());
        }
        let upper = name.to_ascii_uppercase();
        if upper == "DIRECT" {
            return Ok(ProxyConfig::Direct);
        }
        if upper == "REJECT" {
            return Ok(ProxyConfig::Reject);
        }
        if let Some(proxy) = config.proxy.get(&name.to_ascii_lowercase()) {
            return Ok(proxy.clone());
        }
        Err(EngineError::Config(format!("策略 {name} 不存在")))
    }

    async fn serve_control(&self, mut stream: TcpStream) -> Result<()> {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf[..n]);
        let mut lines = text.split("\r\n");
        let request = lines.next().unwrap_or("");
        let mut parts = request.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let auth_ok = text.lines().any(|line| {
            line.to_ascii_lowercase().starts_with("authorization:")
                && line.contains(self.inner.token.as_str())
        });
        if !auth_ok {
            return write_json(&mut stream, 401, &serde_json::json!({"error":"unauthorized"})).await;
        }

        match (method, path) {
            ("GET", "/v1/status") => {
                let status = self.status().await;
                write_json(&mut stream, 200, &status).await
            }
            ("GET", "/v1/connections") => {
                let snap = self.connections().await;
                write_json(&mut stream, 200, &snap).await
            }
            ("GET", path) if path.starts_with("/v1/explain") => {
                let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
                let mut host = "";
                let mut port = 443u16;
                for pair in query.split('&') {
                    if let Some(value) = pair.strip_prefix("host=") {
                        host = value;
                    }
                    if let Some(value) = pair.strip_prefix("port=") {
                        port = value.parse().unwrap_or(443);
                    }
                }
                match self.explain(host, port).await {
                    Ok(hit) => write_json(&mut stream, 200, &hit).await,
                    Err(err) => {
                        write_json(&mut stream, 400, &serde_json::json!({"error": err.to_string()}))
                            .await
                    }
                }
            }
            _ => write_json(&mut stream, 404, &serde_json::json!({"error":"not found"})).await,
        }
    }
}

async fn relay(client: TcpStream, remote: TcpStream) -> std::io::Result<(u64, u64)> {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut remote_read, mut remote_write) = remote.into_split();
    let uplink = async {
        let copied = tokio::io::copy(&mut client_read, &mut remote_write).await?;
        let _ = remote_write.shutdown().await;
        Ok::<u64, std::io::Error>(copied)
    };
    let downlink = async {
        let copied = tokio::io::copy(&mut remote_read, &mut client_write).await?;
        let _ = client_write.shutdown().await;
        Ok::<u64, std::io::Error>(copied)
    };
    tokio::try_join!(uplink, downlink)
}

async fn write_json<T: Serialize>(stream: &mut TcpStream, status: u16, value: &T) -> Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Bad Request",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&body).await?;
    Ok(())
}
