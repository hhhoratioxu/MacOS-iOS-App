use crate::target::Target;
use aether_config::{Auth, Outbound, OutboundKind};
use base64::Engine;
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};

#[derive(Debug, Error)]
pub enum DialError {
    #[error("outbound '{0}' is not defined")]
    UnknownOutbound(String),
    #[error("outbound rejected the flow")]
    Rejected,
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("upstream handshake failed: {0}")]
    Handshake(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Default)]
pub struct OutboundTable {
    items: HashMap<String, OutboundKind>,
}

impl OutboundTable {
    pub fn from_outbounds(outbounds: &[Outbound]) -> Self {
        let mut items = HashMap::new();
        for outbound in outbounds {
            items.insert(outbound.name.clone(), outbound.kind());
        }
        Self { items }
    }

    pub fn get(&self, name: &str) -> Option<&OutboundKind> {
        self.items.get(name)
    }
}

pub async fn dial(
    table: &OutboundTable,
    outbound: &str,
    target: &Target,
) -> Result<TcpStream, DialError> {
    let kind = table
        .get(outbound)
        .ok_or_else(|| DialError::UnknownOutbound(outbound.to_string()))?;
    match kind {
        OutboundKind::Reject => Err(DialError::Rejected),
        OutboundKind::Direct => connect_target(target).await,
        OutboundKind::Http { server, port, auth } => {
            http_connect(server, *port, auth.as_ref(), target).await
        }
        OutboundKind::Socks5 { server, port, auth } => {
            socks_connect(server, *port, auth.as_ref(), target).await
        }
    }
}

async fn connect_target(target: &Target) -> Result<TcpStream, DialError> {
    let fut = async {
        match target {
            Target::Ip(addr) => TcpStream::connect(addr).await,
            Target::Name { host, port } => TcpStream::connect((host.as_str(), *port)).await,
        }
    };
    match timeout(Duration::from_secs(10), fut).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Ok(Err(err)) => Err(DialError::Connect(err.to_string())),
        Err(_) => Err(DialError::Connect("timed out".into())),
    }
}

async fn connect_host(server: &str, port: u16) -> Result<TcpStream, DialError> {
    connect_target(&Target::Name {
        host: server.to_string(),
        port,
    })
    .await
}

async fn http_connect(
    server: &str,
    port: u16,
    auth: Option<&Auth>,
    target: &Target,
) -> Result<TcpStream, DialError> {
    let mut stream = connect_host(server, port).await?;
    let mut req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
        target.authority(),
        target.authority()
    );
    if let Some(auth) = auth {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", auth.username, auth.password));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let header = read_http_head(&mut stream).await?;
    let status = header.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(DialError::Handshake(format!(
            "HTTP upstream refused CONNECT: {status}"
        )));
    }
    Ok(stream)
}

async fn socks_connect(
    server: &str,
    port: u16,
    auth: Option<&Auth>,
    target: &Target,
) -> Result<TcpStream, DialError> {
    let mut stream = connect_host(server, port).await?;
    if auth.is_some() {
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice[0] != 0x05 {
        return Err(DialError::Handshake(
            "SOCKS5 upstream version mismatch".into(),
        ));
    }
    match (choice[1], auth) {
        (0x00, _) => {}
        (0x02, Some(auth)) => {
            let user = auth.username.as_bytes();
            let pass = auth.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(DialError::Handshake("SOCKS5 credential is too long".into()));
            }
            let mut msg = Vec::with_capacity(3 + user.len() + pass.len());
            msg.push(0x01);
            msg.push(user.len() as u8);
            msg.extend_from_slice(user);
            msg.push(pass.len() as u8);
            msg.extend_from_slice(pass);
            stream.write_all(&msg).await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[1] != 0x00 {
                return Err(DialError::Handshake(
                    "SOCKS5 username/password rejected".into(),
                ));
            }
        }
        (method, _) => {
            return Err(DialError::Handshake(format!(
                "SOCKS5 upstream selected unsupported method {method}"
            )));
        }
    }

    let mut req = vec![0x05, 0x01, 0x00];
    write_socks_addr(&mut req, target)?;
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        return Err(DialError::Handshake(format!(
            "SOCKS5 upstream connect failed with code {}",
            head[1]
        )));
    }
    skip_socks_bind(&mut stream, head[3]).await?;
    Ok(stream)
}

fn write_socks_addr(buf: &mut Vec<u8>, target: &Target) -> Result<(), DialError> {
    match target {
        Target::Ip(std::net::SocketAddr::V4(addr)) => {
            buf.push(0x01);
            buf.extend_from_slice(&addr.ip().octets());
            buf.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Ip(std::net::SocketAddr::V6(addr)) => {
            buf.push(0x04);
            buf.extend_from_slice(&addr.ip().octets());
            buf.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Name { host, port } => {
            if host.len() > 255 {
                return Err(DialError::Handshake(
                    "hostname is too long for SOCKS5".into(),
                ));
            }
            buf.push(0x03);
            buf.push(host.len() as u8);
            buf.extend_from_slice(host.as_bytes());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn skip_socks_bind(stream: &mut TcpStream, atyp: u8) -> Result<(), DialError> {
    let len = match atyp {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        other => {
            return Err(DialError::Handshake(format!(
                "SOCKS5 upstream returned unknown address type {other}"
            )));
        }
    };
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(())
}

async fn read_http_head(stream: &mut TcpStream) -> Result<String, DialError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16 * 1024 {
            return Err(DialError::Handshake(
                "HTTP upstream header is too large".into(),
            ));
        }
    }
    String::from_utf8(buf)
        .map_err(|_| DialError::Handshake("HTTP upstream header is not UTF-8".into()))
}

// Silence unused import if Arc is not needed in this module.
#[allow(dead_code)]
fn _keep_arc(_: Arc<()>) {}
