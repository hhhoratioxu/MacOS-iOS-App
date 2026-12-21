use crate::dial::{dial, DialError};
use crate::target::Target;
use crate::{decide, peer_query, relay, ProxyContext};
use aether_rules::Transport;
use base64::Engine;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, warn};

pub async fn serve_http(listener: TcpListener, ctx: ProxyContext) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, peer, ctx).await {
                debug!("http session ended: {err}");
            }
        });
    }
}

async fn handle_client(
    mut client: TcpStream,
    peer: SocketAddr,
    ctx: ProxyContext,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    loop {
        let head = match read_head(&mut client).await {
            Ok(Some(head)) => head,
            Ok(None) => return Ok(()),
            Err(err) => return Err(err),
        };
        if !authorized(&head, ctx.listener_auth.as_ref()) {
            let body = "proxy authentication required";
            let resp = format!(
                "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"AetherRoute\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            client
                .write_all(resp.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            return Ok(());
        }

        let request = parse_request(&head)?;
        let mut query = peer_query(peer, &request.target, Transport::Tcp);
        query.user_agent = request.user_agent.clone();
        query.url = request.url.clone();
        if let Some(host) = &request.host_header {
            query.host = Some(host.clone());
        }
        let decision = decide(&ctx.router, &query);
        debug!(
            "http {} -> {} ({})",
            request.target.authority(),
            decision.outbound,
            decision.explanation
        );

        let upstream = match dial(&ctx.outbounds, &decision.outbound, &request.target).await {
            Ok(stream) => stream,
            Err(DialError::Rejected) => {
                let body = format!("rejected by {}", decision.matched_rule);
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                client
                    .write_all(resp.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
            Err(err) => {
                let body = err.to_string();
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                client
                    .write_all(resp.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
        };

        if request.connect {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|e| e.to_string())?;
            relay(client, upstream).await.map_err(|e| e.to_string())?;
            return Ok(());
        }

        let mut upstream = upstream;
        upstream
            .write_all(request.forward_bytes.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if request.content_length > 0 {
            copy_exact(&mut client, &mut upstream, request.content_length)
                .await
                .map_err(|e| e.to_string())?;
        }
        // Stream the origin response, then close. Phase 1 does not reuse the client connection
        // after a forwarded response, which keeps framing honest.
        relay(client, upstream).await.map_err(|e| e.to_string())?;
        return Ok(());
    }
}

struct ParsedRequest {
    connect: bool,
    target: Target,
    host_header: Option<String>,
    user_agent: Option<String>,
    url: Option<String>,
    content_length: usize,
    forward_bytes: String,
}

fn parse_request(head: &str) -> Result<ParsedRequest, String> {
    let mut lines = head.split("\r\n");
    let start = lines.next().ok_or("empty request")?;
    let mut parts = start.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let uri = parts.next().ok_or("missing URI")?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();

    let mut headers = Vec::new();
    let mut host_header = None;
    let mut user_agent = None;
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("host") {
                host_header = Some(value.split(':').next().unwrap_or(value).to_string());
            }
            if name.eq_ignore_ascii_case("user-agent") {
                user_agent = Some(value.to_string());
            }
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            }
            if name.eq_ignore_ascii_case("proxy-connection")
                || name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            headers.push((name.to_string(), value.to_string()));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority(&uri, 443)?;
        return Ok(ParsedRequest {
            connect: true,
            target,
            host_header,
            user_agent,
            url: None,
            content_length: 0,
            forward_bytes: String::new(),
        });
    }

    let (target, path, url) = if let Some(rest) = uri.strip_prefix("http://") {
        let (authority, path) = split_authority_path(rest);
        let target = parse_authority(authority, 80)?;
        (target, path, Some(uri.clone()))
    } else if uri.starts_with('/') {
        let host = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .ok_or("origin-form request needs a Host header")?;
        let target = parse_authority(&host, 80)?;
        (target, uri.clone(), Some(format!("http://{host}{uri}")))
    } else {
        return Err(format!("unsupported request target {uri}"));
    };

    let mut forward = format!("{method} {path} {version}\r\n");
    let mut saw_host = false;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        forward.push_str(&format!("{name}: {value}\r\n"));
    }
    if !saw_host {
        forward.push_str(&format!("Host: {}\r\n", target.authority()));
    }
    forward.push_str("Connection: close\r\n\r\n");

    Ok(ParsedRequest {
        connect: false,
        target,
        host_header,
        user_agent,
        url,
        content_length,
        forward_bytes: forward,
    })
}

fn split_authority_path(rest: &str) -> (&str, String) {
    match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".into()),
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<Target, String> {
    if let Some(host) = authority.strip_prefix('[') {
        let (host, port) = host.split_once(']').ok_or("invalid IPv6 authority")?;
        let port = port
            .strip_prefix(':')
            .map(|p| p.parse().map_err(|_| "invalid port".to_string()))
            .transpose()?
            .unwrap_or(default_port);
        let ip = host
            .parse()
            .map_err(|_| "invalid IPv6 address".to_string())?;
        return Ok(Target::Ip(SocketAddr::new(ip, port)));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            // bare IPv6 without brackets
            let ip = authority
                .parse()
                .map_err(|_| "invalid address".to_string())?;
            return Ok(Target::Ip(SocketAddr::new(ip, default_port)));
        }
        let port: u16 = port.parse().map_err(|_| "invalid port".to_string())?;
        return Ok(target_from_host(host, port));
    }
    Ok(target_from_host(authority, default_port))
}

fn target_from_host(host: &str, port: u16) -> Target {
    if let Ok(ip) = host.parse() {
        Target::Ip(SocketAddr::new(ip, port))
    } else {
        Target::Name {
            host: host.to_string(),
            port,
        }
    }
}

fn authorized(head: &str, auth: Option<&aether_config::Auth>) -> bool {
    let Some(auth) = auth else { return true };
    for line in head.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("proxy-authorization") {
                let value = value.trim();
                if let Some(token) = value.strip_prefix("Basic ") {
                    let expected = base64::engine::general_purpose::STANDARD
                        .encode(format!("{}:{}", auth.username, auth.password));
                    return token.trim() == expected;
                }
            }
        }
    }
    false
}

async fn read_head(stream: &mut TcpStream) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read_exact(&mut byte).await {
            Ok(_) => buf.push(byte[0]),
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof && buf.is_empty() => {
                return Ok(None)
            }
            Err(err) => return Err(err.to_string()),
        }
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err("request header too large".into());
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "request header is not UTF-8".into())
}

async fn copy_exact(
    from: &mut TcpStream,
    to: &mut TcpStream,
    mut remaining: usize,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 8192];
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        let n = from.read(&mut buf[..chunk]).await?;
        if n == 0 {
            break;
        }
        to.write_all(&buf[..n]).await?;
        remaining -= n;
    }
    Ok(())
}

#[allow(dead_code)]
fn _warn(msg: &str) {
    warn!("{msg}");
}
