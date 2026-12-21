use crate::error::{EngineError, Result};
use crate::target::{Host, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug)]
pub enum InboundRequest {
    Socks5 { target: Target },
    HttpConnect { target: Target },
    HttpForward {
        target: Target,
        head: Vec<u8>,
    },
}

pub async fn read_inbound(stream: &mut TcpStream) -> Result<InboundRequest> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        read_socks5(stream).await
    } else {
        read_http(stream, first[0]).await
    }
}

async fn read_socks5(stream: &mut TcpStream) -> Result<InboundRequest> {
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xff]).await?;
        return Err(EngineError::Proxy("SOCKS5 客户端未提供无认证方法".into()));
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x01 {
        return Err(EngineError::Proxy("Phase 1 仅支持 SOCKS5 CONNECT".into()));
    }
    let host = match head[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Host::Ip(octets.into())
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Host::Ip(octets.into())
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let domain = String::from_utf8(name)
                .map_err(|_| EngineError::Proxy("SOCKS5 域名不是 UTF-8".into()))?;
            Host::Domain(domain.to_ascii_lowercase())
        }
        other => {
            return Err(EngineError::Proxy(format!("SOCKS5 地址类型无效: {other}")));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(InboundRequest::Socks5 {
        target: Target::new(host, u16::from_be_bytes(port)),
    })
}

pub async fn reply_socks5(stream: &mut TcpStream, success: bool) -> Result<()> {
    let code = if success { 0x00 } else { 0x01 };
    // BND.ADDR/BND.PORT can be zero; clients use the established TCP stream.
    let reply = [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await?;
    Ok(())
}

async fn read_http(stream: &mut TcpStream, first: u8) -> Result<InboundRequest> {
    let mut buf = vec![first];
    let mut tmp = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(EngineError::Proxy("HTTP 代理请求不完整".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            return Err(EngineError::Proxy("HTTP 代理请求头过长".into()));
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority(uri, 443)?;
        return Ok(InboundRequest::HttpConnect { target });
    }

    let target = if let Some(rest) = uri.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        parse_authority(authority, 80)?
    } else {
        let host = header_value(&text, "host")
            .ok_or_else(|| EngineError::Proxy("HTTP 请求缺少 Host".into()))?;
        parse_authority(&host, 80)?
    };
    let rewritten = rewrite_forward_request(&buf, method, uri)?;
    Ok(InboundRequest::HttpForward {
        target,
        head: rewritten,
    })
}

fn header_value(text: &str, name: &str) -> Option<String> {
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn parse_authority(value: &str, default_port: u16) -> Result<Target> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest
            .split_once(']')
            .ok_or_else(|| EngineError::Proxy(format!("无效 IPv6 地址: {value}")))?;
        let port = port
            .strip_prefix(':')
            .map(|p| p.parse().unwrap_or(default_port))
            .unwrap_or(default_port);
        return Ok(Target::new(Host::parse(host), port));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') {
            let port = port
                .parse()
                .map_err(|_| EngineError::Proxy(format!("无效端口: {value}")))?;
            return Ok(Target::new(Host::parse(host), port));
        }
    }
    Ok(Target::new(Host::parse(value), default_port))
}

fn rewrite_forward_request(raw: &[u8], method: &str, uri: &str) -> Result<Vec<u8>> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let _ = lines.next();
    let path = if let Some(rest) = uri.strip_prefix("http://") {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else if uri.starts_with('/') {
        uri
    } else {
        "/"
    };
    let version = text
        .split_whitespace()
        .nth(2)
        .unwrap_or("HTTP/1.1");
    let mut out = format!("{method} {path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    // Preserve any body bytes already read after the header.
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&raw[pos + 4..]);
        Ok(bytes)
    } else {
        Ok(out.into_bytes())
    }
}

pub async fn reply_http_connect_ok(stream: &mut TcpStream) -> Result<()> {
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    Ok(())
}

pub async fn reply_http_error(stream: &mut TcpStream, status: &str, message: &str) -> Result<()> {
    let body = message.as_bytes();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(body).await?;
    Ok(())
}
