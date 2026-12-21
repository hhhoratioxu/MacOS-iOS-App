use crate::config::ProxyConfig;
use crate::error::{EngineError, Result};
use crate::target::{Host, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn connect_via(proxy: &ProxyConfig, target: &Target) -> Result<TcpStream> {
    match proxy {
        ProxyConfig::Direct => dial_direct(target).await,
        ProxyConfig::Reject => Err(EngineError::Rejected),
        ProxyConfig::Http {
            server,
            port,
            username,
            password,
        } => dial_http(server, *port, username.as_deref(), password.as_deref(), target).await,
        ProxyConfig::Socks5 {
            server,
            port,
            username,
            password,
        } => dial_socks5(server, *port, username.as_deref(), password.as_deref(), target).await,
    }
}

async fn dial_direct(target: &Target) -> Result<TcpStream> {
    let addr = format!("{}:{}", target.host, target.port);
    let stream = timeout(DIAL_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| EngineError::Proxy(format!("连接 {addr} 超时")))?
        .map_err(|err| EngineError::Proxy(format!("连接 {addr} 失败: {err}")))?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

async fn dial_http(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target: &Target,
) -> Result<TcpStream> {
    let mut stream = timeout(DIAL_TIMEOUT, TcpStream::connect((server, port)))
        .await
        .map_err(|_| EngineError::Proxy(format!("连接 HTTP 代理 {server}:{port} 超时")))?
        .map_err(|err| EngineError::Proxy(format!("连接 HTTP 代理失败: {err}")))?;
    stream.set_nodelay(true).ok();

    let mut req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let (Some(user), Some(pass)) = (username, password) {
        let token = base64_encode(&format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut buf = vec![0u8; 1024];
    let mut collected = Vec::new();
    loop {
        let n = timeout(DIAL_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| EngineError::Proxy("HTTP 代理响应超时".into()))??;
        if n == 0 {
            return Err(EngineError::Proxy("HTTP 代理提前关闭".into()));
        }
        collected.extend_from_slice(&buf[..n]);
        if collected.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if collected.len() > 16 * 1024 {
            return Err(EngineError::Proxy("HTTP 代理响应头过长".into()));
        }
    }
    let text = String::from_utf8_lossy(&collected);
    let status = text.lines().next().unwrap_or("");
    if !(status.contains(" 200 ") || status.ends_with(" 200")) {
        return Err(EngineError::Proxy(format!("HTTP 代理拒绝 CONNECT: {status}")));
    }
    Ok(stream)
}

async fn dial_socks5(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target: &Target,
) -> Result<TcpStream> {
    let mut stream = timeout(DIAL_TIMEOUT, TcpStream::connect((server, port)))
        .await
        .map_err(|_| EngineError::Proxy(format!("连接 SOCKS5 {server}:{port} 超时")))?
        .map_err(|err| EngineError::Proxy(format!("连接 SOCKS5 失败: {err}")))?;
    stream.set_nodelay(true).ok();

    if username.is_some() {
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method[0] != 0x05 {
        return Err(EngineError::Proxy("SOCKS5 版本无效".into()));
    }
    match method[1] {
        0x00 => {}
        0x02 => {
            let user = username.unwrap_or("");
            let pass = password.unwrap_or("");
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            stream.write_all(&auth).await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[1] != 0x00 {
                return Err(EngineError::Proxy("SOCKS5 用户名或密码被拒绝".into()));
            }
        }
        other => {
            return Err(EngineError::Proxy(format!(
                "SOCKS5 认证方法不受支持: {other}"
            )));
        }
    }

    let mut req = vec![0x05, 0x01, 0x00];
    match &target.host {
        Host::Ip(std::net::IpAddr::V4(ip)) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        Host::Ip(std::net::IpAddr::V6(ip)) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
        Host::Domain(name) => {
            if name.len() > 255 {
                return Err(EngineError::Proxy("域名过长".into()));
            }
            req.push(0x03);
            req.push(name.len() as u8);
            req.extend_from_slice(name.as_bytes());
        }
    }
    req.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        return Err(EngineError::Proxy(format!(
            "SOCKS5 CONNECT 失败，代码 {}",
            head[1]
        )));
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => {
            return Err(EngineError::Proxy(format!("SOCKS5 响应地址类型无效: {other}")));
        }
    }
    Ok(stream)
}

fn base64_encode(input: &str) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}
