use aether_core::{AppConfig, EngineHandle};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

async fn spawn_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("GET /hello") {
                    "hello-aether"
                } else {
                    "origin-ok"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

async fn spawn_socks5() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut method = [0u8; 2];
                if client.read_exact(&mut method).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; method[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;
                let mut head = [0u8; 4];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let host = match head[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        client.read_exact(&mut ip).await.unwrap();
                        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        client.read_exact(&mut len).await.unwrap();
                        let mut name = vec![0u8; len[0] as usize];
                        client.read_exact(&mut name).await.unwrap();
                        String::from_utf8(name).unwrap()
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                client.read_exact(&mut port_buf).await.unwrap();
                let dest_port = u16::from_be_bytes(port_buf);
                let mut remote = match TcpStream::connect((host.as_str(), dest_port)).await {
                    Ok(stream) => stream,
                    Err(_) => {
                        let _ = client
                            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    }
                };
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
            });
        }
    });
    port
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn start_engine(config_text: &str) -> (EngineHandle, u16) {
    let mut cfg = AppConfig::parse(config_text).unwrap();
    let mixed = free_port().await;
    let control = free_port().await;
    cfg.general.mixed_port = mixed;
    cfg.general.control_port = control;
    let handle = EngineHandle::start(cfg, "test-token".into()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (handle, mixed)
}

async fn http_via_proxy(mixed: u16, url: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
    let req = format!("GET {url} HTTP/1.1\r\nHost: ignored\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

async fn socks_fetch(mixed: u16, host: &str, port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "SOCKS5 connect failed: {reply:?}");
    stream
        .write_all(b"GET /hello HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn http_and_socks_direct_forward_real_bytes() {
    let origin = spawn_origin().await;
    let config = format!(
        r#"
        [general]
        mixed_port = 1
        control_port = 2
        [rule]
        items = ["FINAL,DIRECT"]
        "#
    );
    let (handle, mixed) = start_engine(&config).await;
    let http = http_via_proxy(mixed, &format!("http://127.0.0.1:{origin}/hello")).await;
    assert!(http.contains("hello-aether"), "{http}");
    let socks = socks_fetch(mixed, "127.0.0.1", origin).await;
    assert!(socks.contains("hello-aether"), "{socks}");
    let snap = handle.connections().await;
    assert!(snap.records.iter().any(|r| r.status == "closed" || r.uplink_bytes > 0 || r.downlink_bytes > 0));
    handle.stop().await;
}

#[tokio::test]
async fn reject_rule_blocks_real_connection() {
    let origin = spawn_origin().await;
    let config = r#"
        [general]
        mixed_port = 1
        control_port = 2
        [rule]
        items = ["IP-CIDR,127.0.0.1/32,REJECT", "FINAL,DIRECT"]
    "#;
    let (handle, mixed) = start_engine(config).await;
    let http = http_via_proxy(mixed, &format!("http://127.0.0.1:{origin}/hello")).await;
    assert!(http.contains("403") || http.contains("拒绝"), "{http}");
    handle.stop().await;
}

#[tokio::test]
async fn socks_outbound_relays_through_real_server() {
    let origin = spawn_origin().await;
    let socks_port = spawn_socks5().await;
    let config = format!(
        r#"
        [general]
        mixed_port = 1
        control_port = 2
        [proxy.edge]
        type = "socks5"
        server = "127.0.0.1"
        port = {socks_port}
        [rule]
        items = ["DOMAIN,127.0.0.1,edge", "FINAL,DIRECT"]
        "#
    );
    let (handle, mixed) = start_engine(&config).await;
    let body = socks_fetch(mixed, "127.0.0.1", origin).await;
    assert!(body.contains("hello-aether"), "{body}");
    handle.stop().await;
}

#[tokio::test]
async fn control_api_requires_token_and_explains_rule() {
    let config = r#"
        [general]
        mixed_port = 1
        control_port = 2
        [rule]
        items = ["DOMAIN-SUFFIX,example.com,DIRECT", "FINAL,DIRECT"]
    "#;
    let mut cfg = AppConfig::parse(config).unwrap();
    let mixed = free_port().await;
    let control = free_port().await;
    cfg.general.mixed_port = mixed;
    cfg.general.control_port = control;
    let handle = EngineHandle::start(cfg, "test-token".into()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut denied = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
    denied
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    denied.read_to_end(&mut buf).await.unwrap();
    let denied_text = String::from_utf8_lossy(&buf);
    assert!(denied_text.contains("401"), "{denied_text}");

    let mut ok = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
    ok.write_all(b"GET /v1/explain?host=www.example.com&port=443 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    ok.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("DOMAIN-SUFFIX,example.com,DIRECT"), "{text}");
    handle.stop().await;
}

// Keep the helper type referenced so unused import warnings stay honest if the test file grows.
#[allow(dead_code)]
fn _keep() -> Arc<Mutex<()>> {
    Arc::new(Mutex::new(()))
}
