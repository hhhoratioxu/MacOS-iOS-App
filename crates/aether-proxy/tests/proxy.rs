use aether_config::load_yaml;
use aether_proxy::{serve_http, serve_socks5, OutboundTable, ProxyContext};
use aether_rules::router_from_document;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn origin() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("GET ") {
                    "origin-ok"
                } else {
                    "origin-raw"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

fn context(yaml: &str) -> ProxyContext {
    let (doc, _) = load_yaml(yaml).unwrap();
    let router = router_from_document(&doc).unwrap();
    ProxyContext {
        router: Arc::new(router),
        outbounds: Arc::new(OutboundTable::from_outbounds(&doc.outbounds)),
        listener_auth: None,
    }
}

fn direct_profile() -> String {
    r#"
format: aetherroute
version: 1
outbounds:
  - name: direct
    protocol: direct
  - name: reject
    protocol: reject
routing:
  otherwise: direct
  rules: []
"#
    .into()
}

async fn spawn_http(ctx: ProxyContext) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_http(listener, ctx).await;
    });
    addr
}

async fn spawn_socks(ctx: ProxyContext) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_socks5(listener, ctx).await;
    });
    addr
}

#[tokio::test]
async fn http_proxy_forwards_absolute_request_to_origin() {
    let origin = origin().await;
    let proxy = spawn_http(context(&direct_profile())).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let req = format!("GET http://{origin}/hello HTTP/1.1\r\nHost: {origin}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("origin-ok"), "{text}");
}

#[tokio::test]
async fn http_connect_tunnels_bytes_to_origin() {
    let origin = origin().await;
    let proxy = spawn_http(context(&direct_profile())).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let req = format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut head = vec![0u8; 128];
    let n = client.read(&mut head).await.unwrap();
    let text = String::from_utf8_lossy(&head[..n]);
    assert!(text.contains("200"), "{text}");
    client
        .write_all(b"GET /via-connect HTTP/1.1\r\nHost: origin\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("origin-ok"), "{text}");
}

#[tokio::test]
async fn socks5_connect_reaches_origin() {
    let origin = origin().await;
    let proxy = spawn_socks(context(&direct_profile())).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut choice = [0u8; 2];
    client.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [0x05, 0x00]);
    let ip = match origin.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        _ => panic!("origin must be ipv4"),
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&origin.port().to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00);
    client
        .write_all(b"GET /socks HTTP/1.1\r\nHost: origin\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("origin-ok"), "{text}");
}

#[tokio::test]
async fn http_proxy_chains_through_socks5_outbound() {
    let origin = origin().await;
    let socks = spawn_socks(context(&direct_profile())).await;
    let yaml = format!(
        r#"
format: aetherroute
version: 1
outbounds:
  - name: direct
    protocol: direct
  - name: hop
    protocol: socks5
    server: 127.0.0.1
    port: {}
routing:
  otherwise: hop
  rules: []
"#,
        socks.port()
    );
    let proxy = spawn_http(context(&yaml)).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let req = format!("GET http://{origin}/chain HTTP/1.1\r\nHost: {origin}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("origin-ok"), "{text}");
}

#[tokio::test]
async fn reject_rule_does_not_contact_origin() {
    let origin = origin().await;
    let yaml = format!(
        r#"
format: aetherroute
version: 1
outbounds:
  - name: direct
    protocol: direct
  - name: reject
    protocol: reject
routing:
  otherwise: direct
  rules:
    - name: block-origin
      matcher:
        dst-port: {}
      outbound: reject
"#,
        origin.port()
    );
    let proxy = spawn_http(context(&yaml)).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let req = format!("GET http://{origin}/nope HTTP/1.1\r\nHost: {origin}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("403"), "{text}");
    assert!(!text.contains("origin-ok"), "{text}");
}
