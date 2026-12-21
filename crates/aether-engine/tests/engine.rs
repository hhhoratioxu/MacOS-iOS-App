use aether_engine::start_yaml;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn engine_http_listener_serves_real_origin_bytes() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = "engine-origin";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let yaml = r#"
format: aetherroute
version: 1
listeners:
  - name: local-http
    protocol: http
    bind: 127.0.0.1
    port: 18081
outbounds:
  - name: direct
    protocol: direct
routing:
  otherwise: direct
"#;
    // Bind an ephemeral port by rewriting the profile after we know a free port.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let yaml = yaml.replace("18081", &port.to_string());

    let engine = start_yaml(&yaml).await.expect("engine start");
    assert_eq!(engine.status.listeners.len(), 1);
    assert!(engine.status.listeners[0].bound.port() == port);
    assert!(!engine.status.tun.opened);

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("engine-origin"), "{text}");
    engine.shutdown().await;
}
