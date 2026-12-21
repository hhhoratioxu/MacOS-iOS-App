use crate::dial::{dial, DialError};
use crate::target::Target;
use crate::{decide, peer_query, relay, ProxyContext};
use aether_rules::Transport;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::debug;

pub async fn serve_socks5(listener: TcpListener, ctx: ProxyContext) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, peer, ctx).await {
                debug!("socks5 session ended: {err}");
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
    let mut head = [0u8; 2];
    client
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[0] != 0x05 {
        return Err("client is not SOCKS5".into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| e.to_string())?;

    let want_auth = ctx.listener_auth.is_some();
    let selected = if want_auth && methods.contains(&0x02) {
        0x02
    } else if !want_auth && methods.contains(&0x00) {
        0x00
    } else {
        0xff
    };
    client
        .write_all(&[0x05, selected])
        .await
        .map_err(|e| e.to_string())?;
    if selected == 0xff {
        return Err("no acceptable SOCKS5 auth method".into());
    }
    if selected == 0x02 {
        let auth = ctx.listener_auth.as_ref().unwrap();
        let mut ver_ulen = [0u8; 2];
        client
            .read_exact(&mut ver_ulen)
            .await
            .map_err(|e| e.to_string())?;
        let mut user = vec![0u8; ver_ulen[1] as usize];
        client
            .read_exact(&mut user)
            .await
            .map_err(|e| e.to_string())?;
        let mut plen = [0u8; 1];
        client
            .read_exact(&mut plen)
            .await
            .map_err(|e| e.to_string())?;
        let mut pass = vec![0u8; plen[0] as usize];
        client
            .read_exact(&mut pass)
            .await
            .map_err(|e| e.to_string())?;
        let ok = user == auth.username.as_bytes() && pass == auth.password.as_bytes();
        client
            .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
            .await
            .map_err(|e| e.to_string())?;
        if !ok {
            return Err("SOCKS5 authentication failed".into());
        }
    }

    let mut req = [0u8; 4];
    client
        .read_exact(&mut req)
        .await
        .map_err(|e| e.to_string())?;
    if req[0] != 0x05 || req[1] != 0x01 {
        reply(&mut client, 0x07).await?;
        return Err("only SOCKS5 CONNECT is supported in Phase 1".into());
    }
    let target = read_target(&mut client, req[3]).await?;
    let query = peer_query(peer, &target, Transport::Tcp);
    let decision = decide(&ctx.router, &query);

    match dial(&ctx.outbounds, &decision.outbound, &target).await {
        Ok(upstream) => {
            reply(&mut client, 0x00).await?;
            relay(client, upstream).await.map_err(|e| e.to_string())?;
            Ok(())
        }
        Err(DialError::Rejected) => {
            reply(&mut client, 0x02).await?;
            Ok(())
        }
        Err(_) => {
            reply(&mut client, 0x05).await?;
            Ok(())
        }
    }
}

async fn read_target(client: &mut TcpStream, atyp: u8) -> Result<Target, String> {
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            client
                .read_exact(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(Target::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            client
                .read_exact(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(Target::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            ))))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            let mut host = vec![0u8; len[0] as usize];
            client
                .read_exact(&mut host)
                .await
                .map_err(|e| e.to_string())?;
            let mut port = [0u8; 2];
            client
                .read_exact(&mut port)
                .await
                .map_err(|e| e.to_string())?;
            let host = String::from_utf8(host).map_err(|_| "SOCKS5 hostname is not UTF-8")?;
            let port = u16::from_be_bytes(port);
            if let Ok(ip) = host.parse::<IpAddr>() {
                Ok(Target::Ip(SocketAddr::new(ip, port)))
            } else {
                Ok(Target::Name { host, port })
            }
        }
        other => Err(format!("unsupported SOCKS5 address type {other}")),
    }
}

async fn reply(client: &mut TcpStream, code: u8) -> Result<(), String> {
    // BND.ADDR is 0.0.0.0:0 because the local bind is not part of the client contract.
    let mut buf = vec![0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    client.write_all(&buf).await.map_err(|e| e.to_string())?;
    let _ = &mut buf;
    Ok(())
}
