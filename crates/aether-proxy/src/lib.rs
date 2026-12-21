//! HTTP and SOCKS5 adapters. Every successful path moves real bytes.

mod dial;
mod http;
mod socks5;
mod target;

pub use dial::{dial, DialError, OutboundTable};
pub use http::serve_http;
pub use socks5::serve_socks5;
pub use target::Target;

use aether_rules::{CompiledRouter, Decision, FlowQuery};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct ProxyContext {
    pub router: Arc<CompiledRouter>,
    pub outbounds: Arc<OutboundTable>,
    pub listener_auth: Option<aether_config::Auth>,
}

pub async fn relay(mut client: TcpStream, mut upstream: TcpStream) -> std::io::Result<(u64, u64)> {
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await
}

pub fn decide(router: &CompiledRouter, query: &FlowQuery) -> Decision {
    router.decide(query)
}

pub fn peer_query(
    peer: SocketAddr,
    target: &Target,
    transport: aether_rules::Transport,
) -> FlowQuery {
    FlowQuery {
        host: target.host_name(),
        dst_ip: target.ip(),
        src_ip: Some(peer.ip()),
        dst_port: Some(target.port()),
        transport: Some(transport),
        ..FlowQuery::default()
    }
}
