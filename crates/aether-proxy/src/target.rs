use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Name { host: String, port: u16 },
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Target::Ip(addr) => addr.port(),
            Target::Name { port, .. } => *port,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Target::Ip(addr) => Some(addr.ip()),
            Target::Name { host, .. } => host.parse().ok(),
        }
    }

    pub fn host_name(&self) -> Option<String> {
        match self {
            Target::Name { host, .. } => Some(host.clone()),
            Target::Ip(addr) => Some(addr.ip().to_string()),
        }
    }

    pub fn authority(&self) -> String {
        match self {
            Target::Ip(addr) => addr.to_string(),
            Target::Name { host, port } => format!("{host}:{port}"),
        }
    }
}
