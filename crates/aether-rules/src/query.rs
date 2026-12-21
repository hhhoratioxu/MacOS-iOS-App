use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Facts about one flow. Missing facts do not invent a match.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowQuery {
    pub host: Option<String>,
    pub dst_ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub transport: Option<Transport>,
    pub user_agent: Option<String>,
    pub url: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub network_type: Option<String>,
    pub ssid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformContext {
    pub os: String,
    pub process_identity: bool,
    pub ssid: bool,
    pub network_type: bool,
}

impl PlatformContext {
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                os: "linux".into(),
                process_identity: true,
                ssid: false,
                network_type: false,
            }
        }
        #[cfg(target_os = "macos")]
        {
            Self {
                os: "macos".into(),
                process_identity: true,
                ssid: true,
                network_type: true,
            }
        }
        #[cfg(any(target_os = "ios", target_os = "tvos"))]
        {
            Self {
                os: std::env::consts::OS.into(),
                process_identity: false,
                ssid: false,
                network_type: false,
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos"
        )))]
        {
            Self {
                os: std::env::consts::OS.into(),
                process_identity: false,
                ssid: false,
                network_type: false,
            }
        }
    }
}
