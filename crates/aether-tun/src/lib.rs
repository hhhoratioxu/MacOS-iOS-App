//! TUN device access and packet helpers.
//!
//! Opening a TUN interface needs OS privilege. This crate never reports a
//! connected tunnel unless the device was actually created.

mod checksum;
mod gateway;
mod packet;

#[cfg(target_os = "linux")]
mod linux;

pub use checksum::{ipv4_header_checksum, transport_checksum};
pub use gateway::{run_icmp_gateway, GatewayStats};
pub use packet::{build_icmp_echo_reply, parse_ip_packet, IpPacket, ParsedPacket, TransportHeader};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TunError {
    #[error("TUN is not supported on this operating system")]
    Unsupported,
    #[error("TUN open failed: {0}")]
    Open(String),
    #[error("TUN configure failed: {0}")]
    Configure(String),
    #[error("packet error: {0}")]
    Packet(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub ipv4: String,
    pub mtu: u16,
}

#[derive(Debug)]
pub struct TunDevice {
    pub name: String,
    #[cfg(target_os = "linux")]
    file: std::fs::File,
}

impl TunDevice {
    pub fn create(config: &TunConfig) -> Result<Self, TunError> {
        #[cfg(target_os = "linux")]
        {
            linux::create(config)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(TunError::Unsupported)
        }
    }

    pub fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError> {
        #[cfg(target_os = "linux")]
        {
            use std::io::Read;
            let n = self.file.read(buf)?;
            Ok(n)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = buf;
            Err(TunError::Unsupported)
        }
    }

    pub fn write_packet(&mut self, buf: &[u8]) -> Result<usize, TunError> {
        #[cfg(target_os = "linux")]
        {
            use std::io::Write;
            let n = self.file.write(buf)?;
            Ok(n)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = buf;
            Err(TunError::Unsupported)
        }
    }
}

/// Probe whether this process can create a TUN device right now.
pub fn probe_create(name: &str) -> Result<(), TunError> {
    let device = TunDevice::create(&TunConfig {
        name: name.to_string(),
        ipv4: "198.18.0.1/16".into(),
        mtu: 1500,
    })?;
    drop(device);
    Ok(())
}
