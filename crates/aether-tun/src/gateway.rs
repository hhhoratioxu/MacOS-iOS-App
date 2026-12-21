use crate::packet::{build_icmp_echo_reply, parse_ip_packet};
use crate::{TunDevice, TunError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::debug;

/// Userspace TUN loop used by the Phase 1 Linux path.
///
/// ICMP echo requests addressed through the tunnel are answered so the device
/// path can be tested with `ping`. TCP and UDP packets are parsed and counted;
/// terminating arbitrary TCP flows into proxy outbounds needs a userspace TCP
/// stack and is reported separately from this loop.
pub fn run_icmp_gateway(
    mut device: TunDevice,
    stop: Arc<AtomicBool>,
) -> Result<GatewayStats, TunError> {
    let mut stats = GatewayStats::default();
    let mut buf = vec![0u8; 65535];
    while !stop.load(Ordering::Relaxed) {
        let n = match device.read_packet(&mut buf) {
            Ok(0) => continue,
            Ok(n) => n,
            Err(TunError::Io(err)) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        };
        stats.packets_in += 1;
        let packet = &buf[..n];
        let Some(parsed) = parse_ip_packet(packet) else {
            stats.unparsed += 1;
            continue;
        };
        if parsed.icmp_echo {
            if let Some(reply) = build_icmp_echo_reply(packet) {
                device.write_packet(&reply)?;
                stats.icmp_replies += 1;
            }
            continue;
        }
        if parsed.transport.is_some() {
            stats.transport_packets += 1;
            debug!(
                "tun flow {} -> {} proto {}",
                parsed.src, parsed.dst, parsed.protocol
            );
        }
    }
    Ok(stats)
}

#[derive(Debug, Default, Clone)]
pub struct GatewayStats {
    pub packets_in: u64,
    pub icmp_replies: u64,
    pub transport_packets: u64,
    pub unparsed: u64,
}
