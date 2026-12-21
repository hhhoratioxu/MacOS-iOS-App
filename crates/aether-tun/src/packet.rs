use crate::checksum::{ipv4_header_checksum, transport_checksum};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub version: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub transport: Option<TransportHeader>,
    pub icmp_echo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportHeader {
    pub src_port: u16,
    pub dst_port: u16,
}

pub type IpPacket = ParsedPacket;

pub fn parse_ip_packet(buf: &[u8]) -> Option<ParsedPacket> {
    let version = buf.first().map(|b| b >> 4)?;
    match version {
        4 => parse_ipv4(buf),
        6 => parse_ipv6(buf),
        _ => None,
    }
}

fn parse_ipv4(buf: &[u8]) -> Option<ParsedPacket> {
    if buf.len() < 20 {
        return None;
    }
    let ihl = (buf[0] & 0x0f) as usize * 4;
    if buf.len() < ihl {
        return None;
    }
    let protocol = buf[9];
    let src = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
    let payload = &buf[ihl..];
    let (transport, icmp_echo) = match protocol {
        6 | 17 if payload.len() >= 4 => (
            Some(TransportHeader {
                src_port: u16::from_be_bytes([payload[0], payload[1]]),
                dst_port: u16::from_be_bytes([payload[2], payload[3]]),
            }),
            false,
        ),
        1 if !payload.is_empty() => (None, payload[0] == 8),
        _ => (None, false),
    };
    Some(ParsedPacket {
        version: 4,
        src,
        dst,
        protocol,
        transport,
        icmp_echo,
    })
}

fn parse_ipv6(buf: &[u8]) -> Option<ParsedPacket> {
    if buf.len() < 40 {
        return None;
    }
    let protocol = buf[6];
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&buf[8..24]);
    dst.copy_from_slice(&buf[24..40]);
    let payload = &buf[40..];
    let transport = if (protocol == 6 || protocol == 17) && payload.len() >= 4 {
        Some(TransportHeader {
            src_port: u16::from_be_bytes([payload[0], payload[1]]),
            dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        })
    } else {
        None
    };
    Some(ParsedPacket {
        version: 6,
        src: IpAddr::from(src),
        dst: IpAddr::from(dst),
        protocol,
        transport,
        icmp_echo: protocol == 58 && payload.first() == Some(&128),
    })
}

/// Build an IPv4 ICMP echo reply for a request that arrived on the TUN.
pub fn build_icmp_echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_ipv4(request)?;
    if !parsed.icmp_echo {
        return None;
    }
    let ihl = (request[0] & 0x0f) as usize * 4;
    let mut reply = request.to_vec();
    reply[12..16].copy_from_slice(&request[16..20]);
    reply[16..20].copy_from_slice(&request[12..16]);
    reply[10] = 0;
    reply[11] = 0;
    let ip_sum = ipv4_header_checksum(&reply[..ihl]);
    reply[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    reply[ihl] = 0; // echo reply
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let icmp_sum = checksum_icmp(&reply[ihl..]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_sum.to_be_bytes());
    let _ = transport_checksum;
    Some(reply)
}

fn checksum_icmp(data: &[u8]) -> u16 {
    crate::checksum::ipv4_header_checksum(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_tcp_ports() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        let parsed = parse_ip_packet(&pkt).unwrap();
        assert_eq!(parsed.dst, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.transport.unwrap().dst_port, 443);
    }
}
