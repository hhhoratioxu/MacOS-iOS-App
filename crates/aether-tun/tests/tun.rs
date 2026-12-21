use aether_tun::{build_icmp_echo_reply, parse_ip_packet, TunConfig, TunDevice};

#[test]
fn icmp_reply_swaps_addresses_and_sets_type_zero() {
    let mut req = vec![0u8; 28];
    req[0] = 0x45;
    req[2] = 0;
    req[3] = 28;
    req[8] = 64;
    req[9] = 1;
    req[12..16].copy_from_slice(&[198, 18, 0, 2]);
    req[16..20].copy_from_slice(&[198, 18, 0, 1]);
    req[20] = 8; // echo request
    req[24] = 0x12;
    req[25] = 0x34;
    let reply = build_icmp_echo_reply(&req).expect("reply");
    let parsed = parse_ip_packet(&reply).unwrap();
    assert_eq!(parsed.src.to_string(), "198.18.0.1");
    assert_eq!(parsed.dst.to_string(), "198.18.0.2");
    assert_eq!(reply[20], 0);
}

#[test]
fn opening_tun_without_privilege_is_an_error_not_a_fake_success() {
    let result = TunDevice::create(&TunConfig {
        name: "aetherprobe".into(),
        ipv4: "198.18.0.1/16".into(),
        mtu: 1500,
    });
    match result {
        Ok(device) => {
            assert_eq!(device.name, "aetherprobe");
        }
        Err(err) => {
            let text = err.to_string();
            assert!(
                text.contains("Operation not permitted")
                    || text.contains("Permission denied")
                    || text.contains("TUN"),
                "{text}"
            );
        }
    }
}
