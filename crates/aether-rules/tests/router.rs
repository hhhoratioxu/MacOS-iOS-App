use aether_config::load_yaml;
use aether_rules::{router_from_document, FlowQuery, Transport};
use std::net::{IpAddr, Ipv4Addr};

fn router(yaml: &str) -> aether_rules::CompiledRouter {
    let (doc, _) = load_yaml(yaml).unwrap();
    router_from_document(&doc).unwrap()
}

const PROFILE: &str = r#"
format: aetherroute
version: 1
outbounds:
  - name: direct
    protocol: direct
  - name: reject
    protocol: reject
  - name: office
    protocol: socks5
    server: 127.0.0.1
    port: 1080
routing:
  otherwise: direct
  rules:
    - name: exact
      matcher:
        domain: api.example.test
      outbound: office
    - name: suffix
      matcher:
        domain-suffix: example.test
      outbound: office
    - name: keyword
      matcher:
        domain-keyword: shop
      outbound: office
    - name: regex
      matcher:
        domain-regex: '^cdn[0-9]+\.example\.net$'
      outbound: office
    - name: lan
      matcher:
        ip-cidr: 10.0.0.0/8
      outbound: direct
    - name: v6
      matcher:
        ip-cidr6: fd00::/8
      outbound: direct
    - name: port
      matcher:
        dst-port: 22
      outbound: reject
    - name: logic
      matcher:
        and:
          - protocol: tcp
          - dst-port:
              from: 8000
              to: 8002
      outbound: office
    - name: agent
      matcher:
        user-agent: aether-test
      outbound: reject
    - name: otherwise
      matcher: final
      outbound: direct
"#;

#[test]
fn domain_rules_and_explanation() {
    let router = router(PROFILE);
    let decision = router.decide(&FlowQuery {
        host: Some("API.example.test".into()),
        transport: Some(Transport::Tcp),
        dst_port: Some(443),
        ..FlowQuery::default()
    });
    assert_eq!(decision.outbound, "office");
    assert_eq!(decision.matched_rule, "exact");
    assert!(decision.trace.iter().any(|step| step.matched));
}

#[test]
fn suffix_does_not_match_sibling_label() {
    let router = router(PROFILE);
    let decision = router.decide(&FlowQuery {
        host: Some("notexample.test".into()),
        ..FlowQuery::default()
    });
    assert_eq!(decision.outbound, "direct");
}

#[test]
fn cidr_port_and_logic() {
    let router = router(PROFILE);
    let lan = router.decide(&FlowQuery {
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        host: Some("lan.local".into()),
        ..FlowQuery::default()
    });
    assert_eq!(lan.matched_rule, "lan");

    let ssh = router.decide(&FlowQuery {
        dst_port: Some(22),
        host: Some("shell.example.org".into()),
        ..FlowQuery::default()
    });
    assert_eq!(ssh.outbound, "reject");

    let logic = router.decide(&FlowQuery {
        host: Some("svc.internal".into()),
        dst_port: Some(8001),
        transport: Some(Transport::Tcp),
        ..FlowQuery::default()
    });
    assert_eq!(logic.matched_rule, "logic");
}

#[test]
fn platform_limited_rules_do_not_invent_a_match() {
    let yaml = r#"
format: aetherroute
version: 1
outbounds:
  - name: direct
    protocol: direct
  - name: office
    protocol: direct
routing:
  otherwise: direct
  rules:
    - name: wifi
      matcher:
        ssid: Cafe
      outbound: office
    - name: geo
      matcher:
        geoip: US
      outbound: office
"#;
    let router = router(yaml);
    let decision = router.decide(&FlowQuery {
        host: Some("example.test".into()),
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        ..FlowQuery::default()
    });
    assert_eq!(decision.outbound, "direct");
    assert!(decision.trace.iter().any(|step| !step.available));
}

#[test]
fn user_agent_matches_only_when_present() {
    let router = router(PROFILE);
    let hit = router.decide(&FlowQuery {
        host: Some("plain.test".into()),
        user_agent: Some("Aether-Test/1".into()),
        ..FlowQuery::default()
    });
    assert_eq!(hit.matched_rule, "agent");

    let miss = router.decide(&FlowQuery {
        host: Some("plain.test".into()),
        ..FlowQuery::default()
    });
    assert_ne!(miss.matched_rule, "agent");
}
