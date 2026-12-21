use aether_config::{import_text, load_yaml, ImportSource, Matcher};

const SAMPLE: &str = r#"
format: aetherroute
version: 1
profile:
  name: lab
  mode: professional
listeners:
  - name: local-http
    protocol: http
    bind: 127.0.0.1
    port: 18080
outbounds:
  - name: direct
    protocol: direct
  - name: reject
    protocol: reject
routing:
  otherwise: direct
  rules:
    - name: block-ads
      matcher:
        domain-suffix: ads.test
      outbound: reject
    - matcher: final
      outbound: direct
"#;

#[test]
fn native_profile_validates() {
    let (doc, report) = load_yaml(SAMPLE).expect("sample profile");
    assert_eq!(doc.profile.name, "lab");
    assert!(!report.has_errors());
}

#[test]
fn rejects_unknown_outbound() {
    let bad = SAMPLE.replace("outbound: reject", "outbound: missing");
    let err = load_yaml(&bad).unwrap_err();
    let text = format!("{err:?}");
    assert!(text.contains("missing") || text.contains("Invalid"));
}

#[test]
fn rejects_foreign_format_marker() {
    let bad = SAMPLE.replace("format: aetherroute", "format: clash");
    assert!(load_yaml(&bad).is_err());
}

#[test]
fn surge_import_reports_unsupported_nodes() {
    let text = r#"
[General]
dns-server = 1.1.1.1
[Proxy]
Office = socks5, 127.0.0.1, 1080
Edge = vmess, example.com, 443
[Rule]
DOMAIN-SUFFIX,example.com,Office
DOMAIN,blocked.test,REJECT
FINAL,DIRECT
"#;
    let outcome = import_text(ImportSource::Surge, text).unwrap();
    assert!(outcome
        .document
        .outbounds
        .iter()
        .any(|o| o.name == "Office"));
    assert!(outcome
        .report
        .unconverted
        .iter()
        .any(|n| n.detail.contains("vmess")));
    assert!(outcome
        .report
        .unconverted
        .iter()
        .any(|n| n.detail.contains("dns-server")));
    assert_eq!(outcome.document.routing.otherwise, "direct");
    assert!(outcome
        .document
        .routing
        .rules
        .iter()
        .any(|rule| matches!(rule.matcher, Matcher::DomainSuffix(_))));
}

#[test]
fn clash_import_reports_proxy_groups() {
    let text = r#"
port: 7890
socks-port: 7891
proxies:
  - name: office
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: edge
    type: trojan
    server: example.com
    port: 443
    password: secret
proxy-groups:
  - name: auto
    type: url-test
    proxies: [office]
rules:
  - DOMAIN-SUFFIX,example.com,office
  - MATCH,DIRECT
"#;
    let outcome = import_text(ImportSource::Clash, text).unwrap();
    assert!(outcome.document.listeners.iter().any(|l| l.port == 7890));
    assert!(outcome
        .report
        .unconverted
        .iter()
        .any(|n| n.path.contains("proxy-groups") || n.detail.contains("trojan")));
}

#[test]
fn quantumult_and_singbox_and_loon_import() {
    let qx = r#"
[server_local]
socks5=127.0.0.1:1080, tag=office
[filter_local]
host-suffix, example.com, office
final, direct
"#;
    let qx_out = import_text(ImportSource::QuantumultX, qx).unwrap();
    assert!(qx_out.document.outbounds.iter().any(|o| o.name == "office"));

    let sing = r#"
{
  "inbounds": [{"type":"http","tag":"http-in","listen":"127.0.0.1","listen_port":18080}],
  "outbounds": [
    {"type":"socks","tag":"office","server":"127.0.0.1","server_port":1080},
    {"type":"direct","tag":"direct"},
    {"type":"shadowsocks","tag":"ss","server":"example.com","server_port":8388}
  ],
  "route": {
    "rules": [{"domain_suffix":["example.com"],"outbound":"office"}],
    "final": "direct"
  },
  "dns": {"servers":[{"address":"1.1.1.1"}]}
}
"#;
    let sing_out = import_text(ImportSource::SingBox, sing).unwrap();
    assert!(sing_out
        .report
        .unconverted
        .iter()
        .any(|n| n.detail.contains("shadowsocks") || n.path == "dns"));

    let loon = "[Proxy]\nOffice = http, 127.0.0.1, 8080\n[Rule]\nFINAL,DIRECT\n[Rewrite]\n^http://a http://b\n";
    let loon_out = import_text(ImportSource::Loon, loon).unwrap();
    assert!(loon_out.report.unconverted.iter().any(|n| n
        .detail
        .to_lowercase()
        .contains("rewrite")
        || n.path.contains("rewrite")));
}
