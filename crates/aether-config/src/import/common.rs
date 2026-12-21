use crate::document::*;
use crate::import::CompatReport;

pub fn blank_document(profile_name: &str) -> Document {
    let mut document = Document::default();
    document.profile.name = profile_name.to_string();
    document
}

pub fn ensure_outbound(document: &mut Document, name: &str) {
    if document.outbounds.iter().any(|o| o.name == name) {
        return;
    }
    let outbound = match name.to_ascii_lowercase().as_str() {
        "direct" | "direct-out" => Outbound::direct(name),
        "reject" | "reject-drop" | "reject-no-drop" => Outbound::reject(name),
        _ => return,
    };
    document.outbounds.push(outbound);
}

pub fn map_policy(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "direct" | "direct-out" => "direct".into(),
        "reject" | "reject-drop" | "reject-no-drop" | "reject-tinygif" => "reject".into(),
        _ => raw.trim().to_string(),
    }
}

pub fn parse_rule_line(line: &str, report: &mut CompatReport, path: &str) -> Option<Rule> {
    let parts: Vec<&str> = split_csv(line);
    if parts.is_empty() {
        return None;
    }
    let kind = parts[0].trim().to_ascii_uppercase();
    match kind.as_str() {
        "FINAL" | "MATCH" => {
            let policy = parts.get(1).copied().unwrap_or("direct");
            report.converted(path, "FINAL/MATCH -> routing rule final");
            Some(Rule {
                name: Some("imported-final".into()),
                matcher: Matcher::Final,
                outbound: map_policy(policy),
            })
        }
        "DOMAIN" | "HOST" => binary_rule(parts, path, report, |v| Matcher::Domain(v)),
        "DOMAIN-SUFFIX" | "HOST-SUFFIX" => {
            binary_rule(parts, path, report, |v| Matcher::DomainSuffix(v))
        }
        "DOMAIN-KEYWORD" | "HOST-KEYWORD" => {
            binary_rule(parts, path, report, |v| Matcher::DomainKeyword(v))
        }
        "DOMAIN-REGEX" | "HOST-REGEX" | "URL-REGEX" if kind != "URL-REGEX" => {
            binary_rule(parts, path, report, |v| Matcher::DomainRegex(v))
        }
        "URL-REGEX" => binary_rule(parts, path, report, |v| Matcher::UrlRegex(v)),
        "IP-CIDR" | "IP-CIDR6" => {
            let value = parts.get(1).copied().unwrap_or("").to_string();
            let policy = parts.get(2).copied().unwrap_or("direct");
            let matcher = if value.contains(':') || kind == "IP-CIDR6" {
                Matcher::IpCidr6(value)
            } else {
                Matcher::IpCidr(value)
            };
            report.converted(path, format!("{kind} converted"));
            Some(Rule {
                name: None,
                matcher,
                outbound: map_policy(policy),
            })
        }
        "SRC-IP" | "SOURCE-IP-CIDR" => binary_rule(parts, path, report, |v| Matcher::SrcIp(v)),
        "DEST-PORT" | "DST-PORT" | "PORT" => {
            let value = parts.get(1).copied().unwrap_or("");
            let policy = parts.get(2).copied().unwrap_or("direct");
            match parse_port(value) {
                Some(port) => {
                    report.converted(path, format!("{kind} converted"));
                    Some(Rule {
                        name: None,
                        matcher: Matcher::DstPort(port),
                        outbound: map_policy(policy),
                    })
                }
                None => {
                    report.unconverted(path, format!("could not parse destination port '{value}'"));
                    None
                }
            }
        }
        "PROTOCOL" => binary_rule(parts, path, report, |v| {
            Matcher::Protocol(v.to_ascii_lowercase())
        }),
        "USER-AGENT" => binary_rule(parts, path, report, |v| Matcher::UserAgent(v)),
        "PROCESS-NAME" => {
            report.warn(path, "process-name is platform-limited and was preserved");
            binary_rule(parts, path, report, |v| Matcher::ProcessName(v))
        }
        "PROCESS-PATH" => {
            report.warn(path, "process-path is platform-limited and was preserved");
            binary_rule(parts, path, report, |v| Matcher::ProcessPath(v))
        }
        "GEOIP" => {
            report.warn(path, "geoip requires a local dataset; rule preserved");
            binary_rule(parts, path, report, |v| {
                Matcher::Geoip(v.to_ascii_uppercase())
            })
        }
        "GEOSITE" => {
            report.warn(path, "geosite requires a local dataset; rule preserved");
            binary_rule(parts, path, report, |v| Matcher::Geosite(v.to_string()))
        }
        "ASN" | "IP-ASN" => {
            let value = parts.get(1).copied().unwrap_or("");
            let policy = parts.get(2).copied().unwrap_or("direct");
            match value
                .trim_start_matches("AS")
                .trim_start_matches("as")
                .parse::<u32>()
            {
                Ok(asn) => {
                    report.converted(
                        path,
                        "ASN converted; local dataset still required at match time",
                    );
                    report.warn(path, "asn requires a local dataset");
                    Some(Rule {
                        name: None,
                        matcher: Matcher::Asn(asn),
                        outbound: map_policy(policy),
                    })
                }
                Err(_) => {
                    report.unconverted(path, format!("invalid ASN '{value}'"));
                    None
                }
            }
        }
        "RULE-SET" => binary_rule(parts, path, report, |v| Matcher::RuleSet(v)),
        "AND" | "OR" | "NOT" | "LOGICAL" => {
            report.unconverted(
                path,
                format!("{kind} logical rules are not rewritten from this source line; recreate them in the native matcher"),
            );
            None
        }
        "SSID" | "NETWORK" => {
            report.warn(path, "SSID/network rules are platform-limited and were preserved when a value was present");
            if kind == "SSID" {
                binary_rule(parts, path, report, |v| Matcher::Ssid(v))
            } else {
                report.unconverted(
                    path,
                    "NETWORK rule syntax differs by client and was not converted",
                );
                None
            }
        }
        other => {
            report.unconverted(
                path,
                format!("rule type '{other}' is not converted in Phase 1"),
            );
            None
        }
    }
}

fn binary_rule(
    parts: Vec<&str>,
    path: &str,
    report: &mut CompatReport,
    make: impl FnOnce(String) -> Matcher,
) -> Option<Rule> {
    let value = parts
        .get(1)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let policy = parts.get(2).copied().unwrap_or("direct");
    if value.is_empty() {
        report.unconverted(path, "rule is missing a match value");
        return None;
    }
    report.converted(path, format!("{} converted", parts[0].trim()));
    Some(Rule {
        name: None,
        matcher: make(value),
        outbound: map_policy(policy),
    })
}

fn parse_port(value: &str) -> Option<PortMatch> {
    let value = value.trim();
    if let Some((a, b)) = value.split_once('-') {
        let from = a.parse().ok()?;
        let to = b.parse().ok()?;
        return Some(PortMatch::Range { from, to });
    }
    value.parse().ok().map(PortMatch::Single)
}

pub fn split_csv(line: &str) -> Vec<&str> {
    line.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_proxy_assignment(
    name: &str,
    spec: &str,
    report: &mut CompatReport,
    path: &str,
) -> Option<Outbound> {
    let parts = split_csv(spec);
    if parts.is_empty() {
        report.unconverted(path, "empty proxy definition");
        return None;
    }
    let kind = parts[0].to_ascii_lowercase();
    match kind.as_str() {
        "direct" => {
            report.converted(path, format!("proxy '{name}' -> direct"));
            Some(Outbound::direct(name))
        }
        "reject" => {
            report.converted(path, format!("proxy '{name}' -> reject"));
            Some(Outbound::reject(name))
        }
        "http" | "https" => {
            if kind == "https" {
                report.warn(path, "https proxy transport is imported as HTTP CONNECT; TLS-to-proxy is not a Phase 1 outbound");
            }
            proxy_endpoint(name, &parts, false, report, path)
        }
        "socks5" | "socks5-tls" => {
            if kind == "socks5-tls" {
                report.unconverted(path, "socks5-tls is not a Phase 1 outbound");
                return None;
            }
            proxy_endpoint(name, &parts, true, report, path)
        }
        other => {
            report.unconverted(
                path,
                format!("proxy '{name}' uses protocol '{other}', which Phase 1 cannot run; the node was omitted"),
            );
            None
        }
    }
}

fn proxy_endpoint(
    name: &str,
    parts: &[&str],
    socks: bool,
    report: &mut CompatReport,
    path: &str,
) -> Option<Outbound> {
    let server = parts.get(1)?.to_string();
    let port: u16 = parts.get(2)?.parse().ok()?;
    let mut auth = None;
    if parts.len() >= 5 {
        auth = Some(Auth {
            username: parts[3].to_string(),
            password: parts[4].to_string(),
        });
    } else if parts.len() == 4 {
        report.warn(
            path,
            "proxy line has an extra field that was not treated as a password",
        );
    }
    for extra in parts.iter().skip(5) {
        if extra.contains('=') {
            report.unconverted(
                format!("{path}.{extra}"),
                "proxy parameter is not part of the Phase 1 HTTP/SOCKS5 outbound",
            );
        }
    }
    report.converted(
        path,
        format!(
            "proxy '{name}' -> {} outbound",
            if socks { "socks5" } else { "http" }
        ),
    );
    let protocol = if socks {
        OutboundProtocol::Socks5
    } else {
        OutboundProtocol::Http
    };
    Some(Outbound::proxy(name, protocol, server, port, auth))
}

pub fn apply_final_rule(document: &mut Document) {
    if let Some(idx) = document
        .routing
        .rules
        .iter()
        .position(|rule| matches!(rule.matcher, Matcher::Final))
    {
        let rule = document.routing.rules.remove(idx);
        document.routing.otherwise = rule.outbound.clone();
        document.routing.rules.push(rule);
    }
}

pub fn supported_listener_note(report: &mut CompatReport) {
    report.warn(
        "listeners",
        "imported profiles receive local HTTP 18080 and SOCKS5 11080 listeners; source listen ports are reported separately when present",
    );
}
