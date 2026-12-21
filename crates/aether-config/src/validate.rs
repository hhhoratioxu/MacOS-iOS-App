use crate::document::*;
use crate::error::{Issue, Severity};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ValidationReport {
    pub issues: Vec<Issue>,
}

impl ValidationReport {
    pub fn has_errors(&self) -> bool {
        self.issues.iter().any(|i| i.severity == Severity::Error)
    }

    pub fn errors(&self) -> impl Iterator<Item = &Issue> {
        self.issues.iter().filter(|i| i.severity == Severity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Issue> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
    }
}

pub fn validate(document: &Document) -> ValidationReport {
    let mut issues = Vec::new();

    if document.format != FORMAT_NAME {
        issues.push(Issue::error(
            "format",
            format!(
                "expected format '{FORMAT_NAME}', found '{}'",
                document.format
            ),
        ));
    }
    if document.version != FORMAT_VERSION {
        issues.push(Issue::error(
            "version",
            format!(
                "unsupported version {}; this build reads version {FORMAT_VERSION}",
                document.version
            ),
        ));
    }
    if document.profile.name.trim().is_empty() {
        issues.push(Issue::error(
            "profile.name",
            "profile name must not be empty",
        ));
    }

    if document.capture.tun.enabled {
        if document.capture.tun.interface.trim().is_empty() {
            issues.push(Issue::error(
                "capture.tun.interface",
                "TUN interface name is required",
            ));
        }
        if let Err(err) = document.capture.tun.ipv4.parse::<IpNet>() {
            issues.push(Issue::error(
                "capture.tun.ipv4",
                format!("invalid TUN IPv4 CIDR: {err}"),
            ));
        } else if let Ok(IpNet::V6(_)) = document.capture.tun.ipv4.parse::<IpNet>() {
            issues.push(Issue::error(
                "capture.tun.ipv4",
                "capture.tun.ipv4 must be an IPv4 network",
            ));
        }
        if document.capture.tun.mtu < 576 || document.capture.tun.mtu > 9000 {
            issues.push(Issue::error(
                "capture.tun.mtu",
                "TUN MTU must be between 576 and 9000",
            ));
        }
    }

    let mut listener_names = HashSet::new();
    let mut binds = HashSet::new();
    for (idx, listener) in document.listeners.iter().enumerate() {
        let path = format!("listeners[{idx}]");
        if listener.name.trim().is_empty() {
            issues.push(Issue::error(
                format!("{path}.name"),
                "listener name is required",
            ));
        } else if !listener_names.insert(listener.name.clone()) {
            issues.push(Issue::error(
                format!("{path}.name"),
                format!("duplicate listener name '{}'", listener.name),
            ));
        }
        if listener.port == 0 {
            issues.push(Issue::error(
                format!("{path}.port"),
                "port 0 is not allowed in a saved profile",
            ));
        }
        if listener.bind.parse::<IpAddr>().is_err() && listener.bind != "localhost" {
            issues.push(Issue::error(
                format!("{path}.bind"),
                "bind must be an IP address or 'localhost'",
            ));
        }
        let key = format!(
            "{}:{}:{:?}",
            listener.bind, listener.port, listener.protocol
        );
        if !binds.insert(key) {
            issues.push(Issue::error(
                format!("{path}"),
                "duplicate listener bind, port, and protocol",
            ));
        }
        if let Some(auth) = &listener.auth {
            if auth.username.is_empty() || auth.password.is_empty() {
                issues.push(Issue::error(
                    format!("{path}.auth"),
                    "listener auth requires both username and password",
                ));
            }
        }
    }

    if document.outbounds.is_empty() {
        issues.push(Issue::error(
            "outbounds",
            "at least one outbound is required",
        ));
    }

    let mut outbound_names = BTreeSet::new();
    for (idx, outbound) in document.outbounds.iter().enumerate() {
        let path = format!("outbounds[{idx}]");
        if outbound.name.trim().is_empty() {
            issues.push(Issue::error(
                format!("{path}.name"),
                "outbound name is required",
            ));
        } else if !outbound_names.insert(outbound.name.clone()) {
            issues.push(Issue::error(
                format!("{path}.name"),
                format!("duplicate outbound name '{}'", outbound.name),
            ));
        }
        match outbound.kind() {
            OutboundKind::Direct | OutboundKind::Reject => {}
            OutboundKind::Http { server, port, auth }
            | OutboundKind::Socks5 { server, port, auth } => {
                if server.trim().is_empty() {
                    issues.push(Issue::error(format!("{path}.server"), "server is required"));
                }
                if port == 0 {
                    issues.push(Issue::error(format!("{path}.port"), "port must be 1-65535"));
                }
                if let Some(auth) = auth {
                    if auth.username.is_empty() || auth.password.is_empty() {
                        issues.push(Issue::error(
                            format!("{path}.auth"),
                            "outbound auth requires both username and password",
                        ));
                    }
                }
            }
        }
    }

    if !outbound_names.contains(&document.routing.otherwise) {
        issues.push(Issue::error(
            "routing.otherwise",
            format!(
                "otherwise outbound '{}' is not defined",
                document.routing.otherwise
            ),
        ));
    }

    let mut seen_rules = HashSet::new();
    for (idx, rule) in document.routing.rules.iter().enumerate() {
        let path = format!("routing.rules[{idx}]");
        validate_rule(
            rule,
            &path,
            &outbound_names,
            &document.rule_sets,
            &mut issues,
        );
        let fingerprint = format!("{:?}|{}", rule.matcher, rule.outbound);
        if !seen_rules.insert(fingerprint) {
            issues.push(Issue::warning(
                path,
                "duplicate rule with the same matcher and outbound",
            ));
        }
    }

    for (set_name, rules) in &document.rule_sets {
        if set_name.trim().is_empty() {
            issues.push(Issue::error("rule_sets", "rule set name must not be empty"));
        }
        for (idx, rule) in rules.iter().enumerate() {
            let path = format!("rule_sets.{set_name}[{idx}]");
            validate_rule(
                rule,
                &path,
                &outbound_names,
                &document.rule_sets,
                &mut issues,
            );
        }
    }

    mark_platform_limits(document, &mut issues);
    ValidationReport { issues }
}

fn validate_rule(
    rule: &Rule,
    path: &str,
    outbounds: &BTreeSet<String>,
    sets: &std::collections::BTreeMap<String, Vec<Rule>>,
    issues: &mut Vec<Issue>,
) {
    if !outbounds.contains(&rule.outbound) {
        issues.push(Issue::error(
            format!("{path}.outbound"),
            format!("outbound '{}' is not defined", rule.outbound),
        ));
    }
    validate_matcher(&rule.matcher, &format!("{path}.matcher"), sets, issues);
}

fn validate_matcher(
    matcher: &Matcher,
    path: &str,
    sets: &std::collections::BTreeMap<String, Vec<Rule>>,
    issues: &mut Vec<Issue>,
) {
    match matcher {
        Matcher::Domain(value)
        | Matcher::DomainSuffix(value)
        | Matcher::DomainKeyword(value)
        | Matcher::ProcessName(value)
        | Matcher::ProcessPath(value)
        | Matcher::UserAgent(value)
        | Matcher::NetworkType(value)
        | Matcher::Ssid(value)
        | Matcher::Geoip(value)
        | Matcher::Geosite(value) => {
            if value.trim().is_empty() {
                issues.push(Issue::error(path, "matcher value must not be empty"));
            }
        }
        Matcher::DomainRegex(pattern) | Matcher::UrlRegex(pattern) => {
            if let Err(err) = Regex::new(pattern) {
                issues.push(Issue::error(
                    path,
                    format!("invalid regular expression: {err}"),
                ));
            }
        }
        Matcher::IpCidr(value) => match value.parse::<IpNet>() {
            Ok(IpNet::V4(_)) => {}
            Ok(IpNet::V6(_)) => issues.push(Issue::error(path, "ip-cidr requires an IPv4 network")),
            Err(err) => issues.push(Issue::error(path, format!("invalid IPv4 CIDR: {err}"))),
        },
        Matcher::IpCidr6(value) => match value.parse::<IpNet>() {
            Ok(IpNet::V6(_)) => {}
            Ok(IpNet::V4(_)) => {
                issues.push(Issue::error(path, "ip-cidr6 requires an IPv6 network"))
            }
            Err(err) => issues.push(Issue::error(path, format!("invalid IPv6 CIDR: {err}"))),
        },
        Matcher::SrcIp(value) => {
            if IpAddr::from_str(value).is_err() && value.parse::<IpNet>().is_err() {
                issues.push(Issue::error(path, "src-ip must be an IP address or CIDR"));
            }
        }
        Matcher::Asn(asn) => {
            if *asn == 0 {
                issues.push(Issue::error(path, "ASN 0 is not valid"));
            }
        }
        Matcher::DstPort(PortMatch::Single(port)) => {
            if *port == 0 {
                issues.push(Issue::error(path, "destination port 0 is invalid"));
            }
        }
        Matcher::DstPort(PortMatch::Range { from, to }) => {
            if *from == 0 || *to == 0 || from > to {
                issues.push(Issue::error(path, "destination port range is invalid"));
            }
        }
        Matcher::DstPort(PortMatch::List(ports)) => {
            if ports.is_empty() || ports.iter().any(|p| *p == 0) {
                issues.push(Issue::error(path, "destination port list is invalid"));
            }
        }
        Matcher::Protocol(value) => {
            let lowered = value.to_ascii_lowercase();
            if lowered != "tcp" && lowered != "udp" {
                issues.push(Issue::error(path, "protocol must be tcp or udp"));
            }
        }
        Matcher::RuleSet(name) => {
            if !sets.contains_key(name) {
                issues.push(Issue::error(
                    path,
                    format!("rule set '{name}' is not defined"),
                ));
            }
        }
        Matcher::And(items) | Matcher::Or(items) => {
            if items.is_empty() {
                issues.push(Issue::error(
                    path,
                    "logical matcher needs at least one child",
                ));
            }
            for (idx, child) in items.iter().enumerate() {
                validate_matcher(child, &format!("{path}[{idx}]"), sets, issues);
            }
        }
        Matcher::Not(child) => validate_matcher(child, &format!("{path}.not"), sets, issues),
        Matcher::Final => {}
    }
}

fn mark_platform_limits(document: &Document, issues: &mut Vec<Issue>) {
    let mut walk = |matcher: &Matcher, path: &str| {
        visit_limited(matcher, path, issues);
    };
    for (idx, rule) in document.routing.rules.iter().enumerate() {
        walk(&rule.matcher, &format!("routing.rules[{idx}].matcher"));
    }
}

fn visit_limited(matcher: &Matcher, path: &str, issues: &mut Vec<Issue>) {
    match matcher {
        Matcher::ProcessName(_) | Matcher::ProcessPath(_) => issues.push(Issue::warning(
            path,
            "process rules are platform-limited: available on Linux with local socket lookup and on macOS outside the sandbox; unavailable on iOS, iPadOS, and tvOS",
        )),
        Matcher::Ssid(_) | Matcher::NetworkType(_) => issues.push(Issue::warning(
            path,
            "SSID and network-type rules are platform-limited: they match only when the host supplies that context; iOS and tvOS do not expose SSID to a packet tunnel without extra entitlements, and this build does not invent a match",
        )),
        Matcher::Geoip(_) | Matcher::Geosite(_) | Matcher::Asn(_) => issues.push(Issue::warning(
            path,
            "geoip, geosite, and asn rules require a local dataset file; no commercial database is bundled",
        )),
        Matcher::UserAgent(_) | Matcher::UrlRegex(_) => issues.push(Issue::warning(
            path,
            "user-agent and url-regex apply to HTTP proxy requests; opaque TUN TCP flows do not carry those fields",
        )),
        Matcher::And(items) | Matcher::Or(items) => {
            for (idx, child) in items.iter().enumerate() {
                visit_limited(child, &format!("{path}[{idx}]"), issues);
            }
        }
        Matcher::Not(child) => visit_limited(child, &format!("{path}.not"), issues),
        _ => {}
    }
}
