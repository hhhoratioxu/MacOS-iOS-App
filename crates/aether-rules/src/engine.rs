use crate::dataset::Datasets;
use crate::query::{FlowQuery, PlatformContext};
use crate::RuleError;
use aether_config::{Document, Matcher, PortMatch, Rule};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone)]
pub struct CompiledRouter {
    rules: Vec<CompiledRule>,
    sets: HashMap<String, Vec<CompiledRule>>,
    otherwise: String,
    datasets: Datasets,
    platform: PlatformContext,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    matcher: CompiledMatcher,
    outbound: String,
}

#[derive(Debug, Clone)]
enum CompiledMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    IpCidr(IpNet),
    IpCidr6(IpNet),
    Geoip(String),
    Geosite(String),
    Asn(u32),
    ProcessName(String),
    ProcessPath(String),
    UserAgent(String),
    UrlRegex(Regex),
    SrcIp(SrcSpec),
    DstPort(PortMatch),
    Protocol(String),
    NetworkType(String),
    Ssid(String),
    RuleSet(String),
    And(Vec<CompiledMatcher>),
    Or(Vec<CompiledMatcher>),
    Not(Box<CompiledMatcher>),
    Final,
}

#[derive(Debug, Clone)]
enum SrcSpec {
    Addr(IpAddr),
    Net(IpNet),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceStep {
    pub rule: String,
    pub matcher: String,
    pub matched: bool,
    pub available: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub outbound: String,
    pub matched_rule: String,
    pub explanation: String,
    pub trace: Vec<TraceStep>,
}

#[derive(Debug, Clone)]
pub enum MatchOutcome {
    Hit,
    Miss(String),
    Unavailable(String),
}

pub fn compile(document: &Document, datasets: Datasets) -> Result<CompiledRouter, RuleError> {
    let mut sets = HashMap::new();
    for (name, rules) in &document.rule_sets {
        sets.insert(name.clone(), compile_rules(rules)?);
    }
    Ok(CompiledRouter {
        rules: compile_rules(&document.routing.rules)?,
        sets,
        otherwise: document.routing.otherwise.clone(),
        datasets,
        platform: PlatformContext::current(),
    })
}

fn compile_rules(rules: &[Rule]) -> Result<Vec<CompiledRule>, RuleError> {
    rules
        .iter()
        .enumerate()
        .map(|(idx, rule)| {
            Ok(CompiledRule {
                name: rule
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("rule-{}", idx + 1)),
                matcher: compile_matcher(&rule.matcher)?,
                outbound: rule.outbound.clone(),
            })
        })
        .collect()
}

fn compile_matcher(matcher: &Matcher) -> Result<CompiledMatcher, RuleError> {
    Ok(match matcher {
        Matcher::Domain(v) => CompiledMatcher::Domain(normalize_host(v)),
        Matcher::DomainSuffix(v) => CompiledMatcher::DomainSuffix(normalize_host(v)),
        Matcher::DomainKeyword(v) => CompiledMatcher::DomainKeyword(v.to_ascii_lowercase()),
        Matcher::DomainRegex(v) => CompiledMatcher::DomainRegex(
            Regex::new(v).map_err(|err| RuleError::Compile(err.to_string()))?,
        ),
        Matcher::IpCidr(v) => CompiledMatcher::IpCidr(
            IpNet::from_str(v).map_err(|err| RuleError::Compile(err.to_string()))?,
        ),
        Matcher::IpCidr6(v) => CompiledMatcher::IpCidr6(
            IpNet::from_str(v).map_err(|err| RuleError::Compile(err.to_string()))?,
        ),
        Matcher::Geoip(v) => CompiledMatcher::Geoip(v.to_ascii_uppercase()),
        Matcher::Geosite(v) => CompiledMatcher::Geosite(v.to_ascii_lowercase()),
        Matcher::Asn(v) => CompiledMatcher::Asn(*v),
        Matcher::ProcessName(v) => CompiledMatcher::ProcessName(v.clone()),
        Matcher::ProcessPath(v) => CompiledMatcher::ProcessPath(v.clone()),
        Matcher::UserAgent(v) => CompiledMatcher::UserAgent(v.to_ascii_lowercase()),
        Matcher::UrlRegex(v) => CompiledMatcher::UrlRegex(
            Regex::new(v).map_err(|err| RuleError::Compile(err.to_string()))?,
        ),
        Matcher::SrcIp(v) => {
            if let Ok(addr) = IpAddr::from_str(v) {
                CompiledMatcher::SrcIp(SrcSpec::Addr(addr))
            } else {
                CompiledMatcher::SrcIp(SrcSpec::Net(
                    IpNet::from_str(v).map_err(|err| RuleError::Compile(err.to_string()))?,
                ))
            }
        }
        Matcher::DstPort(v) => CompiledMatcher::DstPort(v.clone()),
        Matcher::Protocol(v) => CompiledMatcher::Protocol(v.to_ascii_lowercase()),
        Matcher::NetworkType(v) => CompiledMatcher::NetworkType(v.to_ascii_lowercase()),
        Matcher::Ssid(v) => CompiledMatcher::Ssid(v.clone()),
        Matcher::RuleSet(v) => CompiledMatcher::RuleSet(v.clone()),
        Matcher::And(items) => CompiledMatcher::And(
            items
                .iter()
                .map(compile_matcher)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Matcher::Or(items) => CompiledMatcher::Or(
            items
                .iter()
                .map(compile_matcher)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Matcher::Not(item) => CompiledMatcher::Not(Box::new(compile_matcher(item)?)),
        Matcher::Final => CompiledMatcher::Final,
    })
}

impl CompiledRouter {
    pub fn decide(&self, query: &FlowQuery) -> Decision {
        let mut trace = Vec::new();
        for rule in &self.rules {
            let outcome = self.eval(&rule.matcher, query);
            let (matched, available, reason) = match &outcome {
                MatchOutcome::Hit => (true, true, format!("{} matched", rule.name)),
                MatchOutcome::Miss(reason) => (false, true, reason.clone()),
                MatchOutcome::Unavailable(reason) => (false, false, reason.clone()),
            };
            trace.push(TraceStep {
                rule: rule.name.clone(),
                matcher: matcher_label(&rule.matcher),
                matched,
                available,
                reason,
            });
            if matched {
                return Decision {
                    outbound: rule.outbound.clone(),
                    matched_rule: rule.name.clone(),
                    explanation: format!("matched {} -> outbound {}", rule.name, rule.outbound),
                    trace,
                };
            }
        }
        Decision {
            outbound: self.otherwise.clone(),
            matched_rule: "otherwise".into(),
            explanation: format!("no rule matched; otherwise outbound {}", self.otherwise),
            trace,
        }
    }

    fn eval(&self, matcher: &CompiledMatcher, query: &FlowQuery) -> MatchOutcome {
        match matcher {
            CompiledMatcher::Final => MatchOutcome::Hit,
            CompiledMatcher::Domain(expected) => match host_of(query) {
                Some(host) if host == *expected => MatchOutcome::Hit,
                Some(host) => MatchOutcome::Miss(format!("host {host} is not {expected}")),
                None => MatchOutcome::Unavailable("domain rule needs a hostname".into()),
            },
            CompiledMatcher::DomainSuffix(suffix) => match host_of(query) {
                Some(host) if host == *suffix || host.ends_with(&format!(".{suffix}")) => {
                    MatchOutcome::Hit
                }
                Some(host) => MatchOutcome::Miss(format!("host {host} is not under {suffix}")),
                None => MatchOutcome::Unavailable("domain-suffix rule needs a hostname".into()),
            },
            CompiledMatcher::DomainKeyword(keyword) => match host_of(query) {
                Some(host) if host.contains(keyword) => MatchOutcome::Hit,
                Some(host) => MatchOutcome::Miss(format!("host {host} does not contain {keyword}")),
                None => MatchOutcome::Unavailable("domain-keyword rule needs a hostname".into()),
            },
            CompiledMatcher::DomainRegex(regex) => match host_of(query) {
                Some(host) if regex.is_match(&host) => MatchOutcome::Hit,
                Some(host) => MatchOutcome::Miss(format!("host {host} does not match regex")),
                None => MatchOutcome::Unavailable("domain-regex rule needs a hostname".into()),
            },
            CompiledMatcher::IpCidr(net) => match query.dst_ip {
                Some(IpAddr::V4(ip)) if net.contains(&IpAddr::V4(ip)) => MatchOutcome::Hit,
                Some(ip) => MatchOutcome::Miss(format!("destination {ip} is outside {net}")),
                None => MatchOutcome::Unavailable("ip-cidr needs a destination IP".into()),
            },
            CompiledMatcher::IpCidr6(net) => match query.dst_ip {
                Some(IpAddr::V6(ip)) if net.contains(&IpAddr::V6(ip)) => MatchOutcome::Hit,
                Some(ip) => MatchOutcome::Miss(format!("destination {ip} is outside {net}")),
                None => MatchOutcome::Unavailable("ip-cidr6 needs a destination IP".into()),
            },
            CompiledMatcher::Geoip(country) => {
                if self.datasets.geoip.is_empty() {
                    return MatchOutcome::Unavailable(
                        "geoip dataset is not loaded; rule does not match".into(),
                    );
                }
                match query.dst_ip.and_then(|ip| self.datasets.country_of(ip)) {
                    Some(found) if found == country => MatchOutcome::Hit,
                    Some(found) => MatchOutcome::Miss(format!("geoip country is {found}")),
                    None => MatchOutcome::Miss("destination IP is not in the geoip dataset".into()),
                }
            }
            CompiledMatcher::Geosite(category) => {
                if self.datasets.geosite.is_empty() {
                    return MatchOutcome::Unavailable(
                        "geosite dataset is not loaded; rule does not match".into(),
                    );
                }
                match host_of(query) {
                    Some(host) if self.datasets.site_match(&host, category) => MatchOutcome::Hit,
                    Some(host) => {
                        MatchOutcome::Miss(format!("host {host} is not in geosite {category}"))
                    }
                    None => MatchOutcome::Unavailable("geosite needs a hostname".into()),
                }
            }
            CompiledMatcher::Asn(expected) => {
                if self.datasets.asn.is_empty() {
                    return MatchOutcome::Unavailable(
                        "asn dataset is not loaded; rule does not match".into(),
                    );
                }
                match query.dst_ip.and_then(|ip| self.datasets.asn_of(ip)) {
                    Some(found) if found == *expected => MatchOutcome::Hit,
                    Some(found) => MatchOutcome::Miss(format!("destination ASN is {found}")),
                    None => MatchOutcome::Miss("destination IP is not in the asn dataset".into()),
                }
            }
            CompiledMatcher::ProcessName(expected) => {
                if !self.platform.process_identity {
                    return MatchOutcome::Unavailable(format!(
                        "process-name is unavailable on {}",
                        self.platform.os
                    ));
                }
                match &query.process_name {
                    Some(name) if name == expected => MatchOutcome::Hit,
                    Some(name) => MatchOutcome::Miss(format!("process {name} is not {expected}")),
                    None => MatchOutcome::Unavailable(
                        "process name was not supplied for this flow".into(),
                    ),
                }
            }
            CompiledMatcher::ProcessPath(expected) => {
                if !self.platform.process_identity {
                    return MatchOutcome::Unavailable(format!(
                        "process-path is unavailable on {}",
                        self.platform.os
                    ));
                }
                match &query.process_path {
                    Some(path) if path == expected => MatchOutcome::Hit,
                    Some(path) => {
                        MatchOutcome::Miss(format!("process path {path} is not {expected}"))
                    }
                    None => MatchOutcome::Unavailable(
                        "process path was not supplied for this flow".into(),
                    ),
                }
            }
            CompiledMatcher::UserAgent(expected) => match &query.user_agent {
                Some(agent) if agent.to_ascii_lowercase().contains(expected) => MatchOutcome::Hit,
                Some(agent) => {
                    MatchOutcome::Miss(format!("user-agent {agent} does not contain {expected}"))
                }
                None => MatchOutcome::Unavailable(
                    "user-agent is only present on HTTP proxy requests".into(),
                ),
            },
            CompiledMatcher::UrlRegex(regex) => match &query.url {
                Some(url) if regex.is_match(url) => MatchOutcome::Hit,
                Some(url) => MatchOutcome::Miss(format!("url {url} does not match")),
                None => MatchOutcome::Unavailable(
                    "url-regex is only present on HTTP proxy requests".into(),
                ),
            },
            CompiledMatcher::SrcIp(spec) => match query.src_ip {
                Some(ip) => {
                    let hit = match spec {
                        SrcSpec::Addr(expected) => ip == *expected,
                        SrcSpec::Net(net) => net.contains(&ip),
                    };
                    if hit {
                        MatchOutcome::Hit
                    } else {
                        MatchOutcome::Miss(format!("source {ip} does not match"))
                    }
                }
                None => MatchOutcome::Unavailable("src-ip needs a source address".into()),
            },
            CompiledMatcher::DstPort(expected) => match query.dst_port {
                Some(port) if port_matches(expected, port) => MatchOutcome::Hit,
                Some(port) => MatchOutcome::Miss(format!("destination port {port} does not match")),
                None => MatchOutcome::Unavailable("dst-port needs a destination port".into()),
            },
            CompiledMatcher::Protocol(expected) => match query.transport {
                Some(transport) if transport.as_str() == expected => MatchOutcome::Hit,
                Some(transport) => MatchOutcome::Miss(format!(
                    "transport {} is not {expected}",
                    transport.as_str()
                )),
                None => MatchOutcome::Unavailable("protocol needs tcp or udp".into()),
            },
            CompiledMatcher::NetworkType(expected) => {
                if !self.platform.network_type && query.network_type.is_none() {
                    return MatchOutcome::Unavailable(format!(
                        "network-type is unavailable on {}",
                        self.platform.os
                    ));
                }
                match &query.network_type {
                    Some(found) if found.eq_ignore_ascii_case(expected) => MatchOutcome::Hit,
                    Some(found) => {
                        MatchOutcome::Miss(format!("network type {found} is not {expected}"))
                    }
                    None => MatchOutcome::Unavailable("network type was not supplied".into()),
                }
            }
            CompiledMatcher::Ssid(expected) => {
                if !self.platform.ssid && query.ssid.is_none() {
                    return MatchOutcome::Unavailable(format!(
                        "ssid is unavailable on {}",
                        self.platform.os
                    ));
                }
                match &query.ssid {
                    Some(found) if found == expected => MatchOutcome::Hit,
                    Some(found) => MatchOutcome::Miss(format!("ssid {found} is not {expected}")),
                    None => MatchOutcome::Unavailable("ssid was not supplied".into()),
                }
            }
            CompiledMatcher::RuleSet(name) => match self.sets.get(name) {
                Some(rules) => {
                    for rule in rules {
                        if matches!(self.eval(&rule.matcher, query), MatchOutcome::Hit) {
                            return MatchOutcome::Hit;
                        }
                    }
                    MatchOutcome::Miss(format!("no entry in rule set {name} matched"))
                }
                None => MatchOutcome::Unavailable(format!("rule set {name} is not compiled")),
            },
            CompiledMatcher::And(items) => {
                for item in items {
                    match self.eval(item, query) {
                        MatchOutcome::Hit => {}
                        other => return other,
                    }
                }
                MatchOutcome::Hit
            }
            CompiledMatcher::Or(items) => {
                let mut unavailable = None;
                for item in items {
                    match self.eval(item, query) {
                        MatchOutcome::Hit => return MatchOutcome::Hit,
                        MatchOutcome::Unavailable(reason) => unavailable = Some(reason),
                        MatchOutcome::Miss(_) => {}
                    }
                }
                if let Some(reason) = unavailable {
                    MatchOutcome::Unavailable(reason)
                } else {
                    MatchOutcome::Miss("no child of or matched".into())
                }
            }
            CompiledMatcher::Not(item) => match self.eval(item, query) {
                MatchOutcome::Hit => {
                    MatchOutcome::Miss("not matched because inner matcher hit".into())
                }
                MatchOutcome::Miss(_) => MatchOutcome::Hit,
                MatchOutcome::Unavailable(reason) => MatchOutcome::Unavailable(reason),
            },
        }
    }
}

fn port_matches(expected: &PortMatch, port: u16) -> bool {
    match expected {
        PortMatch::Single(value) => port == *value,
        PortMatch::Range { from, to } => port >= *from && port <= *to,
        PortMatch::List(values) => values.contains(&port),
    }
}

fn host_of(query: &FlowQuery) -> Option<String> {
    query.host.as_ref().map(|h| normalize_host(h))
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn matcher_label(matcher: &CompiledMatcher) -> String {
    match matcher {
        CompiledMatcher::Domain(_) => "domain",
        CompiledMatcher::DomainSuffix(_) => "domain-suffix",
        CompiledMatcher::DomainKeyword(_) => "domain-keyword",
        CompiledMatcher::DomainRegex(_) => "domain-regex",
        CompiledMatcher::IpCidr(_) => "ip-cidr",
        CompiledMatcher::IpCidr6(_) => "ip-cidr6",
        CompiledMatcher::Geoip(_) => "geoip",
        CompiledMatcher::Geosite(_) => "geosite",
        CompiledMatcher::Asn(_) => "asn",
        CompiledMatcher::ProcessName(_) => "process-name",
        CompiledMatcher::ProcessPath(_) => "process-path",
        CompiledMatcher::UserAgent(_) => "user-agent",
        CompiledMatcher::UrlRegex(_) => "url-regex",
        CompiledMatcher::SrcIp(_) => "src-ip",
        CompiledMatcher::DstPort(_) => "dst-port",
        CompiledMatcher::Protocol(_) => "protocol",
        CompiledMatcher::NetworkType(_) => "network-type",
        CompiledMatcher::Ssid(_) => "ssid",
        CompiledMatcher::RuleSet(_) => "rule-set",
        CompiledMatcher::And(_) => "and",
        CompiledMatcher::Or(_) => "or",
        CompiledMatcher::Not(_) => "not",
        CompiledMatcher::Final => "final",
    }
    .to_string()
}
