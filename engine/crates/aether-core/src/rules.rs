use crate::config::AppConfig;
use crate::error::{EngineError, Result};
use crate::target::Target;
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct MatchContext<'a> {
    pub target: &'a Target,
    pub resolved_ip: Option<IpAddr>,
    pub network: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleHit {
    pub index: usize,
    pub raw: String,
    pub policy: String,
    pub explanation: String,
}

#[derive(Debug, Clone)]
enum RuleKind {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    IpCidr(IpNet),
    DstPort(u16),
    Final,
    And(Vec<RuleKind>),
    Or(Vec<RuleKind>),
    Not(Box<RuleKind>),
}

#[derive(Debug, Clone)]
struct CompiledRule {
    raw: String,
    kind: RuleKind,
    policy: String,
}

#[derive(Debug, Default)]
struct DomainTrie {
    children: HashMap<String, DomainTrie>,
    exact: Vec<usize>,
    suffix: Vec<usize>,
}

impl DomainTrie {
    fn insert_exact(&mut self, domain: &str, index: usize) {
        self.insert(domain, index, true);
    }

    fn insert_suffix(&mut self, domain: &str, index: usize) {
        self.insert(domain, index, false);
    }

    fn insert(&mut self, domain: &str, index: usize, exact: bool) {
        let mut node = self;
        for label in domain.trim_end_matches('.').split('.').rev() {
            if label.is_empty() {
                continue;
            }
            node = node.children.entry(label.to_ascii_lowercase()).or_default();
        }
        if exact {
            node.exact.push(index);
        } else {
            node.suffix.push(index);
        }
    }

    fn lookup(&self, domain: &str) -> (Vec<usize>, Vec<usize>) {
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        let mut node = self;
        let labels: Vec<&str> = domain
            .trim_end_matches('.')
            .split('.')
            .filter(|s| !s.is_empty())
            .collect();
        // A suffix rule matches the name itself and any deeper subdomain.
        // Walk from the root label downward and collect suffix hits at every node.
        suffix.extend(node.suffix.iter().copied());
        for label in labels.iter().rev() {
            let Some(next) = node.children.get(&label.to_ascii_lowercase()) else {
                return (exact, suffix);
            };
            node = next;
            suffix.extend(node.suffix.iter().copied());
        }
        exact.extend(node.exact.iter().copied());
        (exact, suffix)
    }
}

#[derive(Debug, Default)]
struct PrefixNode {
    children: [Option<Box<PrefixNode>>; 2],
    rules: Vec<usize>,
}

#[derive(Debug, Default)]
struct IpPrefixTree {
    root_v4: PrefixNode,
    root_v6: PrefixNode,
}

impl IpPrefixTree {
    fn insert(&mut self, net: IpNet, index: usize) {
        match net {
            IpNet::V4(v4) => insert_prefix(
                &mut self.root_v4,
                &v4.network().octets(),
                v4.prefix_len(),
                index,
            ),
            IpNet::V6(v6) => insert_prefix(
                &mut self.root_v6,
                &v6.network().octets(),
                v6.prefix_len(),
                index,
            ),
        }
    }

    fn lookup(&self, ip: IpAddr) -> Vec<usize> {
        match ip {
            IpAddr::V4(v4) => lookup_prefix(&self.root_v4, &v4.octets()),
            IpAddr::V6(v6) => lookup_prefix(&self.root_v6, &v6.octets()),
        }
    }
}

fn insert_prefix(node: &mut PrefixNode, octets: &[u8], prefix: u8, index: usize) {
    let mut current = node;
    for bit_index in 0..prefix {
        let byte = octets[(bit_index / 8) as usize];
        let bit = (byte >> (7 - (bit_index % 8))) & 1;
        current = current.children[bit as usize].get_or_insert_with(|| Box::new(PrefixNode::default()));
    }
    current.rules.push(index);
}

fn lookup_prefix(node: &PrefixNode, octets: &[u8]) -> Vec<usize> {
    let mut hits = node.rules.clone();
    let mut current = node;
    let max_bits = (octets.len() * 8) as u8;
    for bit_index in 0..max_bits {
        let byte = octets[(bit_index / 8) as usize];
        let bit = (byte >> (7 - (bit_index % 8))) & 1;
        let Some(next) = current.children[bit as usize].as_deref() else {
            break;
        };
        current = next;
        hits.extend(current.rules.iter().copied());
    }
    hits
}

#[derive(Debug)]
pub struct RuleEngine {
    rules: Vec<CompiledRule>,
    domain_trie: DomainTrie,
    ip_tree: IpPrefixTree,
    linear: Vec<usize>,
}

impl RuleEngine {
    pub fn compile(config: &AppConfig) -> Result<Self> {
        let mut engine = Self {
            rules: Vec::new(),
            domain_trie: DomainTrie::default(),
            ip_tree: IpPrefixTree::default(),
            linear: Vec::new(),
        };
        for raw in &config.rule.items {
            let compiled = compile_rule(raw)?;
            let index = engine.rules.len();
            match &compiled.kind {
                RuleKind::Domain(domain) => engine.domain_trie.insert_exact(domain, index),
                RuleKind::DomainSuffix(domain) => engine.domain_trie.insert_suffix(domain, index),
                RuleKind::IpCidr(net) => engine.ip_tree.insert(*net, index),
                _ => engine.linear.push(index),
            }
            engine.rules.push(compiled);
        }
        if !engine
            .rules
            .iter()
            .any(|rule| matches!(rule.kind, RuleKind::Final))
        {
            return Err(EngineError::Rule("规则列表缺少 FINAL".into()));
        }
        Ok(engine)
    }

    pub fn explain(&self, ctx: &MatchContext<'_>) -> Result<RuleHit> {
        let mut candidates = Vec::new();
        if let Some(domain) = ctx.target.host.as_domain() {
            let (exact, suffix) = self.domain_trie.lookup(domain);
            candidates.extend(exact);
            candidates.extend(suffix);
        }
        if let Some(ip) = ctx.target.host.as_ip().or(ctx.resolved_ip) {
            candidates.extend(self.ip_tree.lookup(ip));
        }
        candidates.extend(self.linear.iter().copied());
        candidates.sort_unstable();
        candidates.dedup();

        for index in candidates {
            let rule = &self.rules[index];
            if rule_matches(&rule.kind, ctx) {
                return Ok(RuleHit {
                    index,
                    raw: rule.raw.clone(),
                    policy: rule.policy.clone(),
                    explanation: format!("第 {} 条规则命中: {}", index + 1, rule.raw),
                });
            }
        }
        Err(EngineError::Rule("没有规则命中，且 FINAL 未生效".into()))
    }

    pub fn conflicts(&self) -> Vec<String> {
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut notes = Vec::new();
        for (index, rule) in self.rules.iter().enumerate() {
            if let Some(prev) = seen.insert(rule.raw.clone(), index) {
                notes.push(format!(
                    "规则重复: 第 {} 条与第 {} 条相同 ({})",
                    prev + 1,
                    index + 1,
                    rule.raw
                ));
            }
        }
        notes
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }
}

fn compile_rule(raw: &str) -> Result<CompiledRule> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(EngineError::Rule("空规则".into()));
    }
    let (kind, policy) = parse_rule(raw)?;
    Ok(CompiledRule {
        raw: raw.to_string(),
        kind,
        policy,
    })
}

fn parse_rule(raw: &str) -> Result<(RuleKind, String)> {
    let upper = raw.to_ascii_uppercase();
    if upper.starts_with("FINAL,") {
        let policy = raw.splitn(2, ',').nth(1).unwrap_or("").trim();
        if policy.is_empty() {
            return Err(EngineError::Rule(format!("FINAL 缺少策略: {raw}")));
        }
        return Ok((RuleKind::Final, policy.to_string()));
    }
    if upper.starts_with("AND,") || upper.starts_with("OR,") || upper.starts_with("NOT,") {
        return parse_logic(raw);
    }

    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return Err(EngineError::Rule(format!("规则字段不足: {raw}")));
    }
    let policy = parts[parts.len() - 1].to_string();
    let kind = match parts[0].to_ascii_uppercase().as_str() {
        "DOMAIN" => RuleKind::Domain(parts[1].trim_end_matches('.').to_ascii_lowercase()),
        "DOMAIN-SUFFIX" => RuleKind::DomainSuffix(parts[1].trim_start_matches('.').to_ascii_lowercase()),
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword(parts[1].to_ascii_lowercase()),
        "DOMAIN-REGEX" => RuleKind::DomainRegex(
            Regex::new(parts[1]).map_err(|err| EngineError::Rule(format!("正则无效: {err}")))?,
        ),
        "IP-CIDR" | "IP-CIDR6" => {
            let net: IpNet = parts[1]
                .parse()
                .map_err(|err| EngineError::Rule(format!("CIDR 无效: {err}")))?;
            RuleKind::IpCidr(net)
        }
        "DST-PORT" => {
            let port = parts[1]
                .parse()
                .map_err(|_| EngineError::Rule(format!("端口无效: {raw}")))?;
            RuleKind::DstPort(port)
        }
        "GEOIP" | "GEOSITE" | "ASN" | "PROCESS-NAME" | "PROCESS-PATH" | "USER-AGENT"
        | "URL-REGEX" | "SRC-IP" | "PROTOCOL" | "NETWORK-TYPE" | "SSID" | "RULE-SET" => {
            return Err(EngineError::Rule(format!(
                "{} 已列入路线图，当前构建拒绝加载以免假装支持: {raw}",
                parts[0]
            )));
        }
        other => return Err(EngineError::Rule(format!("未知规则类型 {other}: {raw}"))),
    };
    Ok((kind, policy))
}

fn parse_logic(raw: &str) -> Result<(RuleKind, String)> {
    // AND,((DOMAIN,example.com),(DST-PORT,443)),DIRECT
    let policy = raw
        .rsplit_once("),")
        .map(|(_, policy)| policy.trim().to_string())
        .ok_or_else(|| EngineError::Rule(format!("逻辑规则缺少策略: {raw}")))?;
    let head = raw
        .rsplit_once("),")
        .map(|(head, _)| head)
        .unwrap_or(raw);
    let op = head
        .split_once(',')
        .map(|(op, _)| op.trim().to_ascii_uppercase())
        .unwrap_or_default();
    let inner = head
        .split_once(',')
        .map(|(_, rest)| rest.trim())
        .unwrap_or("");
    let body = inner
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(inner);
    let parts = split_logic_args(body)?;
    let mut kinds = Vec::new();
    for part in parts {
        let nested = part.trim().trim_start_matches('(').trim_end_matches(')');
        let with_policy = format!("{nested},DIRECT");
        let (kind, _) = parse_rule(&with_policy)?;
        kinds.push(kind);
    }
    let kind = match op.as_str() {
        "AND" => RuleKind::And(kinds),
        "OR" => RuleKind::Or(kinds),
        "NOT" => {
            if kinds.len() != 1 {
                return Err(EngineError::Rule("NOT 只能包含一条子规则".into()));
            }
            RuleKind::Not(Box::new(kinds.remove(0)))
        }
        _ => return Err(EngineError::Rule(format!("无法解析逻辑规则: {raw}"))),
    };
    Ok((kind, policy))
}

fn split_logic_args(body: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut depth = 0;
    let mut current = String::new();
    for ch in body.chars() {
        match ch {
            '(' => {
                depth += 1;
                current.push(ch);
            }
            ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                if !current.trim().is_empty() {
                    args.push(current.trim().to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        args.push(current.trim().to_string());
    }
    if args.is_empty() {
        return Err(EngineError::Rule("逻辑规则没有子条件".into()));
    }
    Ok(args)
}

fn rule_matches(kind: &RuleKind, ctx: &MatchContext<'_>) -> bool {
    match kind {
        RuleKind::Domain(expected) => ctx
            .target
            .host
            .as_domain()
            .map(|domain| domain == expected)
            .unwrap_or(false),
        RuleKind::DomainSuffix(expected) => ctx.target.host.as_domain().map(|domain| {
            domain == expected || domain.ends_with(&format!(".{expected}"))
        }).unwrap_or(false),
        RuleKind::DomainKeyword(keyword) => ctx
            .target
            .host
            .as_domain()
            .map(|domain| domain.contains(keyword))
            .unwrap_or(false),
        RuleKind::DomainRegex(regex) => ctx
            .target
            .host
            .as_domain()
            .map(|domain| regex.is_match(domain))
            .unwrap_or(false),
        RuleKind::IpCidr(net) => ctx
            .target
            .host
            .as_ip()
            .or(ctx.resolved_ip)
            .map(|ip| net.contains(&ip))
            .unwrap_or(false),
        RuleKind::DstPort(port) => ctx.target.port == *port,
        RuleKind::Final => true,
        RuleKind::And(items) => items.iter().all(|item| rule_matches(item, ctx)),
        RuleKind::Or(items) => items.iter().any(|item| rule_matches(item, ctx)),
        RuleKind::Not(item) => !rule_matches(item, ctx),
    }
}

pub fn unsupported_platform_rules() -> &'static [&'static str] {
    &[
        "PROCESS-NAME",
        "PROCESS-PATH",
        "SSID",
        "USER-AGENT",
        "URL-REGEX",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::target::Host;

    fn engine(rules: &[&str]) -> RuleEngine {
        let mut cfg = AppConfig::default();
        cfg.rule.items = rules.iter().map(|s| s.to_string()).collect();
        RuleEngine::compile(&cfg).unwrap()
    }

    fn hit(engine: &RuleEngine, host: &str, port: u16) -> RuleHit {
        let target = Target::new(Host::parse(host), port);
        engine
            .explain(&MatchContext {
                target: &target,
                resolved_ip: None,
                network: "tcp",
            })
            .unwrap()
    }

    #[test]
    fn suffix_and_final() {
        let engine = engine(&[
            "DOMAIN-SUFFIX,example.com,DIRECT",
            "DOMAIN-KEYWORD,video,PROXY",
            "FINAL,DIRECT",
        ]);
        assert_eq!(hit(&engine, "www.example.com", 443).policy, "DIRECT");
        assert_eq!(hit(&engine, "example.com", 443).policy, "DIRECT");
        assert_eq!(hit(&engine, "video.test", 80).policy, "PROXY");
        assert_eq!(hit(&engine, "other.test", 80).policy, "DIRECT");
    }

    #[test]
    fn cidr_matches_ip_target() {
        let engine = engine(&["IP-CIDR,203.0.113.0/24,REJECT", "FINAL,DIRECT"]);
        assert_eq!(hit(&engine, "203.0.113.9", 443).policy, "REJECT");
        assert_eq!(hit(&engine, "198.51.100.9", 443).policy, "DIRECT");
    }

    #[test]
    fn logic_and_port() {
        let engine = engine(&[
            "AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443)),PROXY",
            "FINAL,DIRECT",
        ]);
        assert_eq!(hit(&engine, "a.example.com", 443).policy, "PROXY");
        assert_eq!(hit(&engine, "a.example.com", 80).policy, "DIRECT");
    }

    #[test]
    fn rejects_unimplemented_rule_types() {
        let mut cfg = AppConfig::default();
        cfg.rule.items = vec!["GEOIP,CN,DIRECT".into(), "FINAL,DIRECT".into()];
        let err = RuleEngine::compile(&cfg).unwrap_err();
        assert!(err.to_string().contains("GEOIP"));
    }
}
