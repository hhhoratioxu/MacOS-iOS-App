use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub const FORMAT_NAME: &str = "aetherroute";
pub const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub profile: Profile,
    #[serde(default)]
    pub capture: Capture,
    #[serde(default)]
    pub listeners: Vec<Listener>,
    #[serde(default)]
    pub outbounds: Vec<Outbound>,
    #[serde(default)]
    pub routing: Routing,
    #[serde(default)]
    pub rule_sets: BTreeMap<String, Vec<Rule>>,
    #[serde(default)]
    pub datasets: Datasets,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            format: FORMAT_NAME.to_string(),
            version: FORMAT_VERSION,
            profile: Profile::default(),
            capture: Capture::default(),
            listeners: Vec::new(),
            outbounds: vec![
                Outbound {
                    name: "direct".into(),
                    protocol: OutboundProtocol::Direct,
                    server: None,
                    port: None,
                    auth: None,
                },
                Outbound {
                    name: "reject".into(),
                    protocol: OutboundProtocol::Reject,
                    server: None,
                    port: None,
                    auth: None,
                },
            ],
            routing: Routing::default(),
            rule_sets: BTreeMap::new(),
            datasets: Datasets::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default = "default_profile_name")]
    pub name: String,
    #[serde(default)]
    pub mode: ProfileMode,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            name: default_profile_name(),
            mode: ProfileMode::Simple,
        }
    }
}

fn default_profile_name() -> String {
    "default".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileMode {
    #[default]
    Simple,
    Professional,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    #[serde(default)]
    pub tun: TunCapture,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunCapture {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_tun_name")]
    pub interface: String,
    #[serde(default = "default_tun_ipv4")]
    pub ipv4: String,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
}

impl Default for TunCapture {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: default_tun_name(),
            ipv4: default_tun_ipv4(),
            mtu: default_tun_mtu(),
        }
    }
}

fn default_tun_name() -> String {
    "aether0".into()
}
fn default_tun_ipv4() -> String {
    "198.18.0.1/16".into()
}
fn default_tun_mtu() -> u16 {
    1500
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    pub protocol: ListenerProtocol,
    #[serde(default = "default_bind")]
    pub bind: String,
    pub port: u16,
    #[serde(default)]
    pub auth: Option<Auth>,
}

fn default_bind() -> String {
    "127.0.0.1".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListenerProtocol {
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    pub name: String,
    pub protocol: OutboundProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
}

impl Outbound {
    pub fn direct(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            protocol: OutboundProtocol::Direct,
            server: None,
            port: None,
            auth: None,
        }
    }

    pub fn reject(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            protocol: OutboundProtocol::Reject,
            server: None,
            port: None,
            auth: None,
        }
    }

    pub fn proxy(
        name: impl Into<String>,
        protocol: OutboundProtocol,
        server: String,
        port: u16,
        auth: Option<Auth>,
    ) -> Self {
        Self {
            name: name.into(),
            protocol,
            server: Some(server),
            port: Some(port),
            auth,
        }
    }

    pub fn kind(&self) -> OutboundKind {
        match self.protocol {
            OutboundProtocol::Direct => OutboundKind::Direct,
            OutboundProtocol::Reject => OutboundKind::Reject,
            OutboundProtocol::Http => OutboundKind::Http {
                server: self.server.clone().unwrap_or_default(),
                port: self.port.unwrap_or(0),
                auth: self.auth.clone(),
            },
            OutboundProtocol::Socks5 => OutboundKind::Socks5 {
                server: self.server.clone().unwrap_or_default(),
                port: self.port.unwrap_or(0),
                auth: self.auth.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutboundProtocol {
    Direct,
    Reject,
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq)]
pub enum OutboundKind {
    Direct,
    Reject,
    Http {
        server: String,
        port: u16,
        auth: Option<Auth>,
    },
    Socks5 {
        server: String,
        port: u16,
        auth: Option<Auth>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    #[serde(default = "default_final")]
    pub otherwise: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl Default for Routing {
    fn default() -> Self {
        Self {
            otherwise: default_final(),
            rules: Vec::new(),
        }
    }
}

fn default_final() -> String {
    "direct".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub name: Option<String>,
    pub matcher: Matcher,
    pub outbound: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Matcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(String),
    IpCidr(String),
    IpCidr6(String),
    Geoip(String),
    Geosite(String),
    Asn(u32),
    ProcessName(String),
    ProcessPath(String),
    UserAgent(String),
    UrlRegex(String),
    SrcIp(String),
    DstPort(PortMatch),
    Protocol(String),
    NetworkType(String),
    Ssid(String),
    RuleSet(String),
    And(Vec<Matcher>),
    Or(Vec<Matcher>),
    Not(Box<Matcher>),
    Final,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortMatch {
    Single(u16),
    Range { from: u16, to: u16 },
    List(Vec<u16>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Datasets {
    /// Local text file: `cidr,country` per line. Not bundled; MaxMind-style DBs are not shipped.
    #[serde(default)]
    pub geoip: Option<String>,
    /// Local text file: `suffix,category` or `domain,category` per line.
    #[serde(default)]
    pub geosite: Option<String>,
    /// Local text file: `cidr,asn` per line.
    #[serde(default)]
    pub asn: Option<String>,
}

impl Matcher {
    pub fn type_name(&self) -> &'static str {
        match self {
            Matcher::Domain(_) => "domain",
            Matcher::DomainSuffix(_) => "domain-suffix",
            Matcher::DomainKeyword(_) => "domain-keyword",
            Matcher::DomainRegex(_) => "domain-regex",
            Matcher::IpCidr(_) => "ip-cidr",
            Matcher::IpCidr6(_) => "ip-cidr6",
            Matcher::Geoip(_) => "geoip",
            Matcher::Geosite(_) => "geosite",
            Matcher::Asn(_) => "asn",
            Matcher::ProcessName(_) => "process-name",
            Matcher::ProcessPath(_) => "process-path",
            Matcher::UserAgent(_) => "user-agent",
            Matcher::UrlRegex(_) => "url-regex",
            Matcher::SrcIp(_) => "src-ip",
            Matcher::DstPort(_) => "dst-port",
            Matcher::Protocol(_) => "protocol",
            Matcher::NetworkType(_) => "network-type",
            Matcher::Ssid(_) => "ssid",
            Matcher::RuleSet(_) => "rule-set",
            Matcher::And(_) => "and",
            Matcher::Or(_) => "or",
            Matcher::Not(_) => "not",
            Matcher::Final => "final",
        }
    }
}

impl Serialize for Matcher {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if matches!(self, Matcher::Final) {
            return serializer.serialize_str("final");
        }
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Matcher::Domain(v) => map.serialize_entry("domain", v)?,
            Matcher::DomainSuffix(v) => map.serialize_entry("domain-suffix", v)?,
            Matcher::DomainKeyword(v) => map.serialize_entry("domain-keyword", v)?,
            Matcher::DomainRegex(v) => map.serialize_entry("domain-regex", v)?,
            Matcher::IpCidr(v) => map.serialize_entry("ip-cidr", v)?,
            Matcher::IpCidr6(v) => map.serialize_entry("ip-cidr6", v)?,
            Matcher::Geoip(v) => map.serialize_entry("geoip", v)?,
            Matcher::Geosite(v) => map.serialize_entry("geosite", v)?,
            Matcher::Asn(v) => map.serialize_entry("asn", v)?,
            Matcher::ProcessName(v) => map.serialize_entry("process-name", v)?,
            Matcher::ProcessPath(v) => map.serialize_entry("process-path", v)?,
            Matcher::UserAgent(v) => map.serialize_entry("user-agent", v)?,
            Matcher::UrlRegex(v) => map.serialize_entry("url-regex", v)?,
            Matcher::SrcIp(v) => map.serialize_entry("src-ip", v)?,
            Matcher::DstPort(v) => map.serialize_entry("dst-port", v)?,
            Matcher::Protocol(v) => map.serialize_entry("protocol", v)?,
            Matcher::NetworkType(v) => map.serialize_entry("network-type", v)?,
            Matcher::Ssid(v) => map.serialize_entry("ssid", v)?,
            Matcher::RuleSet(v) => map.serialize_entry("rule-set", v)?,
            Matcher::And(v) => map.serialize_entry("and", v)?,
            Matcher::Or(v) => map.serialize_entry("or", v)?,
            Matcher::Not(v) => map.serialize_entry("not", v)?,
            Matcher::Final => unreachable!(),
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Matcher {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MatcherVisitor;
        impl<'de> Visitor<'de> for MatcherVisitor {
            type Value = Matcher;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a matcher map or the string 'final'")
            }

            fn visit_str<E>(self, value: &str) -> Result<Matcher, E>
            where
                E: de::Error,
            {
                if value == "final" {
                    Ok(Matcher::Final)
                } else {
                    Err(E::custom(format!("unknown matcher '{value}'")))
                }
            }

            fn visit_map<M>(self, mut map: M) -> Result<Matcher, M::Error>
            where
                M: MapAccess<'de>,
            {
                let Some(key) = map.next_key::<String>()? else {
                    return Err(de::Error::custom("matcher map is empty"));
                };
                let matcher = match key.as_str() {
                    "domain" => Matcher::Domain(map.next_value()?),
                    "domain-suffix" => Matcher::DomainSuffix(map.next_value()?),
                    "domain-keyword" => Matcher::DomainKeyword(map.next_value()?),
                    "domain-regex" => Matcher::DomainRegex(map.next_value()?),
                    "ip-cidr" => Matcher::IpCidr(map.next_value()?),
                    "ip-cidr6" => Matcher::IpCidr6(map.next_value()?),
                    "geoip" => Matcher::Geoip(map.next_value()?),
                    "geosite" => Matcher::Geosite(map.next_value()?),
                    "asn" => Matcher::Asn(map.next_value()?),
                    "process-name" => Matcher::ProcessName(map.next_value()?),
                    "process-path" => Matcher::ProcessPath(map.next_value()?),
                    "user-agent" => Matcher::UserAgent(map.next_value()?),
                    "url-regex" => Matcher::UrlRegex(map.next_value()?),
                    "src-ip" => Matcher::SrcIp(map.next_value()?),
                    "dst-port" => Matcher::DstPort(map.next_value()?),
                    "protocol" => Matcher::Protocol(map.next_value()?),
                    "network-type" => Matcher::NetworkType(map.next_value()?),
                    "ssid" => Matcher::Ssid(map.next_value()?),
                    "rule-set" => Matcher::RuleSet(map.next_value()?),
                    "and" => Matcher::And(map.next_value()?),
                    "or" => Matcher::Or(map.next_value()?),
                    "not" => Matcher::Not(map.next_value()?),
                    "final" => {
                        let _: serde::de::IgnoredAny = map.next_value()?;
                        Matcher::Final
                    }
                    other => return Err(de::Error::custom(format!("unknown matcher '{other}'"))),
                };
                if map.next_key::<String>()?.is_some() {
                    return Err(de::Error::custom(
                        "matcher map must contain exactly one key",
                    ));
                }
                Ok(matcher)
            }
        }
        deserializer.deserialize_any(MatcherVisitor)
    }
}
