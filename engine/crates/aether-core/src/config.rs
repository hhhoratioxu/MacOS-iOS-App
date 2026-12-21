use crate::error::{EngineError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Rule,
    Global,
    Direct,
}

impl Default for Mode {
    fn default() -> Self {
        Mode::Rule
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default = "default_control_port")]
    pub control_port: u16,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_global_proxy")]
    pub global_proxy: String,
}

fn default_mixed_port() -> u16 {
    17890
}
fn default_control_port() -> u16 {
    17891
}
fn default_log_level() -> String {
    "info".into()
}
fn default_global_proxy() -> String {
    "DIRECT".into()
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Rule,
            mixed_port: default_mixed_port(),
            control_port: default_control_port(),
            log_level: default_log_level(),
            global_proxy: default_global_proxy(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ProxyConfig {
    Direct,
    Reject,
    Http {
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Socks5 {
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleSection {
    #[serde(default)]
    pub items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub proxy: BTreeMap<String, ProxyConfig>,
    #[serde(default)]
    pub rule: RuleSection,
}

impl Default for AppConfig {
    fn default() -> Self {
        let mut proxy = BTreeMap::new();
        proxy.insert("direct".into(), ProxyConfig::Direct);
        proxy.insert("DIRECT".into(), ProxyConfig::Direct);
        proxy.insert("REJECT".into(), ProxyConfig::Reject);
        Self {
            general: GeneralConfig::default(),
            proxy,
            rule: RuleSection {
                items: vec!["FINAL,DIRECT".into()],
            },
        }
    }
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let text = fs::read_to_string(path.as_ref()).map_err(|err| {
            EngineError::Config(format!("无法读取 {}: {err}", path.as_ref().display()))
        })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut config: AppConfig = toml::from_str(text)
            .map_err(|err| EngineError::Config(format!("TOML 解析失败: {err}")))?;
        config.normalize()?;
        Ok(config)
    }

    pub fn normalize(&mut self) -> Result<()> {
        self.proxy
            .entry("DIRECT".into())
            .or_insert(ProxyConfig::Direct);
        self.proxy
            .entry("direct".into())
            .or_insert(ProxyConfig::Direct);
        self.proxy
            .entry("REJECT".into())
            .or_insert(ProxyConfig::Reject);
        if self.rule.items.is_empty() {
            self.rule.items.push("FINAL,DIRECT".into());
        }
        if self.general.mixed_port == 0 || self.general.control_port == 0 {
            return Err(EngineError::Config("端口不能为 0".into()));
        }
        if self.general.mixed_port == self.general.control_port {
            return Err(EngineError::Config("mixed_port 与 control_port 不能相同".into()));
        }
        for (name, proxy) in &self.proxy {
            match proxy {
                ProxyConfig::Http { server, port, .. } | ProxyConfig::Socks5 { server, port, .. } => {
                    if server.trim().is_empty() || *port == 0 {
                        return Err(EngineError::Config(format!("代理 {name} 缺少服务器或端口")));
                    }
                }
                ProxyConfig::Direct | ProxyConfig::Reject => {}
            }
        }
        Ok(())
    }

    pub fn proxy_names(&self) -> Vec<String> {
        self.proxy.keys().cloned().collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompatibilityIssue {
    pub field: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReport {
    pub source_format: String,
    pub converted_proxies: usize,
    pub converted_rules: usize,
    pub issues: Vec<CompatibilityIssue>,
    pub config: AppConfig,
}

pub fn import_config(text: &str, hint: Option<&str>) -> Result<ImportReport> {
    let format = hint
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| detect_format(text));
    match format.as_str() {
        "aether" | "toml" => {
            let config = AppConfig::parse(text)?;
            Ok(ImportReport {
                source_format: "aether".into(),
                converted_proxies: config.proxy.len(),
                converted_rules: config.rule.items.len(),
                issues: vec![],
                config,
            })
        }
        "surge" | "loom-like" | "ini" => import_sectioned(text, "surge-like"),
        "clash" => import_clash_like(text),
        "sing-box" | "singbox" => import_singbox_like(text),
        other => Err(EngineError::Config(format!("无法识别配置格式: {other}"))),
    }
}

fn detect_format(text: &str) -> String {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        return "sing-box".into();
    }
    if trimmed.contains("[General]") || trimmed.contains("[Proxy]") || trimmed.contains("[Rule]") {
        return "surge".into();
    }
    if trimmed.contains("proxies:") || trimmed.contains("proxy-groups:") {
        return "clash".into();
    }
    "aether".into()
}

fn import_sectioned(text: &str, label: &str) -> Result<ImportReport> {
    let mut config = AppConfig::default();
    config.proxy.clear();
    config.rule.items.clear();
    let mut issues = Vec::new();
    let mut section = String::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_ascii_lowercase();
            continue;
        }
        match section.as_str() {
            "general" => {
                if let Some((key, value)) = split_kv(line) {
                    match key.to_ascii_lowercase().as_str() {
                        "skip-proxy" | "tun-excluded-routes" | "dns-server" => issues.push(CompatibilityIssue {
                            field: key,
                            detail: "Phase 1 尚未实现该通用项，已记录但未转换".into(),
                        }),
                        "loglevel" => config.general.log_level = value,
                        _ => issues.push(CompatibilityIssue {
                            field: key,
                            detail: "未映射的 General 字段".into(),
                        }),
                    }
                }
            }
            "proxy" => {
                if let Some((name, value)) = split_kv(line) {
                    match parse_proxy_line(&value) {
                        Ok(proxy) => {
                            config.proxy.insert(name, proxy);
                        }
                        Err(detail) => issues.push(CompatibilityIssue { field: name, detail }),
                    }
                }
            }
            "rule" => config.rule.items.push(line.to_string()),
            "proxy group" | "proxy-group" => issues.push(CompatibilityIssue {
                field: line.to_string(),
                detail: "策略组属于 Phase 2，导入时跳过".into(),
            }),
            other if !other.is_empty() => issues.push(CompatibilityIssue {
                field: format!("[{other}]"),
                detail: "该配置节尚未支持".into(),
            }),
            _ => {}
        }
    }

    if config.rule.items.is_empty() {
        config.rule.items.push("FINAL,DIRECT".into());
    }
    config.normalize()?;
    let converted_proxies = config
        .proxy
        .values()
        .filter(|p| !matches!(p, ProxyConfig::Direct | ProxyConfig::Reject))
        .count();
    let converted_rules = config.rule.items.len();
    Ok(ImportReport {
        source_format: label.into(),
        converted_proxies,
        converted_rules,
        issues,
        config,
    })
}

fn split_kv(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once('=')?;
    Some((k.trim().to_string(), v.trim().to_string()))
}

fn parse_proxy_line(value: &str) -> std::result::Result<ProxyConfig, String> {
    let parts: Vec<&str> = value.split(',').map(str::trim).collect();
    if parts.is_empty() {
        return Err("空代理定义".into());
    }
    match parts[0].to_ascii_lowercase().as_str() {
        "direct" => Ok(ProxyConfig::Direct),
        "reject" => Ok(ProxyConfig::Reject),
        "http" | "https" => {
            if parts.len() < 3 {
                return Err("HTTP 代理需要 server 和 port".into());
            }
            let port = parts[2].parse().map_err(|_| "HTTP 端口无效".to_string())?;
            Ok(ProxyConfig::Http {
                server: parts[1].to_string(),
                port,
                username: parts.get(3).map(|s| s.to_string()),
                password: parts.get(4).map(|s| s.to_string()),
            })
        }
        "socks5" | "socks5-tls" => {
            if parts[0].eq_ignore_ascii_case("socks5-tls") {
                return Err("SOCKS5 TLS 尚未实现".into());
            }
            if parts.len() < 3 {
                return Err("SOCKS5 代理需要 server 和 port".into());
            }
            let port = parts[2].parse().map_err(|_| "SOCKS5 端口无效".to_string())?;
            Ok(ProxyConfig::Socks5 {
                server: parts[1].to_string(),
                port,
                username: parts.get(3).map(|s| s.to_string()),
                password: parts.get(4).map(|s| s.to_string()),
            })
        }
        other => Err(format!("协议 {other} 尚未实现，未生成虚假节点")),
    }
}

fn import_clash_like(text: &str) -> Result<ImportReport> {
    // Minimal YAML subset: enough to convert simple proxy and rule lists without claiming full Clash compatibility.
    let mut config = AppConfig::default();
    config.rule.items.clear();
    let mut issues = vec![CompatibilityIssue {
        field: "clash".into(),
        detail: "仅转换可识别的 proxies/rules 子集，其余字段保留在兼容性报告中".into(),
    }];
    let mut section = "";
    let mut current_name = String::new();
    let mut current_type = String::new();
    let mut current_server = String::new();
    let mut current_port = String::new();

    let flush = |config: &mut AppConfig,
                 issues: &mut Vec<CompatibilityIssue>,
                 name: &str,
                 ty: &str,
                 server: &str,
                 port: &str| {
        if name.is_empty() {
            return;
        }
        let parsed_port = port.parse::<u16>().unwrap_or(0);
        let proxy = match ty {
            "http" => ProxyConfig::Http {
                server: server.to_string(),
                port: parsed_port,
                username: None,
                password: None,
            },
            "socks5" => ProxyConfig::Socks5 {
                server: server.to_string(),
                port: parsed_port,
                username: None,
                password: None,
            },
            "direct" => ProxyConfig::Direct,
            other => {
                issues.push(CompatibilityIssue {
                    field: name.to_string(),
                    detail: format!("Clash 节点类型 {other} 尚未实现"),
                });
                return;
            }
        };
        if matches!(proxy, ProxyConfig::Http { port: 0, .. } | ProxyConfig::Socks5 { port: 0, .. }) {
            issues.push(CompatibilityIssue {
                field: name.to_string(),
                detail: "节点缺少有效端口".into(),
            });
            return;
        }
        config.proxy.insert(name.to_string(), proxy);
    };

    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('-') && trimmed.ends_with(':') {
            flush(
                &mut config,
                &mut issues,
                &current_name,
                &current_type,
                &current_server,
                &current_port,
            );
            current_name.clear();
            current_type.clear();
            current_server.clear();
            current_port.clear();
            section = trimmed.trim_end_matches(':');
            continue;
        }
        match section {
            "proxies" => {
                if let Some(rest) = trimmed.strip_prefix("- ") {
                    flush(
                        &mut config,
                        &mut issues,
                        &current_name,
                        &current_type,
                        &current_server,
                        &current_port,
                    );
                    current_name.clear();
                    current_type.clear();
                    current_server.clear();
                    current_port.clear();
                    if let Some((k, v)) = rest.split_once(':') {
                        assign_clash_field(
                            k.trim(),
                            v.trim(),
                            &mut current_name,
                            &mut current_type,
                            &mut current_server,
                            &mut current_port,
                        );
                    }
                } else if let Some((k, v)) = trimmed.split_once(':') {
                    assign_clash_field(
                        k.trim(),
                        v.trim(),
                        &mut current_name,
                        &mut current_type,
                        &mut current_server,
                        &mut current_port,
                    );
                }
            }
            "rules" => {
                if let Some(rule) = trimmed.strip_prefix("- ") {
                    config.rule.items.push(rule.trim_matches('"').to_string());
                }
            }
            "proxy-groups" => issues.push(CompatibilityIssue {
                field: trimmed.to_string(),
                detail: "策略组属于 Phase 2，导入时跳过".into(),
            }),
            _ => {}
        }
    }
    flush(
        &mut config,
        &mut issues,
        &current_name,
        &current_type,
        &current_server,
        &current_port,
    );
    if config.rule.items.is_empty() {
        config.rule.items.push("FINAL,DIRECT".into());
    }
    config.normalize()?;
    Ok(ImportReport {
        source_format: "clash-like".into(),
        converted_proxies: config.proxy.len(),
        converted_rules: config.rule.items.len(),
        issues,
        config,
    })
}

fn assign_clash_field(
    key: &str,
    value: &str,
    name: &mut String,
    ty: &mut String,
    server: &mut String,
    port: &mut String,
) {
    let value = value.trim_matches('"').to_string();
    match key {
        "name" => *name = value,
        "type" => *ty = value,
        "server" => *server = value,
        "port" => *port = value,
        _ => {}
    }
}

fn import_singbox_like(text: &str) -> Result<ImportReport> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|err| EngineError::Config(format!("sing-box JSON 解析失败: {err}")))?;
    let mut config = AppConfig::default();
    config.rule.items.clear();
    let mut issues = Vec::new();

    if let Some(outbounds) = value.get("outbounds").and_then(|v| v.as_array()) {
        for item in outbounds {
            let ty = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let tag = item
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed")
                .to_string();
            let server = item.get("server").and_then(|v| v.as_str()).unwrap_or("");
            let port = item.get("server_port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let proxy = match ty {
                "direct" => ProxyConfig::Direct,
                "block" => ProxyConfig::Reject,
                "http" => ProxyConfig::Http {
                    server: server.into(),
                    port,
                    username: None,
                    password: None,
                },
                "socks" => ProxyConfig::Socks5 {
                    server: server.into(),
                    port,
                    username: None,
                    password: None,
                },
                other => {
                    issues.push(CompatibilityIssue {
                        field: tag,
                        detail: format!("sing-box outbound {other} 尚未实现"),
                    });
                    continue;
                }
            };
            config.proxy.insert(tag, proxy);
        }
    }

    if let Some(rules) = value.pointer("/route/rules").and_then(|v| v.as_array()) {
        for rule in rules {
            let outbound = rule
                .get("outbound")
                .and_then(|v| v.as_str())
                .unwrap_or("DIRECT");
            if let Some(domain) = rule.get("domain").and_then(|v| v.as_array()) {
                for item in domain {
                    if let Some(name) = item.as_str() {
                        config.rule.items.push(format!("DOMAIN,{name},{outbound}"));
                    }
                }
            } else if let Some(suffix) = rule.get("domain_suffix").and_then(|v| v.as_array()) {
                for item in suffix {
                    if let Some(name) = item.as_str() {
                        config
                            .rule
                            .items
                            .push(format!("DOMAIN-SUFFIX,{name},{outbound}"));
                    }
                }
            } else {
                issues.push(CompatibilityIssue {
                    field: rule.to_string(),
                    detail: "该 sing-box 规则字段尚未转换".into(),
                });
            }
        }
    }

    if let Some(final_out) = value.pointer("/route/final").and_then(|v| v.as_str()) {
        config.rule.items.push(format!("FINAL,{final_out}"));
    } else {
        config.rule.items.push("FINAL,DIRECT".into());
    }
    config.normalize()?;
    Ok(ImportReport {
        source_format: "sing-box-like".into(),
        converted_proxies: config.proxy.len(),
        converted_rules: config.rule.items.len(),
        issues,
        config,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_native_config() {
        let cfg = AppConfig::parse(
            r#"
            [general]
            mixed_port = 18000
            control_port = 18001
            [proxy.edge]
            type = "socks5"
            server = "127.0.0.1"
            port = 1080
            [rule]
            items = ["DOMAIN,example.com,edge", "FINAL,DIRECT"]
            "#,
        )
        .unwrap();
        assert_eq!(cfg.general.mixed_port, 18000);
        assert!(cfg.proxy.contains_key("edge"));
    }

    #[test]
    fn import_reports_unsupported_protocol() {
        let report = import_config(
            "[Proxy]\nedge = ss, 1.1.1.1, 8388\n[Rule]\nFINAL,DIRECT\n",
            Some("surge"),
        )
        .unwrap();
        assert!(report.issues.iter().any(|i| i.detail.contains("尚未实现")));
        assert!(!report.config.proxy.contains_key("edge"));
    }
}
