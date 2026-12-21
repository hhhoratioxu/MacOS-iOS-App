use super::common::*;
use crate::document::*;
use crate::error::ConfigError;
use crate::import::{CompatReport, ImportSource};
use serde_yaml::Value;

pub fn import(text: &str) -> Result<(Document, CompatReport), ConfigError> {
    let mut report = CompatReport::new(ImportSource::Clash);
    let root: Value =
        serde_yaml::from_str(text).map_err(|err| ConfigError::Import(err.to_string()))?;
    let map = root
        .as_mapping()
        .ok_or_else(|| ConfigError::Import("Clash profile must be a YAML mapping".into()))?;

    let mut document = blank_document("imported-clash");

    for (key, _) in map {
        let Some(key) = key.as_str() else { continue };
        match key {
            "proxies"
            | "rules"
            | "proxy-groups"
            | "port"
            | "socks-port"
            | "mixed-port"
            | "allow-lan"
            | "mode"
            | "log-level"
            | "dns"
            | "hosts"
            | "rule-providers"
            | "proxy-providers"
            | "bind-address"
            | "ipv6"
            | "external-controller"
            | "secret" => {}
            other => report.unconverted(other, "Clash top-level key is outside Phase 1 import"),
        }
    }

    if let Some(port) = map
        .get(&Value::String("port".into()))
        .and_then(Value::as_u64)
    {
        document.listeners.push(Listener {
            name: "imported-http".into(),
            protocol: ListenerProtocol::Http,
            bind: "127.0.0.1".into(),
            port: port as u16,
            auth: None,
        });
        report.converted("port", "Clash HTTP port -> native HTTP listener");
    }
    if let Some(port) = map
        .get(&Value::String("socks-port".into()))
        .and_then(Value::as_u64)
    {
        document.listeners.push(Listener {
            name: "imported-socks".into(),
            protocol: ListenerProtocol::Socks5,
            bind: "127.0.0.1".into(),
            port: port as u16,
            auth: None,
        });
        report.converted("socks-port", "Clash SOCKS port -> native SOCKS5 listener");
    }
    if map.get(&Value::String("mixed-port".into())).is_some() {
        report.unconverted(
            "mixed-port",
            "mixed HTTP/SOCKS listener is not a Phase 1 listener",
        );
    }
    for key in [
        "dns",
        "hosts",
        "proxy-groups",
        "rule-providers",
        "proxy-providers",
        "external-controller",
    ] {
        if map.contains_key(&Value::String(key.into())) {
            report.unconverted(key, format!("Clash '{key}' is not converted in Phase 1"));
        }
    }

    if let Some(proxies) = map
        .get(&Value::String("proxies".into()))
        .and_then(Value::as_sequence)
    {
        for (idx, item) in proxies.iter().enumerate() {
            let path = format!("proxies[{idx}]");
            convert_proxy(item, &mut document, &mut report, &path);
        }
    }

    if let Some(rules) = map
        .get(&Value::String("rules".into()))
        .and_then(Value::as_sequence)
    {
        for (idx, item) in rules.iter().enumerate() {
            let path = format!("rules[{idx}]");
            let Some(line) = item.as_str() else {
                report.unconverted(path, "Clash rule must be a string");
                continue;
            };
            if let Some(rule) = parse_rule_line(line, &mut report, &path) {
                ensure_outbound(&mut document, &rule.outbound);
                if !document.outbounds.iter().any(|o| o.name == rule.outbound) {
                    report.unconverted(
                        path,
                        format!("rule outbound '{}' was not imported", rule.outbound),
                    );
                    continue;
                }
                document.routing.rules.push(rule);
            }
        }
    }

    if document.listeners.is_empty() {
        document.listeners.push(Listener {
            name: "local-http".into(),
            protocol: ListenerProtocol::Http,
            bind: "127.0.0.1".into(),
            port: 18080,
            auth: None,
        });
        document.listeners.push(Listener {
            name: "local-socks".into(),
            protocol: ListenerProtocol::Socks5,
            bind: "127.0.0.1".into(),
            port: 11080,
            auth: None,
        });
        supported_listener_note(&mut report);
    }

    apply_final_rule(&mut document);
    Ok((document, report))
}

fn convert_proxy(item: &Value, document: &mut Document, report: &mut CompatReport, path: &str) {
    let Some(map) = item.as_mapping() else {
        report.unconverted(path, "proxy entry must be a mapping");
        return;
    };
    let name = map
        .get(&Value::String("name".into()))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let kind = map
        .get(&Value::String("type".into()))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.is_empty() {
        report.unconverted(path, "proxy is missing name");
        return;
    }
    for (key, _) in map {
        let Some(key) = key.as_str() else { continue };
        match key {
            "name" | "type" | "server" | "port" | "username" | "password" => {}
            other => report.unconverted(
                format!("{path}.{other}"),
                format!("Clash proxy field '{other}' is not converted"),
            ),
        }
    }
    if kind != "http" && kind != "socks5" {
        report.unconverted(
            path,
            format!("proxy '{name}' type '{kind}' is not a Phase 1 outbound"),
        );
        return;
    }
    let server = map
        .get(&Value::String("server".into()))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let port = map
        .get(&Value::String("port".into()))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u16;
    if server.is_empty() || port == 0 {
        report.unconverted(path, "proxy server or port is missing");
        return;
    }
    let username = map
        .get(&Value::String("username".into()))
        .and_then(Value::as_str)
        .map(str::to_string);
    let password = map
        .get(&Value::String("password".into()))
        .and_then(Value::as_str)
        .map(str::to_string);
    let auth = match (username, password) {
        (Some(username), Some(password)) => Some(Auth { username, password }),
        (None, None) => None,
        _ => {
            report.unconverted(path, "proxy auth needs both username and password");
            None
        }
    };
    let protocol = if kind == "socks5" {
        OutboundProtocol::Socks5
    } else {
        OutboundProtocol::Http
    };
    report.converted(path, format!("proxy '{name}' converted"));
    document
        .outbounds
        .push(Outbound::proxy(name, protocol, server, port, auth));
}
