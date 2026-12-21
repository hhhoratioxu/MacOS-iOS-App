use super::common::*;
use crate::document::*;
use crate::error::ConfigError;
use crate::import::{CompatReport, ImportSource};
use serde_json::Value;

pub fn import(text: &str) -> Result<(Document, CompatReport), ConfigError> {
    let mut report = CompatReport::new(ImportSource::SingBox);
    let root: Value =
        serde_json::from_str(text).map_err(|err| ConfigError::Import(err.to_string()))?;
    let obj = root
        .as_object()
        .ok_or_else(|| ConfigError::Import("sing-box profile must be a JSON object".into()))?;

    for key in obj.keys() {
        match key.as_str() {
            "inbounds" | "outbounds" | "route" | "log" | "dns" | "ntp" | "endpoints"
            | "experimental" => {}
            other => report.unconverted(other, "sing-box top-level key is outside Phase 1 import"),
        }
    }
    for key in ["dns", "ntp", "endpoints", "experimental"] {
        if obj.contains_key(key) {
            report.unconverted(key, format!("sing-box '{key}' is not converted in Phase 1"));
        }
    }

    let mut document = blank_document("imported-sing-box");

    if let Some(inbounds) = obj.get("inbounds").and_then(Value::as_array) {
        for (idx, inbound) in inbounds.iter().enumerate() {
            let path = format!("inbounds[{idx}]");
            convert_inbound(inbound, &mut document, &mut report, &path);
        }
    }

    if let Some(outbounds) = obj.get("outbounds").and_then(Value::as_array) {
        for (idx, outbound) in outbounds.iter().enumerate() {
            let path = format!("outbounds[{idx}]");
            convert_outbound(outbound, &mut document, &mut report, &path);
        }
    }

    if let Some(route) = obj.get("route").and_then(Value::as_object) {
        if let Some(rules) = route.get("rules").and_then(Value::as_array) {
            for (idx, rule) in rules.iter().enumerate() {
                let path = format!("route.rules[{idx}]");
                convert_route_rule(rule, &mut document, &mut report, &path);
            }
        }
        if let Some(final_tag) = route.get("final").and_then(Value::as_str) {
            let outbound = map_policy(final_tag);
            ensure_outbound(&mut document, &outbound);
            if document.outbounds.iter().any(|o| o.name == outbound) {
                document.routing.otherwise = outbound;
                report.converted("route.final", "route.final -> routing.otherwise");
            } else {
                report.unconverted(
                    "route.final",
                    format!("final outbound '{final_tag}' was not imported"),
                );
            }
        }
        for key in route.keys() {
            if key != "rules" && key != "final" {
                report.unconverted(
                    format!("route.{key}"),
                    "sing-box route field is not converted in Phase 1",
                );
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
        supported_listener_note(&mut report);
    }

    Ok((document, report))
}

fn convert_inbound(value: &Value, document: &mut Document, report: &mut CompatReport, path: &str) {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    let tag = value
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("imported-in")
        .to_string();
    let listen = value
        .get("listen")
        .and_then(Value::as_str)
        .unwrap_or("127.0.0.1")
        .to_string();
    let port = value
        .get("listen_port")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u16;
    match kind {
        "http" | "socks" | "mixed" => {
            if kind == "mixed" {
                report.unconverted(path, "mixed inbound is expanded to separate HTTP and SOCKS5 listeners only when ports are dedicated; mixed port itself is not converted");
                return;
            }
            if port == 0 {
                report.unconverted(path, "inbound listen_port is missing");
                return;
            }
            document.listeners.push(Listener {
                name: tag,
                protocol: if kind == "http" {
                    ListenerProtocol::Http
                } else {
                    ListenerProtocol::Socks5
                },
                bind: listen,
                port,
                auth: None,
            });
            if value.get("users").is_some() {
                report.unconverted(
                    format!("{path}.users"),
                    "inbound users are not converted yet",
                );
            }
            report.converted(path, format!("{kind} inbound converted"));
        }
        "tun" => {
            document.capture.tun.enabled = true;
            if let Some(mtu) = value.get("mtu").and_then(Value::as_u64) {
                document.capture.tun.mtu = mtu as u16;
            }
            report.converted(path, "tun inbound -> capture.tun.enabled");
            report.warn(
                path,
                "TUN address and platform privileges still have to be set on the host",
            );
        }
        other => report.unconverted(path, format!("inbound type '{other}' is not converted")),
    }
}

fn convert_outbound(value: &Value, document: &mut Document, report: &mut CompatReport, path: &str) {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    let tag = value
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if tag.is_empty() {
        report.unconverted(path, "outbound tag is missing");
        return;
    }
    match kind {
        "direct" => {
            document.outbounds.push(Outbound::direct(tag));
            report.converted(path, "direct outbound converted");
        }
        "block" => {
            document.outbounds.push(Outbound::reject(tag.clone()));
            report.converted(path, "block outbound -> reject");
        }
        "http" | "socks" => {
            let server = value
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let port = value
                .get("server_port")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u16;
            if server.is_empty() || port == 0 {
                report.unconverted(path, "outbound server or server_port is missing");
                return;
            }
            let auth = match (
                value.get("username").and_then(Value::as_str),
                value.get("password").and_then(Value::as_str),
            ) {
                (Some(username), Some(password)) => Some(Auth {
                    username: username.to_string(),
                    password: password.to_string(),
                }),
                _ => None,
            };
            let protocol = if kind == "socks" {
                OutboundProtocol::Socks5
            } else {
                OutboundProtocol::Http
            };
            document
                .outbounds
                .push(Outbound::proxy(tag, protocol, server, port, auth));
            report.converted(path, format!("{kind} outbound converted"));
        }
        "selector" | "urltest" | "fallback" | "loadbalance" => {
            report.unconverted(
                path,
                format!("outbound type '{kind}' is a Phase 2 policy group"),
            );
        }
        other => report.unconverted(path, format!("outbound type '{other}' is not converted")),
    }
    let _ = document;
}

fn convert_route_rule(
    value: &Value,
    document: &mut Document,
    report: &mut CompatReport,
    path: &str,
) {
    let outbound_raw = value
        .get("outbound")
        .and_then(Value::as_str)
        .unwrap_or("direct");
    let outbound = map_policy(outbound_raw);
    ensure_outbound(document, &outbound);
    if !document.outbounds.iter().any(|o| o.name == outbound) {
        report.unconverted(
            path,
            format!("route outbound '{outbound_raw}' was not imported"),
        );
        return;
    }

    let mut matchers = Vec::new();
    if let Some(domains) = string_list(value.get("domain")) {
        for domain in domains {
            matchers.push(Matcher::Domain(domain));
        }
    }
    if let Some(domains) = string_list(value.get("domain_suffix")) {
        for domain in domains {
            matchers.push(Matcher::DomainSuffix(domain));
        }
    }
    if let Some(domains) = string_list(value.get("domain_keyword")) {
        for domain in domains {
            matchers.push(Matcher::DomainKeyword(domain));
        }
    }
    if let Some(domains) = string_list(value.get("domain_regex")) {
        for domain in domains {
            matchers.push(Matcher::DomainRegex(domain));
        }
    }
    if let Some(cidrs) = string_list(value.get("ip_cidr")) {
        for cidr in cidrs {
            if cidr.contains(':') {
                matchers.push(Matcher::IpCidr6(cidr));
            } else {
                matchers.push(Matcher::IpCidr(cidr));
            }
        }
    }
    if let Some(ports) = value.get("port").and_then(Value::as_u64) {
        matchers.push(Matcher::DstPort(PortMatch::Single(ports as u16)));
    }
    if let Some(network) = value.get("network").and_then(Value::as_str) {
        matchers.push(Matcher::Protocol(network.to_ascii_lowercase()));
    }

    for key in value.as_object().map(|o| o.keys()).into_iter().flatten() {
        match key.as_str() {
            "domain" | "domain_suffix" | "domain_keyword" | "domain_regex" | "ip_cidr" | "port"
            | "network" | "outbound" => {}
            other => report.unconverted(
                format!("{path}.{other}"),
                format!("sing-box route field '{other}' is not converted"),
            ),
        }
    }

    if matchers.is_empty() {
        report.unconverted(path, "route rule had no Phase 1 matcher");
        return;
    }
    let matcher = if matchers.len() == 1 {
        matchers.remove(0)
    } else {
        Matcher::Or(matchers)
    };
    report.converted(path, "route rule converted");
    document.routing.rules.push(Rule {
        name: None,
        matcher,
        outbound,
    });
}

fn string_list(value: Option<&Value>) -> Option<Vec<String>> {
    let value = value?;
    if let Some(text) = value.as_str() {
        return Some(vec![text.to_string()]);
    }
    value.as_array().map(|items| {
        items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect()
    })
}
