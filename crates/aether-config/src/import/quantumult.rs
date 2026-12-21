use super::common::*;
use crate::document::*;
use crate::error::ConfigError;
use crate::import::{CompatReport, ImportSource};
use std::collections::BTreeMap;

pub fn import(text: &str) -> Result<(Document, CompatReport), ConfigError> {
    let mut report = CompatReport::new(ImportSource::QuantumultX);
    let mut document = blank_document("imported-quantumult-x");
    let mut section = String::new();
    let mut sections: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        sections
            .entry(section.clone())
            .or_default()
            .push((idx + 1, line));
    }

    for name in sections.keys() {
        match name.as_str() {
            "general" | "server_local" | "filter_local" | "dns" | "policy" => {}
            other if !other.is_empty() => report.unconverted(
                format!("[{other}]"),
                "Quantumult X section is outside Phase 1 import",
            ),
            _ => {}
        }
    }

    if let Some(lines) = sections.get("server_local") {
        for (line_no, line) in lines {
            let path = format!("server_local:{line_no}");
            convert_server(line, &mut document, &mut report, &path);
        }
    }
    if let Some(lines) = sections.get("server_remote") {
        for (line_no, _) in lines {
            report.unconverted(
                format!("server_remote:{line_no}"),
                "remote server resources are Phase 2 subscription work",
            );
        }
    }
    if let Some(lines) = sections.get("policy") {
        for (line_no, line) in lines {
            report.unconverted(
                format!("policy:{line_no}"),
                format!("policy groups are Phase 2: {line}"),
            );
        }
    }
    if let Some(lines) = sections.get("dns") {
        for (line_no, _) in lines {
            report.unconverted(
                format!("dns:{line_no}"),
                "DNS lines belong to the Phase 2 DNS engine",
            );
        }
    }
    if let Some(lines) = sections.get("filter_local") {
        for (line_no, line) in lines {
            let path = format!("filter_local:{line_no}");
            convert_filter(line, &mut document, &mut report, &path);
        }
    }
    if let Some(lines) = sections.get("filter_remote") {
        for (line_no, _) in lines {
            report.unconverted(
                format!("filter_remote:{line_no}"),
                "remote filters are Phase 2",
            );
        }
    }
    if let Some(lines) = sections.get("rewrite_local") {
        for (line_no, _) in lines {
            report.unconverted(format!("rewrite_local:{line_no}"), "rewrite is Phase 3");
        }
    }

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
    apply_final_rule(&mut document);
    supported_listener_note(&mut report);
    Ok((document, report))
}

fn convert_server(line: &str, document: &mut Document, report: &mut CompatReport, path: &str) {
    let Some((kind, rest)) = line.split_once('=') else {
        report.unconverted(path, "expected type=host:port");
        return;
    };
    let kind = kind.trim().to_ascii_lowercase();
    let mut fields = rest.split(',').map(str::trim);
    let endpoint = fields.next().unwrap_or("");
    let mut tag = None;
    let mut username = None;
    let mut password = None;
    let mut extras = Vec::new();
    for field in fields {
        if let Some((k, v)) = field.split_once('=') {
            match k.trim() {
                "tag" => tag = Some(v.trim().to_string()),
                "username" => username = Some(v.trim().to_string()),
                "password" => password = Some(v.trim().to_string()),
                other => extras.push(other.to_string()),
            }
        } else {
            extras.push(field.to_string());
        }
    }
    let Some(name) = tag else {
        report.unconverted(path, "server line has no tag");
        return;
    };
    if kind != "socks5" && kind != "http" {
        report.unconverted(
            path,
            format!("server type '{kind}' is not a Phase 1 outbound"),
        );
        return;
    }
    let Some((host, port_text)) = endpoint.rsplit_once(':') else {
        report.unconverted(path, "server endpoint must be host:port");
        return;
    };
    let Ok(port) = port_text.parse::<u16>() else {
        report.unconverted(path, "server port is invalid");
        return;
    };
    for extra in extras {
        report.unconverted(
            format!("{path}.{extra}"),
            "Quantumult X server option is not converted",
        );
    }
    let auth = match (username, password) {
        (Some(username), Some(password)) => Some(Auth { username, password }),
        (None, None) => None,
        _ => {
            report.unconverted(path, "server auth needs both username and password");
            None
        }
    };
    let protocol = if kind == "socks5" {
        OutboundProtocol::Socks5
    } else {
        OutboundProtocol::Http
    };
    report.converted(path, format!("server '{name}' converted"));
    document.outbounds.push(Outbound::proxy(
        name,
        protocol,
        host.to_string(),
        port,
        auth,
    ));
}

fn convert_filter(line: &str, document: &mut Document, report: &mut CompatReport, path: &str) {
    let parts = split_csv(line);
    if parts.len() < 2 {
        report.unconverted(path, "filter line is too short");
        return;
    }
    let kind = parts[0].to_ascii_lowercase();
    let (matcher, policy) = match kind.as_str() {
        "final" => (Matcher::Final, parts[1]),
        "host" if parts.len() >= 3 => (Matcher::Domain(parts[1].into()), parts[2]),
        "host-suffix" if parts.len() >= 3 => (Matcher::DomainSuffix(parts[1].into()), parts[2]),
        "host-keyword" if parts.len() >= 3 => (Matcher::DomainKeyword(parts[1].into()), parts[2]),
        "host-regex" | "host-wildcard" if parts.len() >= 3 => {
            if kind == "host-wildcard" {
                report.unconverted(
                    path,
                    "host-wildcard is not converted; use domain-regex in the native profile",
                );
                return;
            }
            (Matcher::DomainRegex(parts[1].into()), parts[2])
        }
        "ip-cidr" | "ip6-cidr" if parts.len() >= 3 => {
            let matcher = if parts[1].contains(':') || kind == "ip6-cidr" {
                Matcher::IpCidr6(parts[1].into())
            } else {
                Matcher::IpCidr(parts[1].into())
            };
            (matcher, parts[2])
        }
        "geoip" if parts.len() >= 3 => {
            report.warn(path, "geoip preserved; local dataset required");
            (Matcher::Geoip(parts[1].to_ascii_uppercase()), parts[2])
        }
        "user-agent" if parts.len() >= 3 => (Matcher::UserAgent(parts[1].into()), parts[2]),
        other => {
            report.unconverted(path, format!("filter type '{other}' is not converted"));
            return;
        }
    };
    let outbound = map_policy(policy);
    ensure_outbound(document, &outbound);
    if !document.outbounds.iter().any(|o| o.name == outbound) {
        report.unconverted(
            path,
            format!("filter policy '{policy}' was not imported as a Phase 1 outbound"),
        );
        return;
    }
    report.converted(path, format!("{kind} converted"));
    document.routing.rules.push(Rule {
        name: None,
        matcher,
        outbound,
    });
}
