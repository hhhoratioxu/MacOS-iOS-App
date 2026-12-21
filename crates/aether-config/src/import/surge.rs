use super::common::*;
use crate::document::*;
use crate::error::ConfigError;
use crate::import::{CompatReport, ImportSource};
use std::collections::BTreeMap;

pub fn import(text: &str) -> Result<(Document, CompatReport), ConfigError> {
    let mut report = CompatReport::new(ImportSource::Surge);
    let mut document = blank_document("imported-surge");
    let mut section = String::new();
    let mut sections: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();

    for (idx, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim().to_string();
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

    for (name, _) in &sections {
        match name.as_str() {
            "general" | "proxy" | "rule" | "proxy group" | "host" => {}
            other if !other.is_empty() => report.unconverted(
                format!("[{other}]"),
                "Surge section is outside Phase 1 import",
            ),
            _ => {}
        }
    }

    if let Some(lines) = sections.get("general") {
        for (line_no, line) in lines {
            let path = format!("General:{line_no}");
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim().to_ascii_lowercase();
                match key.as_str() {
                    "http-listen" | "socks5-listen" | "skip-proxy" | "dns-server" | "loglevel" => {
                        report.unconverted(
                            path,
                            format!("General key '{key}' = '{value}' is not copied into the native profile"),
                        );
                    }
                    other => {
                        report.unconverted(path, format!("General key '{other}' is not converted"))
                    }
                }
            } else {
                report.unconverted(path, "unparsed General line");
            }
        }
    }

    if let Some(lines) = sections.get("proxy") {
        for (line_no, line) in lines {
            let path = format!("Proxy:{line_no}");
            let Some((name, spec)) = line.split_once('=') else {
                report.unconverted(path, "expected 'Name = type, host, port'");
                continue;
            };
            if let Some(outbound) =
                parse_proxy_assignment(name.trim(), spec.trim(), &mut report, &path)
            {
                document.outbounds.push(outbound);
            }
        }
    }

    if let Some(lines) = sections.get("proxy group") {
        for (line_no, line) in lines {
            report.unconverted(
                format!("Proxy Group:{line_no}"),
                format!("policy groups are Phase 2; line not converted: {line}"),
            );
        }
    }

    if let Some(lines) = sections.get("host") {
        for (line_no, _) in lines {
            report.unconverted(
                format!("Host:{line_no}"),
                "static hosts belong to the Phase 2 DNS engine",
            );
        }
    }

    if let Some(lines) = sections.get("rule") {
        for (line_no, line) in lines {
            let path = format!("Rule:{line_no}");
            if let Some(rule) = parse_rule_line(line, &mut report, &path) {
                ensure_outbound(&mut document, &rule.outbound);
                if !document.outbounds.iter().any(|o| o.name == rule.outbound) {
                    report.unconverted(
                        path.clone(),
                        format!(
                            "rule points at '{}', which was not imported as a Phase 1 outbound",
                            rule.outbound
                        ),
                    );
                    continue;
                }
                document.routing.rules.push(rule);
            }
        }
    }

    add_default_listeners(&mut document);
    apply_final_rule(&mut document);
    supported_listener_note(&mut report);
    Ok((document, report))
}

fn strip_comment(line: &str) -> &str {
    let mut cut = line.len();
    if let Some(idx) = line.find('#') {
        cut = cut.min(idx);
    }
    if let Some(idx) = line.find(';') {
        cut = cut.min(idx);
    }
    &line[..cut]
}

fn add_default_listeners(document: &mut Document) {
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
}
