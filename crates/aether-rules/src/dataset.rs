use crate::RuleError;
use aether_config::Document;
use ipnet::IpNet;
use std::fs;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, Default)]
pub struct Datasets {
    pub geoip: Vec<(IpNet, String)>,
    pub geosite: Vec<(String, String, bool)>,
    pub asn: Vec<(IpNet, u32)>,
}

impl Datasets {
    pub fn load(document: &Document) -> Result<Self, RuleError> {
        let mut data = Self::default();
        if let Some(path) = &document.datasets.geoip {
            data.geoip = read_pairs(path)?
                .into_iter()
                .map(|(a, b)| {
                    let net = IpNet::from_str(&a)
                        .map_err(|err| RuleError::Compile(format!("geoip {path}: {err}")))?;
                    Ok((net, b.to_ascii_uppercase()))
                })
                .collect::<Result<Vec<_>, RuleError>>()?;
        }
        if let Some(path) = &document.datasets.geosite {
            data.geosite = read_pairs(path)?
                .into_iter()
                .map(|(name, category)| {
                    let suffix = name.starts_with('.') || name.starts_with("*.");
                    let cleaned = name
                        .trim_start_matches("*.")
                        .trim_start_matches('.')
                        .to_ascii_lowercase();
                    (cleaned, category.to_ascii_lowercase(), suffix || true)
                })
                .collect();
        }
        if let Some(path) = &document.datasets.asn {
            data.asn = read_pairs(path)?
                .into_iter()
                .map(|(a, b)| {
                    let net = IpNet::from_str(&a)
                        .map_err(|err| RuleError::Compile(format!("asn {path}: {err}")))?;
                    let asn = b
                        .trim_start_matches("AS")
                        .trim_start_matches("as")
                        .parse::<u32>()
                        .map_err(|err| RuleError::Compile(format!("asn {path}: {err}")))?;
                    Ok((net, asn))
                })
                .collect::<Result<Vec<_>, RuleError>>()?;
        }
        Ok(data)
    }

    pub fn country_of(&self, ip: IpAddr) -> Option<&str> {
        self.geoip
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, country)| country.as_str())
    }

    pub fn site_match(&self, host: &str, category: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let category = category.to_ascii_lowercase();
        self.geosite.iter().any(|(name, cat, _)| {
            cat == &category && (host == *name || host.ends_with(&format!(".{name}")))
        })
    }

    pub fn asn_of(&self, ip: IpAddr) -> Option<u32> {
        self.asn
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, asn)| *asn)
    }
}

fn read_pairs(path: &str) -> Result<Vec<(String, String)>, RuleError> {
    let text = fs::read_to_string(path)
        .map_err(|err| RuleError::Compile(format!("cannot read dataset {path}: {err}")))?;
    let mut rows = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((a, b)) = line.split_once(',') else {
            return Err(RuleError::Compile(format!(
                "dataset {path} line {} must be 'left,right'",
                idx + 1
            )));
        };
        rows.push((a.trim().to_string(), b.trim().to_string()));
    }
    Ok(rows)
}
