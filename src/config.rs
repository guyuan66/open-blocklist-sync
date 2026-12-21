//! Declarative vendor configuration (`config/vendors.toml`).

use crate::sanitizer::parse_entry;
use anyhow::{bail, Result};
use serde::Deserialize;
use std::collections::HashSet;

/// Root of the TOML configuration: a list of `[[vendor]]` blocks.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub vendor: Vec<Vendor>,
}

/// One neutrally described vendor / crawler family.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vendor {
    pub id: String,
    pub display_name: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub user_agents: Vec<String>,
    #[serde(default)]
    pub ip_feeds: Vec<Feed>,
    #[serde(default)]
    pub asns: Vec<String>,
    #[serde(default)]
    pub static_cidrs: Vec<String>,
    #[serde(default)]
    pub source_docs: Vec<String>,
}

fn default_enabled() -> bool {
    true
}

/// An official IP-range feed and its wire format.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Feed {
    pub url: String,
    #[serde(rename = "type")]
    pub kind: FeedKind,
}

/// Supported feed formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    /// JSON document with `prefixes[].ipv4Prefix` / `prefixes[].ipv6Prefix`.
    JsonPrefixes,
    /// Plain text, one CIDR per line (`#` comments allowed).
    PlainCidr,
}

impl Config {
    /// Structural validation; returns every problem found in one message.
    pub fn validate(&self) -> Result<()> {
        let mut errors = Vec::new();
        if self.vendor.is_empty() {
            errors.push("no [[vendor]] blocks defined".to_string());
        }
        let mut seen = HashSet::new();
        for v in &self.vendor {
            if !valid_id(&v.id) {
                errors.push(format!(
                    "vendor '{}': id must be lowercase kebab-case ([a-z0-9-])",
                    v.id
                ));
            }
            if v.id == "combined" {
                errors.push("vendor id 'combined' is reserved for the merged output".to_string());
            }
            if !seen.insert(v.id.as_str()) {
                errors.push(format!("duplicate vendor id '{}'", v.id));
            }
            if v.display_name.trim().is_empty() {
                errors.push(format!("vendor '{}': display_name must not be empty", v.id));
            }
            for ua in &v.user_agents {
                if ua.trim().is_empty() {
                    errors.push(format!("vendor '{}': empty user_agents entry", v.id));
                }
            }
            for feed in &v.ip_feeds {
                if !feed.url.starts_with("https://") {
                    errors.push(format!(
                        "vendor '{}': feed URL must use https: {}",
                        v.id, feed.url
                    ));
                }
            }
            for asn in &v.asns {
                if !valid_asn(asn) {
                    errors.push(format!(
                        "vendor '{}': invalid ASN '{asn}' (expected AS<number>)",
                        v.id
                    ));
                }
            }
            for cidr in &v.static_cidrs {
                if parse_entry(cidr).is_err() {
                    errors.push(format!("vendor '{}': invalid static CIDR '{cidr}'", v.id));
                }
            }
            if v.user_agents.is_empty() && v.ip_feeds.is_empty() && v.static_cidrs.is_empty() {
                errors.push(format!(
                    "vendor '{}': define at least one user_agent, ip_feed or static_cidr",
                    v.id
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("{}", errors.join("; "))
        }
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && !id.ends_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_asn(asn: &str) -> bool {
    asn.strip_prefix("AS")
        .map(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
[[vendor]]
id = "demo"
display_name = "Demo"
user_agents = ["DemoBot"]
"#;

    #[test]
    fn parses_minimal_config_with_defaults() {
        let cfg: Config = toml::from_str(MINIMAL).unwrap();
        assert!(cfg.vendor[0].enabled);
        assert!(cfg.vendor[0].ip_feeds.is_empty());
        cfg.validate().unwrap();
    }

    #[test]
    fn parses_feed_kinds() {
        let text = MINIMAL.to_string()
            + "\n[[vendor.ip_feeds]]\nurl = \"https://example.invalid/a.json\"\ntype = \"json_prefixes\"\n"
            + "\n[[vendor.ip_feeds]]\nurl = \"https://example.invalid/b.txt\"\ntype = \"plain_cidr\"\n";
        let cfg: Config = toml::from_str(&text).unwrap();
        assert_eq!(cfg.vendor[0].ip_feeds[0].kind, FeedKind::JsonPrefixes);
        assert_eq!(cfg.vendor[0].ip_feeds[1].kind, FeedKind::PlainCidr);
        cfg.validate().unwrap();
    }

    #[test]
    fn rejects_duplicate_ids() {
        let cfg: Config = toml::from_str(&(MINIMAL.to_string() + MINIMAL)).unwrap();
        assert!(cfg
            .validate()
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
    }

    #[test]
    fn rejects_bad_asn_and_http_feed() {
        let text = r#"
[[vendor]]
id = "demo"
display_name = "Demo"
user_agents = ["DemoBot"]
asns = ["15169"]
[[vendor.ip_feeds]]
url = "http://example.invalid/a.json"
type = "json_prefixes"
"#;
        let cfg: Config = toml::from_str(text).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("invalid ASN"));
        assert!(err.contains("https"));
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = MINIMAL.to_string() + "bogus = 1\n";
        assert!(toml::from_str::<Config>(&text).is_err());
    }
}
