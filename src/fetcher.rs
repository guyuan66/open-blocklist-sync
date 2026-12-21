//! Feed download, parsing and local snapshot persistence.

use crate::config::{Feed, FeedKind};
use anyhow::{Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Deterministic snapshot location: `<dir>/<vendor>/<sha256(url)[0..16]>.<ext>`.
pub fn snapshot_path(snapshots_dir: &Path, vendor_id: &str, feed: &Feed) -> PathBuf {
    let digest = Sha256::digest(feed.url.as_bytes());
    let ext = match feed.kind {
        FeedKind::JsonPrefixes => "json",
        FeedKind::PlainCidr => "txt",
    };
    snapshots_dir
        .join(vendor_id)
        .join(format!("{}.{}", hex::encode(&digest[..8]), ext))
}

/// Parse a feed body into raw prefix strings (no validation yet).
pub fn parse_feed(kind: FeedKind, body: &str) -> Result<Vec<String>> {
    match kind {
        FeedKind::JsonPrefixes => {
            #[derive(Deserialize)]
            struct Doc {
                #[serde(default)]
                prefixes: Vec<Prefix>,
            }
            #[derive(Deserialize)]
            struct Prefix {
                #[serde(default, rename = "ipv4Prefix")]
                ipv4: Option<String>,
                #[serde(default, rename = "ipv6Prefix")]
                ipv6: Option<String>,
            }
            let doc: Doc = serde_json::from_str(body).context("invalid JSON prefixes document")?;
            let mut out = Vec::new();
            for p in doc.prefixes {
                if let Some(v) = p.ipv4 {
                    out.push(v);
                }
                if let Some(v) = p.ipv6 {
                    out.push(v);
                }
            }
            Ok(out)
        }
        FeedKind::PlainCidr => Ok(body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect()),
    }
}

/// Shared HTTP agent: rustls TLS, connect + overall timeouts.
pub fn agent() -> Result<ureq::Agent> {
    Ok(ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("open-blocklist-sync/", env!("CARGO_PKG_VERSION")))
        .build())
}

/// Download one feed and verify it parses before returning the body.
pub fn fetch_feed(agent: &ureq::Agent, feed: &Feed) -> Result<String> {
    let body = agent
        .get(&feed.url)
        .call()
        .with_context(|| format!("GET {}", feed.url))?
        .into_string()
        .with_context(|| format!("reading response body of {}", feed.url))?;
    parse_feed(feed.kind, &body)
        .with_context(|| format!("parsing {} as {:?}", feed.url, feed.kind))?;
    Ok(body)
}

/// Persist a snapshot atomically (tmp file + rename).
pub fn write_snapshot(path: &Path, body: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating snapshot directory {}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, body).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}

/// Read a previously stored snapshot.
pub fn load_snapshot(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("reading snapshot {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(url: &str, kind: FeedKind) -> Feed {
        Feed {
            url: url.to_string(),
            kind,
        }
    }

    #[test]
    fn parses_json_prefixes_both_families() {
        let body = r#"{"creationTime":"2026-01-01T00:00:00Z","prefixes":[
            {"ipv4Prefix":"8.8.8.0/24"},
            {"ipv6Prefix":"2001:4860:4801::/64"},
            {"ipv4Prefix":"1.1.1.0/24","ipv6Prefix":"2606:4700::/48"}
        ]}"#;
        let out = parse_feed(FeedKind::JsonPrefixes, body).unwrap();
        assert_eq!(
            out,
            vec![
                "8.8.8.0/24",
                "2001:4860:4801::/64",
                "1.1.1.0/24",
                "2606:4700::/48"
            ]
        );
    }

    #[test]
    fn json_without_prefixes_is_empty_not_error() {
        let out = parse_feed(FeedKind::JsonPrefixes, "{}").unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn invalid_json_is_error() {
        assert!(parse_feed(FeedKind::JsonPrefixes, "not json").is_err());
        assert!(parse_feed(FeedKind::JsonPrefixes, r#"{"prefixes":"nope"}"#).is_err());
    }

    #[test]
    fn plain_cidr_skips_comments_and_blanks() {
        let body = "# comment\n8.8.8.0/24\n\n  1.1.1.0/24  \n# trailing\n";
        let out = parse_feed(FeedKind::PlainCidr, body).unwrap();
        assert_eq!(out, vec!["8.8.8.0/24", "1.1.1.0/24"]);
    }

    #[test]
    fn snapshot_path_is_deterministic_and_typed() {
        let dir = Path::new("snapshots");
        let j = snapshot_path(
            dir,
            "v",
            &feed("https://example.invalid/a", FeedKind::JsonPrefixes),
        );
        let t = snapshot_path(
            dir,
            "v",
            &feed("https://example.invalid/a", FeedKind::PlainCidr),
        );
        assert_eq!(
            j,
            snapshot_path(
                dir,
                "v",
                &feed("https://example.invalid/a", FeedKind::JsonPrefixes)
            )
        );
        assert_eq!(j.parent().unwrap(), Path::new("snapshots/v"));
        assert_eq!(j.extension().unwrap(), "json");
        assert_eq!(t.extension().unwrap(), "txt");
        assert_eq!(j.file_stem(), t.file_stem());
        let other = snapshot_path(
            dir,
            "v",
            &feed("https://example.invalid/b", FeedKind::JsonPrefixes),
        );
        assert_ne!(j.file_stem(), other.file_stem());
    }
}
