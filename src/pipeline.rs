//! Orchestration: vendor selection, fetch/build/validate commands, manifest.

use crate::config::{Config, Vendor};
use crate::fetcher;
use crate::generators::{self, BlockData, Format};
use crate::sanitizer::{self, Policy};
use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Which vendors a command applies to.
#[derive(Debug, Clone)]
pub enum Selection {
    /// Vendors with `enabled = true` (default).
    Enabled,
    /// Every vendor in the config, including disabled ones.
    All,
    /// Explicit id list (overrides `enabled`).
    Vendors(Vec<String>),
}

/// Per-vendor (and combined) statistics recorded in `dist/manifest.json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct VendorStats {
    pub display_name: String,
    pub user_agents: Vec<String>,
    pub asns: Vec<String>,
    pub ipv4_count: usize,
    pub ipv6_count: usize,
    pub raw_prefix_count: usize,
    pub aggregated_prefix_count: usize,
    pub rejected: Vec<RejectedEntry>,
    /// Relative output path -> SHA-256 of file content.
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RejectedEntry {
    pub input: String,
    pub reason: String,
}

/// Build manifest with a content-stable timestamp: `generated_at` only
/// advances when generated file content actually changes, so daily sync
/// jobs produce no diff (and no commit) when upstream data is unchanged.
#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub content_hash: String,
    pub vendors: BTreeMap<String, VendorStats>,
    pub combined: VendorStats,
}

pub fn load_config(path: &Path) -> Result<Config> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let cfg: Config =
        toml::from_str(&text).with_context(|| format!("invalid TOML in {}", path.display()))?;
    cfg.validate()
        .with_context(|| format!("invalid config {}", path.display()))?;
    Ok(cfg)
}

pub fn run_validate(config_path: &Path) -> Result<()> {
    let cfg = load_config(config_path)?;
    let enabled = cfg.vendor.iter().filter(|v| v.enabled).count();
    println!(
        "config OK: {} vendors ({} enabled)",
        cfg.vendor.len(),
        enabled
    );
    Ok(())
}

fn select<'a>(cfg: &'a Config, selection: &Selection) -> Result<Vec<&'a Vendor>> {
    let picked: Vec<&Vendor> = match selection {
        Selection::All => cfg.vendor.iter().collect(),
        Selection::Enabled => cfg.vendor.iter().filter(|v| v.enabled).collect(),
        Selection::Vendors(ids) => {
            for id in ids {
                if !cfg.vendor.iter().any(|v| &v.id == id) {
                    bail!(
                        "unknown vendor '{id}' (known: {})",
                        cfg.vendor
                            .iter()
                            .map(|v| v.id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
            cfg.vendor.iter().filter(|v| ids.contains(&v.id)).collect()
        }
    };
    if picked.is_empty() {
        bail!("no vendors selected");
    }
    Ok(picked)
}

/// `fetch`: download every selected feed; a failing feed only warns and
/// keeps the previous snapshot.
pub fn run_fetch(
    config_path: &Path,
    snapshots_dir: &Path,
    vendors: Option<&[String]>,
) -> Result<()> {
    let cfg = load_config(config_path)?;
    let selection = match vendors {
        Some(v) => Selection::Vendors(v.to_vec()),
        None => Selection::Enabled,
    };
    let picked = select(&cfg, &selection)?;
    let agent = fetcher::agent()?;
    let mut ok = 0usize;
    let mut failed = 0usize;
    for vendor in picked {
        for feed in &vendor.ip_feeds {
            let path = fetcher::snapshot_path(snapshots_dir, &vendor.id, feed);
            match fetcher::fetch_feed(&agent, feed) {
                Ok(body) => match fetcher::write_snapshot(&path, &body) {
                    Ok(()) => {
                        println!("fetched [{}] {} -> {}", vendor.id, feed.url, path.display());
                        ok += 1;
                    }
                    Err(e) => {
                        eprintln!(
                            "warning: [{}] cannot write snapshot {}: {e:#}",
                            vendor.id,
                            path.display()
                        );
                        failed += 1;
                    }
                },
                Err(e) => {
                    eprintln!(
                        "warning: [{}] fetch failed for {} ({e:#}); keeping previous snapshot",
                        vendor.id, feed.url
                    );
                    failed += 1;
                }
            }
        }
    }
    println!("fetch complete: {ok} updated, {failed} failed");
    Ok(())
}

/// Collect raw prefix strings for one vendor: static CIDRs plus every feed.
/// Online: fetch, persist fresh snapshots, fall back to snapshots on failure.
/// Offline: read snapshots only. Missing/broken sources warn and are skipped.
fn collect_inputs(
    vendor: &Vendor,
    snapshots_dir: &Path,
    offline: bool,
    agent: Option<&ureq::Agent>,
) -> Vec<String> {
    let mut inputs = vendor.static_cidrs.clone();
    for feed in &vendor.ip_feeds {
        let path = fetcher::snapshot_path(snapshots_dir, &vendor.id, feed);
        if !offline {
            if let Some(agent) = agent {
                match fetcher::fetch_feed(agent, feed) {
                    Ok(body) => match fetcher::parse_feed(feed.kind, &body) {
                        Ok(entries) => {
                            if let Err(e) = fetcher::write_snapshot(&path, &body) {
                                eprintln!(
                                    "warning: [{}] cannot persist snapshot {}: {e:#}",
                                    vendor.id,
                                    path.display()
                                );
                            }
                            inputs.extend(entries);
                            continue;
                        }
                        Err(e) => eprintln!(
                            "warning: [{}] invalid feed {} ({e:#}); falling back to snapshot",
                            vendor.id, feed.url
                        ),
                    },
                    Err(e) => eprintln!(
                        "warning: [{}] fetch failed for {} ({e:#}); falling back to snapshot",
                        vendor.id, feed.url
                    ),
                }
            }
        }
        match fetcher::load_snapshot(&path) {
            Ok(body) => match fetcher::parse_feed(feed.kind, &body) {
                Ok(entries) => inputs.extend(entries),
                Err(e) => eprintln!(
                    "warning: [{}] snapshot {} invalid ({e:#}); skipping feed",
                    vendor.id,
                    path.display()
                ),
            },
            Err(e) => eprintln!(
                "warning: [{}] no usable snapshot for {} ({e:#}); skipping feed",
                vendor.id, feed.url
            ),
        }
    }
    inputs
}

fn write_outputs(
    data: &BlockData,
    formats: &[Format],
    dir: &Path,
    out_root: &Path,
) -> Result<BTreeMap<String, String>> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut files = BTreeMap::new();
    for format in formats {
        for (name, content) in generators::render(*format, data) {
            let path = dir.join(name);
            fs::write(&path, &content).with_context(|| format!("writing {}", path.display()))?;
            let rel = path
                .strip_prefix(out_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let sha = hex::encode(Sha256::digest(content.as_bytes()));
            files.insert(rel, sha);
        }
    }
    Ok(files)
}

fn count_family(networks: &[IpNet], v4: bool) -> usize {
    networks
        .iter()
        .filter(|n| matches!(n, IpNet::V4(_)) == v4)
        .count()
}

/// `build`: sanitize, aggregate and generate all selected outputs.
pub fn run_build(
    config_path: &Path,
    snapshots_dir: &Path,
    out_dir: &Path,
    selection: &Selection,
    formats: &[Format],
    offline: bool,
) -> Result<Manifest> {
    let cfg = load_config(config_path)?;
    let picked = select(&cfg, selection)?;
    let agent = if offline {
        None
    } else {
        Some(fetcher::agent()?)
    };
    let policy = Policy::default();

    let mut vendors = BTreeMap::new();
    let mut all_networks: Vec<IpNet> = Vec::new();
    let mut all_uas: Vec<String> = Vec::new();
    let mut all_asns: Vec<String> = Vec::new();
    let mut raw_total = 0usize;

    for vendor in &picked {
        let inputs = collect_inputs(vendor, snapshots_dir, offline, agent.as_ref());
        let clean = sanitizer::sanitize(&inputs, &policy);
        for r in &clean.rejected {
            eprintln!(
                "warning: [{}] rejected '{}': {}",
                vendor.id, r.input, r.reason
            );
        }
        let data = BlockData {
            id: vendor.id.clone(),
            display_name: vendor.display_name.clone(),
            user_agents: vendor.user_agents.clone(),
            networks: clean.networks.clone(),
        };
        let dir = out_dir.join("vendors").join(&vendor.id);
        let files = write_outputs(&data, formats, &dir, out_dir)?;
        vendors.insert(
            vendor.id.clone(),
            VendorStats {
                display_name: vendor.display_name.clone(),
                user_agents: vendor.user_agents.clone(),
                asns: vendor.asns.clone(),
                ipv4_count: count_family(&clean.networks, true),
                ipv6_count: count_family(&clean.networks, false),
                raw_prefix_count: clean.raw_count,
                aggregated_prefix_count: clean.networks.len(),
                rejected: clean
                    .rejected
                    .iter()
                    .map(|r| RejectedEntry {
                        input: r.input.clone(),
                        reason: r.reason.clone(),
                    })
                    .collect(),
                files,
            },
        );
        all_networks.extend(clean.networks);
        for ua in &vendor.user_agents {
            if !all_uas.contains(ua) {
                all_uas.push(ua.clone());
            }
        }
        for asn in &vendor.asns {
            if !all_asns.contains(asn) {
                all_asns.push(asn.clone());
            }
        }
        raw_total += clean.raw_count;
    }

    let combined = BlockData {
        id: "combined".to_string(),
        display_name: "Combined (selected vendors)".to_string(),
        user_agents: all_uas,
        networks: IpNet::aggregate(&all_networks),
    };
    let combined_dir = out_dir.join("combined");
    let combined_files = write_outputs(&combined, formats, &combined_dir, out_dir)?;
    let combined_stats = VendorStats {
        display_name: combined.display_name.clone(),
        user_agents: combined.user_agents.clone(),
        asns: all_asns,
        ipv4_count: count_family(&combined.networks, true),
        ipv6_count: count_family(&combined.networks, false),
        raw_prefix_count: raw_total,
        aggregated_prefix_count: combined.networks.len(),
        rejected: Vec::new(),
        files: combined_files,
    };

    let mut hash_input = String::new();
    for stats in vendors.values().chain(std::iter::once(&combined_stats)) {
        for (path, sha) in &stats.files {
            hash_input.push_str(path);
            hash_input.push(':');
            hash_input.push_str(sha);
            hash_input.push('\n');
        }
    }
    let content_hash = hex::encode(Sha256::digest(hash_input.as_bytes()));

    let mut manifest = Manifest {
        tool: "open-blocklist-sync".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: String::new(),
        content_hash,
        vendors,
        combined: combined_stats,
    };

    let manifest_path = out_dir.join("manifest.json");
    if let Ok(prev) = fs::read_to_string(&manifest_path) {
        if let Ok(prev) = serde_json::from_str::<Manifest>(&prev) {
            if prev.content_hash == manifest.content_hash && prev.version == manifest.version {
                manifest.generated_at = prev.generated_at;
            }
        }
    }
    if manifest.generated_at.is_empty() {
        manifest.generated_at =
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    }
    fs::create_dir_all(out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
    let mut json = serde_json::to_string_pretty(&manifest).context("serializing manifest")?;
    json.push('\n');
    fs::write(&manifest_path, json)
        .with_context(|| format!("writing {}", manifest_path.display()))?;

    println!(
        "built {} vendors ({} combined networks) -> {}",
        picked.len(),
        manifest.combined.aggregated_prefix_count,
        out_dir.display()
    );
    Ok(manifest)
}
