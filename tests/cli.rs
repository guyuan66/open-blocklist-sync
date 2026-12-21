//! End-to-end CLI tests. Strictly offline: only fixture snapshots are used.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_blocklist-sync");

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("obs-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new(BIN).args(args).output().unwrap()
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "command failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_args(tmp: &TempDir, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "build".to_string(),
        "--offline".to_string(),
        "--config".to_string(),
        fixtures()
            .join("vendors.toml")
            .to_string_lossy()
            .into_owned(),
        "--snapshots".to_string(),
        fixtures().join("snapshots").to_string_lossy().into_owned(),
        "--out".to_string(),
        tmp.0.to_string_lossy().into_owned(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

#[test]
fn offline_build_all_generates_every_format_and_manifest() {
    let tmp = TempDir::new("all");
    assert_ok(&run(build_args(&tmp, &["--all"])));

    for vendor in ["test-a", "test-b"] {
        let dir = tmp.0.join("vendors").join(vendor);
        for file in [
            "blocklist.nft",
            "ips.txt",
            "ip-rule.txt",
            "ua-rule.txt",
            "ips.conf",
            "user-agents.conf",
            "blocklist.caddy",
            "robots.txt",
        ] {
            assert!(dir.join(file).is_file(), "missing {vendor}/{file}");
        }
    }

    let nft = fs::read_to_string(tmp.0.join("vendors/test-a/blocklist.nft")).unwrap();
    assert!(nft.contains("type ipv4_addr;"));
    assert!(nft.contains("flags interval;"));
    assert!(nft.contains("8.8.8.0/23")); // adjacent /24s aggregated

    let nginx = fs::read_to_string(tmp.0.join("vendors/test-b/ips.conf")).unwrap();
    assert!(nginx.contains("deny 1.1.1.0/24;"));
    assert!(!nginx.contains("deny 10.0.0.0/8;")); // bogon filtered
    assert!(!nginx.contains("deny 0.0.0.0/0;")); // over-broad rejected

    let caddy = fs::read_to_string(tmp.0.join("combined/blocklist.caddy")).unwrap();
    assert!(caddy.contains("remote_ip"));
    assert!(caddy.contains("header_regexp User-Agent"));

    let robots = fs::read_to_string(tmp.0.join("combined/robots.txt")).unwrap();
    for ua in ["AlphaBot", "BetaBot", "BetaBot-User"] {
        assert!(robots.contains(&format!("User-agent: {ua}\nDisallow: /")));
    }

    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(tmp.0.join("manifest.json")).unwrap()).unwrap();
    let a = &manifest["vendors"]["test-a"];
    assert_eq!(a["raw_prefix_count"], 5);
    assert_eq!(a["aggregated_prefix_count"], 3);
    assert_eq!(a["ipv4_count"], 2);
    assert_eq!(a["ipv6_count"], 1);
    assert_eq!(a["rejected"].as_array().unwrap().len(), 0);
    let b = &manifest["vendors"]["test-b"];
    assert_eq!(b["raw_prefix_count"], 3);
    assert_eq!(b["aggregated_prefix_count"], 1);
    assert_eq!(b["rejected"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["combined"]["aggregated_prefix_count"], 4);
    let sha = a["files"]["vendors/test-a/blocklist.nft"].as_str().unwrap();
    assert_eq!(sha.len(), 64);
}

#[test]
fn default_selection_uses_enabled_vendors_only() {
    let tmp = TempDir::new("enabled");
    assert_ok(&run(build_args(&tmp, &[])));
    assert!(tmp.0.join("vendors/test-a").is_dir());
    assert!(!tmp.0.join("vendors/test-b").exists());
}

#[test]
fn explicit_vendors_override_enabled_and_formats_subset_works() {
    let tmp = TempDir::new("subset");
    assert_ok(&run(build_args(
        &tmp,
        &["--vendors", "test-b", "--formats", "robots"],
    )));
    assert!(tmp.0.join("vendors/test-b/robots.txt").is_file());
    assert!(!tmp.0.join("vendors/test-b/blocklist.nft").exists());
    assert!(!tmp.0.join("vendors/test-a").exists());
}

#[test]
fn rebuild_with_unchanged_data_keeps_timestamp() {
    let tmp = TempDir::new("stable");
    assert_ok(&run(build_args(&tmp, &["--all"])));
    let first = fs::read_to_string(tmp.0.join("manifest.json")).unwrap();
    assert_ok(&run(build_args(&tmp, &["--all"])));
    let second = fs::read_to_string(tmp.0.join("manifest.json")).unwrap();
    assert_eq!(first, second);
}

#[test]
fn validate_accepts_good_and_rejects_bad_config() {
    let good = fixtures().join("vendors.toml");
    let out = run(["validate", "--config", good.to_str().unwrap()]);
    assert_ok(&out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("config OK"));

    let bad = fixtures().join("bad-vendors.toml");
    let out = run(["validate", "--config", bad.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("duplicate"));
}

#[test]
fn unknown_vendor_is_an_error() {
    let tmp = TempDir::new("unknown");
    let out = run(build_args(&tmp, &["--vendors", "nope"]));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown vendor"));
}

#[test]
fn shipped_config_validates_and_builds_offline() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = root.join("config/vendors.toml");
    let snapshots = root.join("data/snapshots");

    let out = run(["validate", "--config", config.to_str().unwrap()]);
    assert_ok(&out);

    let tmp = TempDir::new("shipped");
    let out = run([
        "build",
        "--all",
        "--offline",
        "--config",
        config.to_str().unwrap(),
        "--snapshots",
        snapshots.to_str().unwrap(),
        "--out",
        tmp.0.to_str().unwrap(),
    ]);
    assert_ok(&out);

    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(tmp.0.join("manifest.json")).unwrap()).unwrap();
    let vendors = manifest["vendors"].as_object().unwrap();
    assert_eq!(vendors.len(), 14);
    for id in [
        "amazon",
        "common-crawl",
        "cohere",
        "duckduckgo",
        "mistral",
        "diffbot",
        "omgili",
    ] {
        assert!(vendors.contains_key(id), "missing vendor {id}");
    }
    // DuckDuckGo ships a real snapshot subset, so it must yield networks.
    assert!(
        manifest["vendors"]["duckduckgo"]["aggregated_prefix_count"]
            .as_u64()
            .unwrap()
            > 0
    );
    // Anthropic keeps its legacy/observed tokens.
    let uas: Vec<&str> = manifest["vendors"]["anthropic"]["user_agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(uas.contains(&"anthropic-ai"));
    assert!(uas.contains(&"Claude-Web"));
    // Meta carries its reference ASN.
    let asns: Vec<&str> = manifest["vendors"]["meta"]["asns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(asns.contains(&"AS32934"));
}
