//! Core anti-collateral-damage validation: strict CIDR parsing, bogon
//! filtering, prefix-width limits and aggregation.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Width limits for accepted prefixes (reject anything broader).
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// Minimum accepted IPv4 prefix length (default /16).
    pub min_v4_prefix: u8,
    /// Minimum accepted IPv6 prefix length (default /32).
    pub min_v6_prefix: u8,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_v4_prefix: 16,
            min_v6_prefix: 32,
        }
    }
}

/// One rejected input with a machine-readable reason.
#[derive(Debug, Clone)]
pub struct Rejection {
    pub input: String,
    pub reason: String,
}

/// Result of sanitizing a batch of raw inputs.
#[derive(Debug, Clone)]
pub struct Sanitized {
    /// Aggregated, deduplicated, sorted public networks.
    pub networks: Vec<IpNet>,
    /// Number of raw inputs before validation.
    pub raw_count: usize,
    /// Inputs rejected by parsing, width limits or bogon filtering.
    pub rejected: Vec<Rejection>,
}

/// Strictly parse one CIDR (or bare IP, promoted to a host route).
pub fn parse_entry(input: &str) -> Result<IpNet, String> {
    let trimmed = input.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return Ok(match addr {
            IpAddr::V4(a) => IpNet::V4(Ipv4Net::from(a)),
            IpAddr::V6(a) => IpNet::V6(Ipv6Net::from(a)),
        });
    }
    Err("not a valid CIDR or IP address".to_string())
}

/// Parse, filter and aggregate a batch of raw prefix strings.
pub fn sanitize(inputs: &[String], policy: &Policy) -> Sanitized {
    let mut networks = Vec::new();
    let mut rejected = Vec::new();
    for input in inputs {
        match parse_entry(input) {
            Ok(net) => match reject_reason(&net, policy) {
                Some(reason) => rejected.push(Rejection {
                    input: input.clone(),
                    reason,
                }),
                None => networks.push(net),
            },
            Err(reason) => rejected.push(Rejection {
                input: input.clone(),
                reason,
            }),
        }
    }
    let networks = IpNet::aggregate(&networks);
    Sanitized {
        networks,
        raw_count: inputs.len(),
        rejected,
    }
}

fn reject_reason(net: &IpNet, policy: &Policy) -> Option<String> {
    let (first, last) = match net {
        IpNet::V4(v4) => {
            if v4.prefix_len() < policy.min_v4_prefix {
                return Some(format!(
                    "prefix too broad: /{} (minimum /{})",
                    v4.prefix_len(),
                    policy.min_v4_prefix
                ));
            }
            (
                IpAddr::V4(v4.network()),
                IpAddr::V4(last_v4(v4.network(), v4.prefix_len())),
            )
        }
        IpNet::V6(v6) => {
            if v6.prefix_len() < policy.min_v6_prefix {
                return Some(format!(
                    "prefix too broad: /{} (minimum /{})",
                    v6.prefix_len(),
                    policy.min_v6_prefix
                ));
            }
            (
                IpAddr::V6(v6.network()),
                IpAddr::V6(last_v6(v6.network(), v6.prefix_len())),
            )
        }
    };
    let bogon = |addr: &IpAddr| match addr {
        IpAddr::V4(a) => is_bogon_v4(*a),
        IpAddr::V6(a) => is_bogon_v6(*a),
    };
    if bogon(&first) || bogon(&last) {
        return Some("non-public (bogon) address range".to_string());
    }
    None
}

fn last_v4(network: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let host_bits = 32 - u32::from(prefix_len);
    let mask = if host_bits == 0 {
        0
    } else {
        (1u32 << host_bits) - 1
    };
    Ipv4Addr::from(u32::from(network) | mask)
}

fn last_v6(network: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let host_bits = 128 - u32::from(prefix_len);
    let mask = if host_bits == 0 {
        0
    } else {
        (1u128 << host_bits) - 1
    };
    Ipv6Addr::from(u128::from(network) | mask)
}

/// Private, loopback, link-local, reserved, documentation and multicast IPv4.
fn is_bogon_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_multicast()
        || a.is_broadcast()
        || o[0] == 0 // "this network" 0.0.0.0/8
        || o[0] >= 240 // reserved 240.0.0.0/4 (incl. broadcast)
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) // 192.0.0.0/24, TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking 198.18.0.0/15
}

/// Unspecified, loopback, ULA, link/site-local, multicast, documentation and
/// IPv4-mapped IPv6.
fn is_bogon_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    a.is_unspecified()
        || a.is_loopback()
        || a.to_ipv4_mapped().is_some() // ::ffff:0:0/96
        || (s[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
        || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (s[0] & 0xffc0) == 0xfec0 // deprecated site-local fec0::/10
        || (s[0] & 0xff00) == 0xff00 // multicast ff00::/8
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_v4_and_v6_cidrs() {
        let out = sanitize(
            &strings(&["8.8.8.0/24", "2001:4860:4801::/64"]),
            &Policy::default(),
        );
        assert!(out.rejected.is_empty());
        assert_eq!(out.networks.len(), 2);
    }

    #[test]
    fn rejects_garbage() {
        let out = sanitize(
            &strings(&["not-an-ip", "999.1.1.1/24", "1.2.3.4/33", ""]),
            &Policy::default(),
        );
        assert_eq!(out.rejected.len(), 4);
        assert!(out.networks.is_empty());
    }

    #[test]
    fn bare_ip_becomes_host_route() {
        let out = sanitize(&strings(&["8.8.8.8", "2001:4860::1"]), &Policy::default());
        assert!(out.rejected.is_empty());
        assert_eq!(out.networks[0].to_string(), "8.8.8.8/32");
        assert_eq!(out.networks[1].to_string(), "2001:4860::1/128");
    }

    #[test]
    fn filters_v4_bogons() {
        let out = sanitize(
            &strings(&[
                "10.0.0.0/16",
                "172.16.0.0/16",
                "192.168.0.0/16",
                "127.0.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/24",
                "100.64.0.0/16",
                "192.0.2.0/24",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "198.18.0.0/16",
                "240.0.0.0/16",
                "0.0.0.0/16",
                "8.8.8.0/24",
            ]),
            &Policy::default(),
        );
        assert_eq!(out.networks.len(), 1);
        assert_eq!(out.networks[0].to_string(), "8.8.8.0/24");
        assert_eq!(out.rejected.len(), 13);
    }

    #[test]
    fn filters_v6_bogons() {
        let out = sanitize(
            &strings(&[
                "::1/128",
                "::/128",
                "fe80::/64",
                "fc00::/64",
                "fd12:3456::/64",
                "ff02::/64",
                "2001:db8::/32",
                "::ffff:8.8.8.8/128",
                "2001:4860:4801::/64",
            ]),
            &Policy::default(),
        );
        assert_eq!(out.networks.len(), 1);
        assert_eq!(out.networks[0].to_string(), "2001:4860:4801::/64");
        assert_eq!(out.rejected.len(), 8);
    }

    #[test]
    fn rejects_overbroad_prefixes() {
        let out = sanitize(
            &strings(&["0.0.0.0/0", "1.0.0.0/8", "128.0.0.0/9", "2001:4860::/24"]),
            &Policy::default(),
        );
        assert!(out.networks.is_empty());
        assert_eq!(out.rejected.len(), 4);
        assert!(out.rejected.iter().all(|r| r.reason.contains("too broad")));
    }

    #[test]
    fn accepts_boundary_prefix_lengths() {
        let out = sanitize(
            &strings(&["172.182.0.0/16", "2001:4860::/32"]),
            &Policy::default(),
        );
        assert!(out.rejected.is_empty());
        assert_eq!(out.networks.len(), 2);
    }

    #[test]
    fn custom_policy_is_respected() {
        let policy = Policy {
            min_v4_prefix: 24,
            min_v6_prefix: 48,
        };
        let out = sanitize(
            &strings(&["8.8.8.0/23", "8.8.8.0/24", "2001:4860::/32"]),
            &policy,
        );
        assert_eq!(out.networks.len(), 1);
        assert_eq!(out.networks[0].to_string(), "8.8.8.0/24");
    }

    #[test]
    fn aggregates_adjacent_overlapping_and_sorts() {
        let out = sanitize(
            &strings(&[
                "8.8.9.0/24",
                "8.8.8.0/24", // adjacent -> 8.8.8.0/23
                "1.1.1.0/24",
                "1.1.0.0/16", // overlapping -> 1.1.0.0/16
                "2001:4860:4801:1::/64",
                "2001:4860:4801::/64", // adjacent -> /63
            ]),
            &Policy::default(),
        );
        let rendered: Vec<String> = out.networks.iter().map(|n| n.to_string()).collect();
        assert_eq!(
            rendered,
            vec!["1.1.0.0/16", "8.8.8.0/23", "2001:4860:4801::/63"]
        );
        assert_eq!(out.raw_count, 6);
    }
}
