//! open-blocklist-sync: neutral, configurable synchronization of publicly
//! documented AI crawler User-Agents, IP ranges and ASNs into deployable
//! nftables, Cloudflare WAF, Nginx, Caddy and robots.txt rules.

pub mod config;
pub mod fetcher;
pub mod generators;
pub mod pipeline;
pub mod sanitizer;
