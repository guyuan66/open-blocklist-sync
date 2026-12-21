# open-blocklist-sync

A neutral, configurable CLI that synchronizes **publicly documented** AI-crawler
identities — User-Agent tokens, official IP-range feeds and ASNs — and generates
ready-to-deploy rule files for **nftables**, **Cloudflare WAF**, **Nginx**,
**Caddy** and **robots.txt**.

The tool takes no position on whether any crawler should be blocked. It only
mirrors what vendors publish, validates the data defensively, and renders it
into the format you choose. What you deploy is entirely your decision.

## Support matrix

| Vendor block        | User-Agent tokens (documented)                    | Official IP feeds                          | ASN     |
| ------------------- | ------------------------------------------------- | ------------------------------------------ | ------- |
| `openai`            | GPTBot, OAI-SearchBot, ChatGPT-User               | gptbot / searchbot / chatgpt-user JSON     | —       |
| `anthropic`         | ClaudeBot, Claude-User, Claude-SearchBot (+ legacy/observed: anthropic-ai, Claude-Web) | none published | — |
| `perplexity`        | PerplexityBot, Perplexity-User                    | perplexitybot / perplexity-user JSON       | —       |
| `bytedance`         | Bytespider                                        | none published                             | —       |
| `meta`              | meta-externalagent, meta-externalfetcher, FacebookBot | none published                         | AS32934 (reference) |
| `google-extended` ⚠ | Google-Extended (robots token; Googlebot infra)   | googlebot / special-crawlers JSON          | AS15169 |
| `applebot-extended` ⚠ | Applebot-Extended, Applebot                   | applebot JSON                              | AS714   |
| `amazon`            | Amazonbot                                         | none (IP list is JSON embedded in HTML docs) | —     |
| `common-crawl`      | CCBot                                             | none published                             | —       |
| `cohere`            | cohere-ai (legacy/observed)                       | none published                             | —       |
| `duckduckgo`        | DuckAssistBot                                     | duckassistbot JSON                         | —       |
| `mistral`           | MistralAI-User                                    | none published                             | —       |
| `diffbot`           | Diffbot, Diffbot-User                             | none published                             | —       |
| `omgili`            | omgili, omgilibot                                 | none published                             | —       |

> ⚠ **Shared-infrastructure caution (`google-extended`, `applebot-extended`):**
> these blocks include Googlebot / Applebot infrastructure ranges that also
> serve normal web search. Blocking those IPs can hurt regular search
> indexing. To opt out of AI training only, prefer the `Google-Extended` /
> `Applebot-Extended` tokens in `robots.txt` over IP-based blocks.

Every block is declarative and editable in [`config/vendors.toml`](config/vendors.toml);
`source_docs` links the vendor documentation backing each entry. Adding or
removing a vendor is a config change, not a code change.

## Quick start

Requires Rust 1.75+ (edition 2021). No async runtime; all I/O is synchronous.

```sh
# Fully offline demo — bundled sample snapshots, no network access:
cargo run -- build --all --offline

# Validate the configuration:
cargo run -- validate

# Download the live vendor feeds into data/snapshots/:
cargo run -- fetch

# Build from live feeds (falls back to snapshots when a feed fails):
cargo run -- build --all
```

### CLI

```text
blocklist-sync fetch    [--vendors a,b] [--config config/vendors.toml] [--snapshots data/snapshots]
blocklist-sync build    [--vendors a,b | --all] [--formats nftables,cloudflare,nginx,caddy,robots]
                        [--out dist] [--offline] [--config ...] [--snapshots ...]
blocklist-sync validate [--config config/vendors.toml]
```

- Default selection is vendors with `enabled = true`; `--vendors` overrides it,
  `--all` includes disabled blocks too.
- A single failing feed only prints a warning; the previous snapshot is kept
  and the rest of the run continues.

### Output layout

```text
dist/
├── vendors/<vendor>/     per-vendor rules (all five formats)
├── combined/             merged rules across the selected vendors
└── manifest.json         timestamp, per-vendor IPv4/IPv6 counts,
                          raw vs. aggregated counts, rejections, SHA-256 per file
```

`manifest.json` keeps its `generated_at` stable when content is unchanged, so
the daily sync workflow produces no commit when upstream data did not change.

## Safety checks (anti-collateral-damage)

- Strict `ipnet::IpNet` parsing of IPv4/IPv6 CIDRs (bare IPs become host routes).
- Bogon filtering: private, loopback, link-local, CGNAT, benchmarking,
  documentation, reserved and multicast ranges are rejected.
- Width limits: IPv4 prefixes broader than `/16` and IPv6 prefixes broader than
  `/32` are rejected, so a polluted upstream feed cannot block the internet.
- Overlapping/adjacent networks are merged with `IpNet::aggregate`, deduplicated
  and sorted. Every rejection is logged and recorded in the manifest.

## Integration examples

### nftables

```nft
# /etc/nftables.conf
include "/opt/open-blocklist-sync/dist/combined/blocklist.nft"

table inet filter {
  chain input {
    type filter hook input priority 0; policy accept;
    ip saddr @combined_v4 drop
    ip6 saddr @combined_v6 drop
  }
}
```

### Cloudflare WAF

- Create a Custom Rule with the expression from `dist/combined/ip-rule.txt`
  (action: Block), and/or `ua-rule.txt` for User-Agent matching.
- For long IP lists, upload `dist/combined/ips.txt` as a Cloudflare **List**
  and reference it with `ip.src in $list_name` (expressions have size limits).

### Nginx

```nginx
http {
    include /opt/open-blocklist-sync/dist/combined/user-agents.conf;  # map
    server {
        include /opt/open-blocklist-sync/dist/combined/ips.conf;      # deny rules
        if ($blocklist_sync_combined_ua) { return 403; }
    }
}
```

### Caddy

Paste `dist/combined/blocklist.caddy` inside your site block:

```caddy
example.com {
    @combined_ip {
        remote_ip 20.42.10.176/28 ...
    }
    respond @combined_ip 403
    @combined_ua {
        header_regexp User-Agent (?i)(GPTBot|...)
    }
    respond @combined_ua 403
}
```

### robots.txt

Append `dist/combined/robots.txt` to your site's `robots.txt`. This is
**advisory**: compliant crawlers honor it, others may not.

## Automation

- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — on push/PR:
  `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`,
  config validation and an `--offline` build check.
- [`.github/workflows/sync.yml`](.github/workflows/sync.yml) — daily at 04:00 UTC
  (plus manual dispatch): fetch feeds, rebuild `dist/`, verify outputs, and
  commit/push **only when there is an effective diff**.

## Bundled snapshots

`data/snapshots/` ships small **illustrative samples in the official feed
formats** so a fresh clone builds offline. They are not authoritative; run
`blocklist-sync fetch` to retrieve current vendor-published data before
deploying anything.

## Safety & neutrality statement

- All data originates from vendor-published documentation/feeds; this project
  does not infer IP ownership and does not endorse blocking any vendor.
- Published crawler ranges may live in shared cloud infrastructure; IP-based
  rules can affect unrelated traffic. Review before deploying, prefer
  robots.txt/User-Agent controls where appropriate, and keep an allowlist path
  for your own monitoring.
- No warranty; see the MIT [LICENSE](LICENSE).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test          # unit + integration tests, strictly offline
```

## License

MIT
