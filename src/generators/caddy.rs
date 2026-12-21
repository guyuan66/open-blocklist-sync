//! Caddyfile `remote_ip` and `header_regexp User-Agent` matcher snippets.

use super::{escape_regex, header, BlockData};

pub fn render(data: &BlockData) -> Vec<(&'static str, String)> {
    let slug = data.slug();
    let mut out = header(data, "Caddyfile snippet");
    out.push_str(
        "# Paste inside a site block. IP and User-Agent matchers are separate\n# rules, so either match blocks the request (OR semantics).\n\n",
    );
    let mut ips = data.v4();
    ips.extend(data.v6());
    if !ips.is_empty() {
        out.push_str(&format!(
            "@{slug}_ip {{\n    remote_ip {}\n}}\nrespond @{slug}_ip 403\n\n",
            ips.join(" ")
        ));
    }
    if !data.user_agents.is_empty() {
        let pattern: Vec<String> = data.user_agents.iter().map(|ua| escape_regex(ua)).collect();
        out.push_str(&format!(
            "@{slug}_ua {{\n    header_regexp User-Agent (?i)({})\n}}\nrespond @{slug}_ua 403\n",
            pattern.join("|")
        ));
    }
    if ips.is_empty() && data.user_agents.is_empty() {
        out.push_str("# Nothing to match for this selection.\n");
    }
    vec![("blocklist.caddy", out)]
}
