//! nftables sets with `flags interval` for IPv4 and IPv6.

use super::{header, BlockData};

pub fn render(data: &BlockData) -> Vec<(&'static str, String)> {
    let slug = data.slug();
    let mut out = String::from("#!/usr/sbin/nft -f\n");
    out.push_str(&header(data, "nftables ruleset"));
    out.push_str(&format!(
        "# Include example (inside your nftables.conf):\n#   include \"{}\"\n# Then reference the sets from a chain, e.g.:\n#   ip saddr @{slug}_v4 drop\n#   ip6 saddr @{slug}_v6 drop\n\n",
        data.include_path("blocklist.nft")
    ));
    out.push_str("table inet blocklist_sync {\n");
    out.push_str(&set_block(&format!("{slug}_v4"), "ipv4_addr", &data.v4()));
    out.push_str(&set_block(&format!("{slug}_v6"), "ipv6_addr", &data.v6()));
    out.push_str("}\n");
    vec![("blocklist.nft", out)]
}

fn set_block(name: &str, ty: &str, elements: &[String]) -> String {
    let mut s = format!("  set {name} {{\n    type {ty};\n    flags interval;\n");
    if !elements.is_empty() {
        s.push_str("    elements = {\n      ");
        s.push_str(&elements.join(",\n      "));
        s.push_str("\n    };\n");
    }
    s.push_str("  }\n");
    s
}
