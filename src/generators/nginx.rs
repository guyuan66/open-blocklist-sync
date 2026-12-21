//! Nginx `deny` directives and a `$http_user_agent` map snippet.

use super::{escape_regex, header, BlockData};

pub fn render(data: &BlockData) -> Vec<(&'static str, String)> {
    let mut ips = header(data, "nginx IP deny rules");
    ips.push_str("# Include inside http/server/location context.\n");
    if data.networks.is_empty() {
        ips.push_str("# No public IP ranges available for this selection.\n");
    }
    for net in &data.networks {
        ips.push_str(&format!("deny {net};\n"));
    }

    let var = format!("blocklist_sync_{}_ua", data.slug());
    let mut map = header(data, "nginx User-Agent map");
    map.push_str("# Place this map in the http { } context, then in server/location:\n");
    map.push_str(&format!("#   if (${var}) {{ return 403; }}\n"));
    map.push_str(&format!("map $http_user_agent ${var} {{\n    default 0;\n"));
    for ua in &data.user_agents {
        map.push_str(&format!("    \"~*{}\" 1;\n", escape_regex(ua)));
    }
    map.push_str("}\n");

    vec![("ips.conf", ips), ("user-agents.conf", map)]
}
