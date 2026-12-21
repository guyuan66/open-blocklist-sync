//! Cloudflare WAF custom-rule expressions and a plain IP list for Lists.

use super::BlockData;

pub fn render(data: &BlockData) -> Vec<(&'static str, String)> {
    let mut ips = data.v4();
    ips.extend(data.v6());

    let mut list = String::new();
    for ip in &ips {
        list.push_str(ip);
        list.push('\n');
    }

    let ip_rule = if ips.is_empty() {
        "# No public IP ranges available for this selection.\n".to_string()
    } else {
        format!("(ip.src in {{ {} }})\n", ips.join(" "))
    };

    let ua_rule = if data.user_agents.is_empty() {
        "# No User-Agent tokens configured for this selection.\n".to_string()
    } else {
        let terms: Vec<String> = data
            .user_agents
            .iter()
            .map(|ua| {
                format!(
                    "(http.user_agent contains \"{}\")",
                    ua.replace('\\', "\\\\").replace('"', "\\\"")
                )
            })
            .collect();
        format!("{}\n", terms.join(" or "))
    };

    vec![
        ("ips.txt", list),
        ("ip-rule.txt", ip_rule),
        ("ua-rule.txt", ua_rule),
    ]
}
