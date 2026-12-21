//! Standard robots.txt fragments (advisory only).

use super::{header, BlockData};

pub fn render(data: &BlockData) -> Vec<(&'static str, String)> {
    let mut out = header(data, "robots.txt fragment");
    out.push_str("# robots.txt is advisory: compliant crawlers honor it, others may not.\n\n");
    for ua in &data.user_agents {
        out.push_str(&format!("User-agent: {ua}\nDisallow: /\n\n"));
    }
    vec![("robots.txt", out)]
}
