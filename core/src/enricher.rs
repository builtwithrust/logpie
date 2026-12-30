use crate::models::{facility_meaning, facility_name, severity_meaning, severity_name};
use std::collections::BTreeMap;

pub struct EnrichedInfo {
    pub topic: Option<String>,
    pub explanation: String,
    pub tags: Vec<String>,
    pub fields: BTreeMap<String, String>,
}

/// Inspects app_name, message, facility, and severity to extract MikroTik / network
/// structured fields, topic badges, and a plain-English explanation.
pub fn enrich_event(
    app_name: &str,
    message: &str,
    facility: u8,
    severity: u8,
) -> EnrichedInfo {
    let mut tags = Vec::new();
    let mut fields = BTreeMap::new();
    let mut topic: Option<String> = None;

    let app_lower = app_name.to_lowercase();
    let msg_lower = message.to_lowercase();

    // Detect MikroTik topic in app_name (e.g. "firewall,info", "dhcp,info", "system,error,critical")
    if app_lower.contains(',')
        || matches!(
            app_lower.as_str(),
            "firewall" | "dhcp" | "wireless" | "system" | "ppp" | "pppoe" | "wireguard" | "ipsec" | "interface" | "script" | "route" | "bgp" | "ospf" | "dns" | "hotspot"
        )
    {
        topic = Some(app_lower.clone());
        tags.push("mikrotik".to_string());
        for part in app_lower.split(',') {
            let p = part.trim();
            if !p.is_empty() && !matches!(p, "info" | "warning" | "error" | "critical" | "debug") {
                if !tags.iter().any(|t| t == p) {
                    tags.push(p.to_string());
                }
            }
        }
    }

    // Extract common MikroTik firewall key-values:
    // Example: "forward: in:ether1 out:bridge1, connection-state:new src-mac aa:bb:cc:dd:ee:ff, proto TCP (SYN), 192.168.1.5:51234->8.8.8.8:443, len 60"
    extract_kv(message, "in:", "in_iface", &mut fields);
    extract_kv(message, "out:", "out_iface", &mut fields);
    extract_kv(message, "src-mac ", "src_mac", &mut fields);
    extract_kv(message, "connection-state:", "conn_state", &mut fields);
    extract_kv(message, "proto ", "proto", &mut fields);
    extract_kv(message, "len ", "length", &mut fields);

    // Extract src->dst flow if present
    if let Some((src, dst)) = extract_flow(message) {
        fields.insert("src".to_string(), src);
        fields.insert("dst".to_string(), dst);
    }

    // Build plain-English explanation
    let explanation = if let Some(exp) = explain_mikrotik_firewall(&app_lower, message, &msg_lower, &fields, &mut tags) {
        exp
    } else if let Some(exp) = explain_dhcp(&app_lower, message, &msg_lower, &mut fields, &mut tags) {
        exp
    } else if let Some(exp) = explain_auth(&app_lower, message, &msg_lower, &mut tags) {
        exp
    } else if let Some(exp) = explain_interface_or_wireless(&app_lower, message, &msg_lower, &mut tags) {
        exp
    } else if let Some(exp) = explain_vpn_or_ppp(&app_lower, message, &msg_lower, &mut tags) {
        exp
    } else {
        format!(
            "{} ({}) from {} ({}): {}",
            severity_name(severity),
            severity_meaning(severity),
            facility_name(facility),
            facility_meaning(facility),
            if message.len() > 160 {
                let mut end = 160;
                while !message.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}...", &message[..end])
            } else {
                message.to_string()
            }
        )
    };

    EnrichedInfo {
        topic,
        explanation,
        tags,
        fields,
    }
}

fn extract_kv(msg: &str, prefix: &str, key: &str, out: &mut BTreeMap<String, String>) {
    if let Some(idx) = msg.find(prefix) {
        let rest = &msg[idx + prefix.len()..];
        let val = rest
            .split(|c: char| c == ',' || c == ' ' || c == ')' || c == ']')
            .next()
            .unwrap_or("")
            .trim();
        if !val.is_empty() {
            out.insert(key.to_string(), val.to_string());
        }
    }
}

fn extract_flow(msg: &str) -> Option<(String, String)> {
    let arrow = msg.find("->")?;
    let left = msg[..arrow]
        .split(|c: char| c == ' ' || c == ',')
        .next_back()?
        .trim();
    let right = msg[arrow + 2..]
        .split(|c: char| c == ' ' || c == ',')
        .next()?
        .trim();
    if !left.is_empty() && !right.is_empty() && (left.contains('.') || left.contains(':')) {
        Some((left.to_string(), right.to_string()))
    } else {
        None
    }
}

fn explain_mikrotik_firewall(
    app_lower: &str,
    message: &str,
    msg_lower: &str,
    fields: &BTreeMap<String, String>,
    tags: &mut Vec<String>,
) -> Option<String> {
    if !app_lower.contains("firewall") && !fields.contains_key("in_iface") && !fields.contains_key("src") {
        return None;
    }
    let chain = if msg_lower.contains("forward:") {
        "forward"
    } else if msg_lower.contains("input:") {
        "input (to router)"
    } else if msg_lower.contains("output:") {
        "output (from router)"
    } else if msg_lower.contains("prerouting:") {
        "prerouting"
    } else {
        "firewall"
    };

    let action = if msg_lower.contains("drop") {
        tags.push("drop".to_string());
        "dropped"
    } else if msg_lower.contains("reject") {
        tags.push("reject".to_string());
        "rejected"
    } else if msg_lower.contains("accept") {
        tags.push("accept".to_string());
        "accepted"
    } else {
        "logged"
    };

    let proto = fields.get("proto").map(|s| s.as_str()).unwrap_or("IP");
    let flow = match (fields.get("src"), fields.get("dst")) {
        (Some(s), Some(d)) => format!(" from {} to {}", s, d),
        _ => String::new(),
    };
    let iface = match (fields.get("in_iface"), fields.get("out_iface")) {
        (Some(i), Some(o)) if o != "(unknown" => format!(" (in: {}, out: {})", i, o),
        (Some(i), _) => format!(" on interface {}", i),
        _ => String::new(),
    };

    if flow.is_empty() && iface.is_empty() && !app_lower.contains("firewall") {
        return None;
    }
    let _ = message;
    Some(format!(
        "Firewall {} chain {} {} traffic{}{}.",
        chain, action, proto, flow, iface
    ))
}

fn explain_dhcp(
    app_lower: &str,
    message: &str,
    msg_lower: &str,
    fields: &mut BTreeMap<String, String>,
    tags: &mut Vec<String>,
) -> Option<String> {
    if !app_lower.contains("dhcp") && !msg_lower.contains("dhcp") {
        return None;
    }
    if !tags.iter().any(|t| t == "dhcp") {
        tags.push("dhcp".to_string());
    }
    if msg_lower.contains("assigned") {
        fields.insert("dhcp_action".to_string(), "assigned".to_string());
        return Some(format!(
            "DHCP server leased an IP address to a client: {}",
            message
        ));
    }
    if msg_lower.contains("deassigned") || msg_lower.contains("released") {
        fields.insert("dhcp_action".to_string(), "deassigned".to_string());
        return Some(format!(
            "DHCP lease expired or was released by client: {}",
            message
        ));
    }
    if msg_lower.contains("offering lease") {
        return Some(format!(
            "DHCP server offered an IP lease to a client: {}",
            message
        ));
    }
    Some(format!("DHCP service event: {}", message))
}

fn explain_auth(
    app_lower: &str,
    message: &str,
    msg_lower: &str,
    tags: &mut Vec<String>,
) -> Option<String> {
    if msg_lower.contains("login failure") || msg_lower.contains("authentication failed") || msg_lower.contains("failed password") {
        tags.push("auth-fail".to_string());
        return Some(format!(
            "Authentication failure detected — possible wrong credentials or brute-force attempt: {}",
            message
        ));
    }
    if msg_lower.contains("logged in") {
        tags.push("login".to_string());
        return Some(format!("Administrative or user session started: {}", message));
    }
    if msg_lower.contains("logged out") {
        tags.push("logout".to_string());
        return Some(format!("User session ended: {}", message));
    }
    if app_lower.contains("system") && (msg_lower.contains("changed by") || msg_lower.contains("added by") || msg_lower.contains("removed by")) {
        tags.push("config-change".to_string());
        return Some(format!("Device configuration was modified: {}", message));
    }
    None
}

fn explain_interface_or_wireless(
    app_lower: &str,
    message: &str,
    msg_lower: &str,
    tags: &mut Vec<String>,
) -> Option<String> {
    if msg_lower.contains("link down") {
        tags.push("link-down".to_string());
        return Some(format!(
            "Network interface link went DOWN — check cable, SFP, or upstream switch: {}",
            message
        ));
    }
    if msg_lower.contains("link up") {
        tags.push("link-up".to_string());
        return Some(format!("Network interface link came UP: {}", message));
    }
    if app_lower.contains("wireless") || app_lower.contains("wifi") || app_lower.contains("caps") {
        if msg_lower.contains("disconnected") {
            tags.push("wifi-disconnect".to_string());
            return Some(format!("Wireless client disconnected from AP: {}", message));
        }
        if msg_lower.contains("connected") {
            tags.push("wifi-connect".to_string());
            return Some(format!("Wireless client associated with AP: {}", message));
        }
    }
    None
}

fn explain_vpn_or_ppp(
    app_lower: &str,
    message: &str,
    msg_lower: &str,
    tags: &mut Vec<String>,
) -> Option<String> {
    if app_lower.contains("ppp") || app_lower.contains("ipsec") || app_lower.contains("wireguard") || app_lower.contains("l2tp") {
        if msg_lower.contains("disconnected") || msg_lower.contains("terminating") {
            tags.push("vpn-down".to_string());
            return Some(format!("VPN / PPP tunnel disconnected: {}", message));
        }
        if msg_lower.contains("connected") || msg_lower.contains("authenticated") {
            tags.push("vpn-up".to_string());
            return Some(format!("VPN / PPP tunnel established: {}", message));
        }
    }
    None
}
