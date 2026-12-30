use crate::enricher::enrich_event;
use crate::models::{facility_name, severity_name, Protocol, SyslogEvent};
use chrono::Utc;

/// Parses RFC 3164 (BSD syslog, including MikroTik RouterOS), RFC 5424 (structured syslog),
/// or falls back cleanly to a raw message.
pub fn parse_syslog(
    raw_bytes: &[u8],
    source_ip: String,
    source_port: u16,
    protocol: Protocol,
) -> SyslogEvent {
    let raw = String::from_utf8_lossy(raw_bytes)
        .trim_end_matches(|c| c == '\r' || c == '\n' || c == '\0')
        .to_string();
    let received_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let (pri, rest) = parse_pri(&raw);
    let (facility, severity) = match pri {
        Some(p) => ((p >> 3) as u8, (p & 0x07) as u8),
        None => (1u8, 6u8), // user.info default
    };

    // Try RFC 5424 first: starts with version digit + space (e.g. "1 2026-12-04T...")
    let (timestamp, hostname, app_name, proc_id, msg_id, message) =
        if let Some(parsed) = try_parse_rfc5424(rest, &source_ip, &received_at) {
            parsed
        } else if let Some(parsed) = try_parse_rfc3164(rest, &source_ip, &received_at) {
            parsed
        } else {
            // Fallback: check if MikroTik sent "topic,level message" without timestamp/host
            if let Some((tag, msg)) = split_tag_and_message(rest) {
                (
                    received_at.clone(),
                    source_ip.clone(),
                    tag,
                    None,
                    None,
                    msg,
                )
            } else {
                (
                    received_at.clone(),
                    source_ip.clone(),
                    "syslog".to_string(),
                    None,
                    None,
                    rest.trim().to_string(),
                )
            }
        };

    let enriched = enrich_event(&app_name, &message, facility, severity);

    SyslogEvent {
        id: 0,
        received_at,
        timestamp,
        source_ip,
        source_port,
        hostname,
        app_name,
        proc_id,
        msg_id,
        facility,
        facility_name: facility_name(facility).to_string(),
        severity,
        severity_name: severity_name(severity).to_string(),
        protocol,
        topic: enriched.topic,
        message,
        raw,
        explanation: enriched.explanation,
        tags: enriched.tags,
        fields: enriched.fields,
    }
}

fn parse_pri(input: &str) -> (Option<u16>, &str) {
    if !input.starts_with('<') {
        return (None, input);
    }
    if let Some(end) = input.find('>') {
        if end > 1 && end <= 4 {
            if let Ok(pri) = input[1..end].parse::<u16>() {
                if pri <= 191 {
                    return (Some(pri), &input[end + 1..]);
                }
            }
        }
    }
    (None, input)
}

fn try_parse_rfc5424(
    rest: &str,
    source_ip: &str,
    received_at: &str,
) -> Option<(String, String, String, Option<String>, Option<String>, String)> {
    // Version must be "1 "
    let after_ver = rest.strip_prefix("1 ")?;
    let mut parts = after_ver.splitn(6, ' ');
    let ts = parts.next()?;
    let host = parts.next()?;
    let app = parts.next()?;
    let procid = parts.next()?;
    let msgid = parts.next()?;
    let tail = parts.next().unwrap_or("");

    let timestamp = if ts == "-" {
        received_at.to_string()
    } else {
        ts.to_string()
    };
    let hostname = if host == "-" {
        source_ip.to_string()
    } else {
        host.to_string()
    };
    let app_name = if app == "-" {
        "syslog".to_string()
    } else {
        app.to_string()
    };
    let proc_id = if procid == "-" {
        None
    } else {
        Some(procid.to_string())
    };
    let msg_id = if msgid == "-" {
        None
    } else {
        Some(msgid.to_string())
    };

    // Skip structured data: either "-" or "[...]"
    let msg = if let Some(m) = tail.strip_prefix("- ") {
        m.trim()
    } else if tail == "-" {
        ""
    } else if tail.starts_with('[') {
        // Find end of structured data blocks
        let mut idx = 0;
        let bytes = tail.as_bytes();
        let mut in_bracket = false;
        let mut escaped = false;
        for (i, &b) in bytes.iter().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'[' {
                in_bracket = true;
            } else if b == b']' && in_bracket {
                in_bracket = false;
                idx = i + 1;
                if bytes.get(idx) == Some(&b' ') {
                    idx += 1;
                    if bytes.get(idx) != Some(&b'[') {
                        break;
                    }
                }
            }
        }
        tail[idx..].trim()
    } else {
        tail.trim()
    };

    Some((timestamp, hostname, app_name, proc_id, msg_id, msg.to_string()))
}

fn try_parse_rfc3164(
    rest: &str,
    source_ip: &str,
    _received_at: &str,
) -> Option<(String, String, String, Option<String>, Option<String>, String)> {
    // Format: "Mmm dd hh:mm:ss HOST TAG: MSG" (day can be " 4" or "04" or "14")
    // `get` instead of indexing: packets are untrusted and byte offsets may split a UTF-8 char.
    let month = rest.get(0..3)?;
    if !matches!(
        month,
        "Jan" | "Feb" | "Mar" | "Apr" | "May" | "Jun" | "Jul" | "Aug" | "Sep" | "Oct" | "Nov" | "Dec"
    ) {
        return None;
    }
    if rest.as_bytes().get(3) != Some(&b' ') {
        return None;
    }
    let ts_str = rest.get(0..15)?.trim().to_string();
    let after_ts = rest.get(15..)?.trim_start();
    if after_ts.is_empty() {
        return None;
    }

    // Next token is hostname (unless it already ends with ':' which means host was omitted)
    let mut split = after_ts.splitn(2, ' ');
    let first = split.next()?;
    let remainder = split.next().unwrap_or("").trim_start();

    let (hostname, body) = if first.ends_with(':') {
        (source_ip.to_string(), after_ts)
    } else if remainder.is_empty() {
        (source_ip.to_string(), after_ts)
    } else {
        (first.to_string(), remainder)
    };

    let (app_name, proc_id, message) = if let Some((tag, msg)) = split_tag_and_message(body) {
        let (app, pid) = split_app_proc(&tag);
        (app, pid, msg)
    } else {
        ("syslog".to_string(), None, body.to_string())
    };

    Some((ts_str, hostname, app_name, proc_id, None, message))
}

fn split_tag_and_message(body: &str) -> Option<(String, String)> {
    // Look for "tag: message" or MikroTik "firewall,info forward: ..."
    let first_space = body.find(' ')?;
    let first_token = &body[..first_space];

    // Standard "app[123]: msg"
    if let Some(tag) = first_token.strip_suffix(':') {
        if !tag.is_empty() && tag.len() <= 48 {
            return Some((tag.to_string(), body[first_space + 1..].trim().to_string()));
        }
    }

    // MikroTik topic without colon: "firewall,info forward: in:ether1 ..."
    if first_token.contains(',') && first_token.len() <= 40 && first_token.chars().all(|c| c.is_ascii_alphanumeric() || c == ',' || c == '-' || c == '_') {
        return Some((first_token.to_string(), body[first_space + 1..].trim().to_string()));
    }

    None
}

fn split_app_proc(tag: &str) -> (String, Option<String>) {
    if let Some(start) = tag.find('[') {
        if let Some(end) = tag.rfind(']') {
            if end > start {
                return (
                    tag[..start].to_string(),
                    Some(tag[start + 1..end].to_string()),
                );
            }
        }
    }
    (tag.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mikrotik_firewall_rfc3164() {
        let pkt = b"<134>Dec  4 10:15:22 MikroTik-GW firewall,info forward: in:ether1 out:bridge1, src-mac aa:bb:cc:dd:ee:ff, proto TCP (SYN), 192.168.88.50:54321->8.8.8.8:443, len 60";
        let ev = parse_syslog(pkt, "192.168.88.1".into(), 51400, Protocol::Udp);
        assert_eq!(ev.facility, 16);
        assert_eq!(ev.severity, 6);
        assert_eq!(ev.hostname, "MikroTik-GW");
        assert_eq!(ev.app_name, "firewall,info");
        assert_eq!(ev.topic.as_deref(), Some("firewall,info"));
        assert_eq!(ev.fields.get("in_iface").map(String::as_str), Some("ether1"));
        assert_eq!(ev.fields.get("src").map(String::as_str), Some("192.168.88.50:54321"));
        assert_eq!(ev.fields.get("dst").map(String::as_str), Some("8.8.8.8:443"));
        assert!(ev.explanation.contains("Firewall forward chain"));
    }

    #[test]
    fn parses_mikrotik_login_failure() {
        let pkt = b"<131>Dec  4 10:20:01 MikroTik-GW system,error,critical login failure for user admin from 10.0.0.55 via winbox";
        let ev = parse_syslog(pkt, "192.168.88.1".into(), 51401, Protocol::Udp);
        assert_eq!(ev.severity, 3);
        assert_eq!(ev.severity_name, "Error");
        assert!(ev.tags.contains(&"auth-fail".to_string()));
        assert!(ev.explanation.contains("Authentication failure"));
    }

    #[test]
    fn parses_rfc5424() {
        let pkt = b"<165>1 2026-12-04T10:30:00.123Z core-sw1 sshd 1234 ID47 - Accepted publickey for admin";
        let ev = parse_syslog(pkt, "10.10.0.2".into(), 514, Protocol::Tcp);
        assert_eq!(ev.facility, 20);
        assert_eq!(ev.severity, 5);
        assert_eq!(ev.hostname, "core-sw1");
        assert_eq!(ev.app_name, "sshd");
        assert_eq!(ev.proc_id.as_deref(), Some("1234"));
        assert_eq!(ev.msg_id.as_deref(), Some("ID47"));
        assert_eq!(ev.message, "Accepted publickey for admin");
    }

    #[test]
    fn multibyte_packets_do_not_panic() {
        let cases: &[&[u8]] = &[
            "<13>ééééééééééééééé".as_bytes(),
            "<13>Jan 1234567890éé host app: x".as_bytes(),
            "<13>Jan 12 10:00:0é host".as_bytes(),
            &[b'<', b'1', b'3', b'>', 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8],
        ];
        for pkt in cases {
            let _ = parse_syslog(pkt, "10.0.0.1".into(), 514, Protocol::Udp);
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut seed: u32 = 0x1234_5678;
        for len in 0..400usize {
            let pkt: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect();
            let _ = parse_syslog(&pkt, "10.0.0.1".into(), 514, Protocol::Udp);
            let mut prefixed = b"<13>Jan ".to_vec();
            prefixed.extend_from_slice(&pkt);
            let _ = parse_syslog(&prefixed, "10.0.0.1".into(), 514, Protocol::Udp);
        }
    }

    #[test]
    fn long_multibyte_message_explanation_does_not_panic() {
        let msg = format!("<13>{}", "€".repeat(200));
        let ev = parse_syslog(msg.as_bytes(), "10.0.0.1".into(), 514, Protocol::Udp);
        assert!(ev.explanation.ends_with("..."));
    }
}
