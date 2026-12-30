use anyhow::Result;
use logpie_core::SyslogEvent;
use std::fs::File;
use std::io::Write;
use std::path::Path;

pub fn export_events(events: &[SyslogEvent], path: &Path, format: &str) -> Result<usize> {
    let mut file = File::create(path)?;
    match format {
        "json" => {
            let json = serde_json::to_string_pretty(events)?;
            file.write_all(json.as_bytes())?;
        }
        "csv" => {
            writeln!(
                file,
                "received_at,source_ip,hostname,protocol,facility,severity,app_name,topic,message,explanation"
            )?;
            for ev in events {
                writeln!(
                    file,
                    "{},{},{},{},{},{},{},{},{},{}",
                    csv_esc(&ev.received_at),
                    csv_esc(&ev.source_ip),
                    csv_esc(&ev.hostname),
                    ev.protocol,
                    csv_esc(&ev.facility_name),
                    csv_esc(&ev.severity_name),
                    csv_esc(&ev.app_name),
                    csv_esc(ev.topic.as_deref().unwrap_or("")),
                    csv_esc(&ev.message),
                    csv_esc(&ev.explanation),
                )?;
            }
        }
        _ => {
            for ev in events {
                writeln!(
                    file,
                    "{} [{}] [{}] {}:{} ({}) {} {}: {}",
                    ev.received_at,
                    ev.severity_name.to_uppercase(),
                    ev.facility_name,
                    ev.source_ip,
                    ev.source_port,
                    ev.hostname,
                    ev.protocol,
                    ev.app_name,
                    ev.message
                )?;
            }
        }
    }
    Ok(events.len())
}

/// Quotes a CSV cell and defuses spreadsheet formulas: syslog text is attacker-controlled, and a
/// cell starting with `=`, `+`, `-`, `@`, tab, or CR is executed by Excel / LibreOffice.
fn csv_esc(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r', '\'']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

#[cfg(test)]
mod tests {
    use super::csv_esc;

    #[test]
    fn csv_formulas_are_neutralized() {
        assert_eq!(csv_esc("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(csv_esc("@SUM(1)"), "\"'@SUM(1)\"");
        assert_eq!(csv_esc("plain"), "plain");
        assert_eq!(csv_esc("a,b"), "\"a,b\"");
    }
}
