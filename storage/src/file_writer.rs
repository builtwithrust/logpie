use anyhow::Result;
use chrono::{DateTime, Local, Utc};
use logpie_core::{LogFileInfo, LogLayout, SyslogEvent};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct LogFileWriter {
    logs_dir: PathBuf,
}

impl LogFileWriter {
    pub fn new(logs_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&logs_dir);
        Self { logs_dir }
    }

    pub fn write_batch(&self, events: &[SyslogEvent], layout: LogLayout) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let today = Local::now().format("%Y-%m-%d").to_string();

        match layout {
            LogLayout::Daily => {
                let path = self.logs_dir.join(format!("{}.log", today));
                let mut file = OpenOptions::new().create(true).append(true).open(path)?;
                for ev in events {
                    writeln!(
                        file,
                        "{} [{}] [{}] {}:{} ({}) {} {}: {}",
                        ev.received_at,
                        ev.severity_name.to_uppercase(),
                        ev.facility_name,
                        ev.source_ip,
                        ev.source_port,
                        one_line(&ev.hostname),
                        ev.protocol,
                        one_line(&ev.app_name),
                        one_line(&ev.message)
                    )?;
                }
                file.flush()?;
            }
            LogLayout::PerDeviceDaily => {
                // Group by source_ip
                let mut by_ip: std::collections::BTreeMap<&str, Vec<&SyslogEvent>> =
                    std::collections::BTreeMap::new();
                for ev in events {
                    by_ip.entry(ev.source_ip.as_str()).or_default().push(ev);
                }
                for (ip, evs) in by_ip {
                    let safe_ip: String = ip
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
                        .collect();
                    let dir = self.logs_dir.join(safe_ip);
                    fs::create_dir_all(&dir)?;
                    let path = dir.join(format!("{}.log", today));
                    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
                    for ev in evs {
                        writeln!(
                            file,
                            "{} [{}] [{}] ({}) {} {}: {}",
                            ev.received_at,
                            ev.severity_name.to_uppercase(),
                            ev.facility_name,
                            one_line(&ev.hostname),
                            ev.protocol,
                            one_line(&ev.app_name),
                            one_line(&ev.message)
                        )?;
                    }
                    file.flush()?;
                }
            }
        }
        Ok(())
    }

    pub fn list_files(&self) -> Result<Vec<LogFileInfo>> {
        let mut out = Vec::new();
        collect_log_files(&self.logs_dir, &self.logs_dir, &mut out)?;
        out.sort_by(|a, b| b.modified_at.cmp(&a.modified_at));
        Ok(out)
    }

    pub fn read_file_tail(&self, rel_path: &str, max_lines: usize) -> Result<Vec<String>> {
        let full = self.resolve_log_path(rel_path)?;
        let content = fs::read_to_string(full)?;
        let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
        if lines.len() > max_lines {
            Ok(lines[lines.len() - max_lines..].to_vec())
        } else {
            Ok(lines)
        }
    }

    /// Maps a UI-supplied relative path to a `.log` file strictly inside `logs_dir`.
    /// Absolute, drive-prefixed, UNC, and `..` paths are rejected; symlinks/junctions are
    /// resolved and must still land inside the logs folder.
    fn resolve_log_path(&self, rel_path: &str) -> Result<PathBuf> {
        use std::path::Component;

        let rel = Path::new(rel_path.trim());
        let only_normal = rel.components().all(|c| matches!(c, Component::Normal(_)));
        if rel.as_os_str().is_empty() || !only_normal {
            anyhow::bail!("Invalid log path");
        }
        if rel.extension().and_then(|s| s.to_str()) != Some("log") {
            anyhow::bail!("Only .log files can be opened");
        }
        let root = fs::canonicalize(&self.logs_dir)?;
        let full = fs::canonicalize(root.join(rel))?;
        if !full.starts_with(&root) {
            anyhow::bail!("Invalid log path");
        }
        Ok(full)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_file_tail_stays_inside_logs_dir() {
        let root = std::env::temp_dir().join(format!("logpie-fw-test-{}", std::process::id()));
        let logs = root.join("logs");
        fs::create_dir_all(logs.join("10.0.0.1")).unwrap();
        fs::write(logs.join("10.0.0.1").join("day.log"), "a\nb\n").unwrap();
        fs::write(root.join("secret.log"), "secret").unwrap();
        let w = LogFileWriter::new(logs.clone());

        assert_eq!(w.read_file_tail("10.0.0.1/day.log", 10).unwrap(), vec!["a", "b"]);
        let outside = root.join("secret.log").to_string_lossy().to_string();
        for bad in [
            outside.as_str(),
            "../secret.log",
            "10.0.0.1/../../secret.log",
            r"\\127.0.0.1\c$\secret.log",
            "C:secret.log",
            "10.0.0.1/day.txt",
            "",
        ] {
            assert!(w.read_file_tail(bad, 10).is_err(), "{bad} should be rejected");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn one_line_strips_newlines() {
        assert_eq!(one_line("a\r\nfake [ERROR] b"), "a  fake [ERROR] b");
    }
}

/// Untrusted syslog fields must not break the one-event-per-line text log format.
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
        .collect()
}

fn collect_log_files(root: &Path, dir: &Path, out: &mut Vec<LogFileInfo>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_log_files(root, &path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("log") {
            let meta = entry.metadata()?;
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| rel.clone());
            let modified_at = meta
                .modified()
                .ok()
                .map(|t| {
                    let dt: DateTime<Utc> = t.into();
                    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                })
                .unwrap_or_default();
            out.push(LogFileInfo {
                name,
                rel_path: rel,
                size_bytes: meta.len(),
                modified_at,
            });
        }
    }
    Ok(())
}
