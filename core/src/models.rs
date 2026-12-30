use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Udp,
    Tcp,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Udp => write!(f, "UDP"),
            Protocol::Tcp => write!(f, "TCP"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLayout {
    Daily,
    PerDeviceDaily,
}

impl Default for LogLayout {
    fn default() -> Self {
        Self::Daily
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyslogEvent {
    pub id: i64,
    pub received_at: String,
    pub timestamp: String,
    pub source_ip: String,
    pub source_port: u16,
    pub hostname: String,
    pub app_name: String,
    pub proc_id: Option<String>,
    pub msg_id: Option<String>,
    pub facility: u8,
    pub facility_name: String,
    pub severity: u8,
    pub severity_name: String,
    pub protocol: Protocol,
    pub topic: Option<String>,
    pub message: String,
    pub raw: String,
    pub explanation: String,
    pub tags: Vec<String>,
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub ip: String,
    pub hostname: String,
    pub alias: String,
    pub first_seen: String,
    pub last_seen: String,
    pub message_count: u64,
    pub error_count: u64,
    pub warn_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub bind_addr: String,
    pub udp_enabled: bool,
    pub udp_port: u16,
    pub tcp_enabled: bool,
    pub tcp_port: u16,
    pub auto_start: bool,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0".to_string(),
            udp_enabled: true,
            udp_port: 514,
            tcp_enabled: true,
            tcp_port: 514,
            auto_start: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub write_text_logs: bool,
    pub log_layout: LogLayout,
    pub max_db_rows: usize,
    pub retention_days: u32,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            write_text_logs: true,
            log_layout: LogLayout::Daily,
            max_db_rows: 200_000,
            retention_days: 14,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub listener: ListenerConfig,
    pub storage: StorageConfig,
    pub theme: String,
    pub max_ui_rows: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            listener: ListenerConfig::default(),
            storage: StorageConfig::default(),
            theme: "dark".to_string(),
            max_ui_rows: 5000,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerStats {
    pub running: bool,
    pub udp_listening: bool,
    pub tcp_listening: bool,
    pub udp_port: u16,
    pub tcp_port: u16,
    pub bind_addr: String,
    pub udp_error: Option<String>,
    pub tcp_error: Option<String>,
    pub total_received: u64,
    pub msgs_per_sec: u64,
    pub dropped: u64,
    pub started_at: Option<String>,
    pub active_devices: usize,
    pub error_count: u64,
    pub warn_count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogFilter {
    pub search: Option<String>,
    pub source_ip: Option<String>,
    pub severities: Option<Vec<u8>>,
    pub facility: Option<u8>,
    pub topic: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFileInfo {
    pub name: String,
    pub rel_path: String,
    pub size_bytes: u64,
    pub modified_at: String,
}

pub fn severity_name(sev: u8) -> &'static str {
    match sev {
        0 => "Emergency",
        1 => "Alert",
        2 => "Critical",
        3 => "Error",
        4 => "Warning",
        5 => "Notice",
        6 => "Info",
        7 => "Debug",
        _ => "Unknown",
    }
}

pub fn severity_meaning(sev: u8) -> &'static str {
    match sev {
        0 => "System is unusable — immediate outage or panic condition.",
        1 => "Action must be taken immediately (e.g. corrupted database or primary link failure).",
        2 => "Critical condition — hardware error or critical service failure.",
        3 => "Error condition — operation failed and needs attention.",
        4 => "Warning condition — potential issue or abnormal event that did not yet fail.",
        5 => "Notice — normal but significant event (e.g. config change, login, link state).",
        6 => "Informational — routine operational message.",
        7 => "Debug — verbose diagnostic message for troubleshooting.",
        _ => "Unclassified severity level.",
    }
}

pub fn facility_name(fac: u8) -> &'static str {
    match fac {
        0 => "kern",
        1 => "user",
        2 => "mail",
        3 => "daemon",
        4 => "auth",
        5 => "syslog",
        6 => "lpr",
        7 => "news",
        8 => "uucp",
        9 => "cron",
        10 => "authpriv",
        11 => "ftp",
        12 => "ntp",
        13 => "audit",
        14 => "alert",
        15 => "clock",
        16 => "local0",
        17 => "local1",
        18 => "local2",
        19 => "local3",
        20 => "local4",
        21 => "local5",
        22 => "local6",
        23 => "local7",
        _ => "unknown",
    }
}

pub fn facility_meaning(fac: u8) -> &'static str {
    match fac {
        0 => "Kernel messages",
        1 => "User-level messages",
        2 => "Mail system",
        3 => "System daemons",
        4 => "Security / authorization messages",
        5 => "Internal syslogd messages",
        6 => "Line printer subsystem",
        7 => "Network news subsystem",
        8 => "UUCP subsystem",
        9 => "Clock / cron daemon",
        10 => "Private security / authorization messages",
        11 => "FTP daemon",
        12 => "NTP time synchronization subsystem",
        13 => "Log audit",
        14 => "Log alert",
        15 => "Clock daemon",
        16..=23 => "Local use (commonly used by MikroTik, Cisco, Ubiquiti & network appliances)",
        _ => "Custom / unknown facility",
    }
}

/// Whether to listen right away. After an update: as it was before. Otherwise the user's setting.
pub fn listen_on_start(args: &[String], auto_start: bool) -> bool {
    if args.iter().any(|a| a == "--listen") {
        return true;
    }
    auto_start && !args.iter().any(|a| a == "--stopped")
}

#[cfg(test)]
mod tests {
    use super::listen_on_start;

    #[test]
    fn after_an_update_it_listens_only_if_it_did_before() {
        let args = |a: &str| vec!["logpie.exe".to_string(), "--after=12".into(), a.into()];
        assert!(listen_on_start(&args("--listen"), false));
        assert!(!listen_on_start(&args("--stopped"), true));
        assert!(listen_on_start(&args(""), true));
        assert!(!listen_on_start(&args(""), false));
    }
}
