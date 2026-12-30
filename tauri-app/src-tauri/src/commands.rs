use crate::state::AppState;
use logpie_core::{AppConfig, DeviceRecord, ListenerConfig, LogFileInfo, LogFilter, ServerStats, SyslogEvent};
use logpie_server::{detect_local_ips, send_test_packet};
use logpie_storage::export_events;
use serde::Serialize;
use tauri::State;

#[derive(Serialize)]
pub struct BootstrapPayload {
    pub config: AppConfig,
    pub stats: ServerStats,
    pub local_ips: Vec<String>,
    pub logs_dir: String,
    pub recent_events: Vec<SyslogEvent>,
    pub devices: Vec<DeviceRecord>,
}

#[tauri::command]
pub fn get_bootstrap(state: State<'_, AppState>) -> Result<BootstrapPayload, String> {
    let config = state.config.lock().clone();
    let (dev_count, err_count, warn_count) = state.db.lock().summary_counts();
    let stats = state.server.stats(dev_count, err_count, warn_count);
    let recent_events = state
        .db
        .lock()
        .query(&LogFilter {
            limit: Some(500),
            ..Default::default()
        })
        .unwrap_or_default();
    let devices = state.db.lock().list_devices().unwrap_or_default();

    Ok(BootstrapPayload {
        config,
        stats,
        local_ips: detect_local_ips(),
        logs_dir: state.paths.logs_dir.to_string_lossy().to_string(),
        recent_events,
        devices,
    })
}

#[tauri::command]
pub async fn start_server(
    state: State<'_, AppState>,
    listener: Option<ListenerConfig>,
) -> Result<ServerStats, String> {
    let cfg = if let Some(l) = listener {
        let mut guard = state.config.lock();
        guard.listener = l.clone();
        let _ = state.config_store.save(&guard);
        l
    } else {
        state.config.lock().listener.clone()
    };

    state.server.start(cfg).await.map_err(|e| e.to_string())?;
    let (dev_count, err_count, warn_count) = state.db.lock().summary_counts();
    Ok(state.server.stats(dev_count, err_count, warn_count))
}

#[tauri::command]
pub fn stop_server(state: State<'_, AppState>) -> Result<ServerStats, String> {
    state.server.stop();
    let (dev_count, err_count, warn_count) = state.db.lock().summary_counts();
    Ok(state.server.stats(dev_count, err_count, warn_count))
}

#[tauri::command]
pub async fn send_test_syslog(
    state: State<'_, AppState>,
    kind: String,
) -> Result<(), String> {
    let port = state.config.lock().listener.udp_port;
    send_test_packet(port, &kind).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn query_logs(
    state: State<'_, AppState>,
    filter: LogFilter,
) -> Result<Vec<SyslogEvent>, String> {
    state.db.lock().query(&filter).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_devices(state: State<'_, AppState>) -> Result<Vec<DeviceRecord>, String> {
    state.db.lock().list_devices().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_device_alias(
    state: State<'_, AppState>,
    ip: String,
    alias: String,
) -> Result<Vec<DeviceRecord>, String> {
    let db = state.db.lock();
    db.set_device_alias(&ip, &alias).map_err(|e| e.to_string())?;
    db.list_devices().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    state.db.lock().clear_all().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_log_files(state: State<'_, AppState>) -> Result<Vec<LogFileInfo>, String> {
    state.file_writer.list_files().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn read_log_file(
    state: State<'_, AppState>,
    rel_path: String,
    max_lines: Option<usize>,
) -> Result<Vec<String>, String> {
    state
        .file_writer
        .read_file_tail(&rel_path, max_lines.unwrap_or(1000))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn export_logs(
    state: State<'_, AppState>,
    filter: LogFilter,
    format: String,
) -> Result<String, String> {
    let mut f = filter;
    if f.limit.is_none() {
        f.limit = Some(10_000);
    }
    let events = state.db.lock().query(&f).map_err(|e| e.to_string())?;
    let ext = match format.as_str() {
        "json" => "json",
        "csv" => "csv",
        _ => "log",
    };
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let out_path = state
        .paths
        .logs_dir
        .join(format!("export-{}.{}", stamp, ext));
    export_events(&events, &out_path, &format).map_err(|e| e.to_string())?;
    Ok(out_path.to_string_lossy().to_string())
}

#[tauri::command]
pub fn save_config(state: State<'_, AppState>, config: AppConfig) -> Result<AppConfig, String> {
    *state.config.lock() = config.clone();
    state.config_store.save(&config).map_err(|e| e.to_string())?;
    Ok(config)
}

#[tauri::command]
pub fn open_logs_folder(state: State<'_, AppState>) -> Result<(), String> {
    open::that(&state.paths.logs_dir).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_local_ips() -> Vec<String> {
    detect_local_ips()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfoDto {
    pub name: String,
    pub version: String,
    pub author: &'static str,
    pub repository: &'static str,
}

/// What can be opened from About. Nothing else leaves the program from there.
pub const AUTHOR: &str = env!("CARGO_PKG_AUTHORS");
pub const AUTHOR_LINK: &str = concat!("mailto:", env!("CARGO_PKG_AUTHORS"));
pub const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");

/// For About in the title bar: name and version from the build (tauri.conf.json), author and GitHub from Cargo.toml, so they never drift.
#[tauri::command]
pub fn app_info(app: tauri::AppHandle) -> AppInfoDto {
    let info = app.package_info();
    AppInfoDto {
        name: info.name.clone(),
        version: info.version.to_string(),
        author: AUTHOR,
        repository: REPOSITORY,
    }
}

/// Hard allowlist: avoids turning a compromised webview into an open-redirect / handler abuse.
fn may_open(url: &str) -> bool {
    [AUTHOR_LINK, REPOSITORY].contains(&url)
}

#[tauri::command]
pub fn open_url(url: String) -> Result<(), String> {
    let url = url.trim();
    if !may_open(url) {
        return Err("URL is not on the allowlist.".into());
    }
    open::that(url).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_names_the_author_and_the_repository() {
        assert_eq!(AUTHOR, "builtwithrust@gmail.com");
        assert_eq!(REPOSITORY, "https://github.com/builtwithrust/logpie");
    }

    #[test]
    fn only_the_links_of_about_leave_the_program() {
        assert!(may_open("mailto:builtwithrust@gmail.com") && may_open(REPOSITORY));
        assert!(!may_open("https://example.com/") && !may_open("file:///C:/Windows/") && !may_open(""));
    }
}
