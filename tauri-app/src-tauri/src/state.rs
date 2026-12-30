use parking_lot::Mutex;
use logpie_core::AppConfig;
use logpie_server::SyslogServer;
use logpie_storage::{AppPaths, ConfigStore, LogDb, LogFileWriter};
use std::sync::Arc;

pub struct AppState {
    pub paths: AppPaths,
    pub config: Mutex<AppConfig>,
    pub config_store: ConfigStore,
    pub db: Arc<Mutex<LogDb>>,
    pub file_writer: Arc<LogFileWriter>,
    pub server: Arc<SyslogServer>,
}
