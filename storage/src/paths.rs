use anyhow::Result;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub db_path: PathBuf,
    pub config_path: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Result<Self> {
        let data_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        let logs_dir = data_dir.join("logs");
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(&logs_dir)?;

        Ok(Self {
            db_path: data_dir.join(DATABASE_FILE_NAME),
            config_path: data_dir.join(CONFIG_FILE_NAME),
            data_dir,
            logs_dir,
        })
    }
}

const CONFIG_FILE_NAME: &str = "logpie.json";
const DATABASE_FILE_NAME: &str = "logpie.db";
