use anyhow::Result;
use logpie_core::AppConfig;
use std::path::PathBuf;

pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn load(&self) -> AppConfig {
        if let Ok(text) = std::fs::read_to_string(&self.path) {
            if let Ok(cfg) = serde_json::from_str::<AppConfig>(&text) {
                return cfg;
            }
        }
        let default = AppConfig::default();
        let _ = self.save(&default);
        default
    }

    pub fn save(&self, cfg: &AppConfig) -> Result<()> {
        let json = serde_json::to_string_pretty(cfg)?;
        std::fs::write(&self.path, json)?;
        Ok(())
    }
}
