//! Saving received messages: the text logs and the database.
use crate::{LogDb, LogFileWriter};
use logpie_core::{StorageConfig, SyslogEvent};

/// Saves what it can: a full disk must not stop LogPie from listening. The events get their database ids.
pub fn store_batch(db: &mut LogDb, files: &LogFileWriter, storage: &StorageConfig, batch: &mut [SyslogEvent]) {
    if storage.write_text_logs {
        let _ = files.write_batch(batch, storage.log_layout);
    }
    let _ = db.insert_batch(batch, storage.max_db_rows);
}

#[cfg(test)]
mod tests {
    use super::*;
    use logpie_core::LogFilter;

    #[test]
    fn stores_everything_that_is_queued() {
        let dir = std::env::temp_dir().join(format!("logpie-test-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = LogDb::open(&dir.join("test.db")).unwrap();
        let files = LogFileWriter::new(dir.join("logs"));
        let mut batch: Vec<_> = (0..3)
            .map(|n| logpie_core::parse_syslog(format!("<13>test: message {n}").as_bytes(), "192.0.2.1".into(), 514, logpie_core::Protocol::Udp))
            .collect();

        store_batch(&mut db, &files, &StorageConfig::default(), &mut batch);

        let stored = db.query(&LogFilter { limit: Some(10), ..Default::default() }).unwrap();
        assert_eq!(stored.len(), 3);
        assert_eq!(files.list_files().unwrap().len(), 1);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
