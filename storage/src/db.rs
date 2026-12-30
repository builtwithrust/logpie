use anyhow::Result;
use logpie_core::{DeviceRecord, LogFilter, Protocol, SyslogEvent};
use rusqlite::{params, Connection};
use std::collections::BTreeMap;
use std::path::Path;

pub struct LogDb {
    conn: Connection,
}

impl LogDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                received_at TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                source_port INTEGER NOT NULL,
                hostname TEXT NOT NULL,
                app_name TEXT NOT NULL,
                proc_id TEXT,
                msg_id TEXT,
                facility INTEGER NOT NULL,
                facility_name TEXT NOT NULL,
                severity INTEGER NOT NULL,
                severity_name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                topic TEXT,
                message TEXT NOT NULL,
                raw TEXT NOT NULL,
                explanation TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                fields_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_received ON events(id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
            CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);

            CREATE TABLE IF NOT EXISTS devices (
                ip TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                alias TEXT NOT NULL DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                message_count INTEGER NOT NULL DEFAULT 0,
                error_count INTEGER NOT NULL DEFAULT 0,
                warn_count INTEGER NOT NULL DEFAULT 0
            );
            ",
        )?;
        Ok(Self { conn })
    }

    pub fn insert_batch(&mut self, events: &mut [SyslogEvent], max_rows: usize) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut insert_ev = tx.prepare_cached(
                "INSERT INTO events (
                    received_at, timestamp, source_ip, source_port, hostname, app_name,
                    proc_id, msg_id, facility, facility_name, severity, severity_name,
                    protocol, topic, message, raw, explanation, tags_json, fields_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            )?;

            let mut upsert_dev = tx.prepare_cached(
                "INSERT INTO devices (ip, hostname, alias, first_seen, last_seen, message_count, error_count, warn_count)
                 VALUES (?1, ?2, '', ?3, ?3, 1, ?4, ?5)
                 ON CONFLICT(ip) DO UPDATE SET
                    hostname = CASE WHEN excluded.hostname != excluded.ip THEN excluded.hostname ELSE devices.hostname END,
                    last_seen = excluded.last_seen,
                    message_count = devices.message_count + 1,
                    error_count = devices.error_count + excluded.error_count,
                    warn_count = devices.warn_count + excluded.warn_count",
            )?;

            for ev in events.iter_mut() {
                let proto = match ev.protocol {
                    Protocol::Udp => "udp",
                    Protocol::Tcp => "tcp",
                };
                let tags_json = serde_json::to_string(&ev.tags).unwrap_or_else(|_| "[]".into());
                let fields_json = serde_json::to_string(&ev.fields).unwrap_or_else(|_| "{}".into());

                insert_ev.execute(params![
                    ev.received_at,
                    ev.timestamp,
                    ev.source_ip,
                    ev.source_port as i64,
                    ev.hostname,
                    ev.app_name,
                    ev.proc_id,
                    ev.msg_id,
                    ev.facility as i64,
                    ev.facility_name,
                    ev.severity as i64,
                    ev.severity_name,
                    proto,
                    ev.topic,
                    ev.message,
                    ev.raw,
                    ev.explanation,
                    tags_json,
                    fields_json,
                ])?;
                ev.id = tx.last_insert_rowid();

                let is_err: i64 = if ev.severity <= 3 { 1 } else { 0 };
                let is_warn: i64 = if ev.severity == 4 { 1 } else { 0 };
                upsert_dev.execute(params![
                    ev.source_ip,
                    ev.hostname,
                    ev.received_at,
                    is_err,
                    is_warn,
                ])?;
            }
        }
        tx.commit()?;

        // Opportunistic pruning if max_rows exceeded
        if max_rows > 0 {
            let count: i64 = self
                .conn
                .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                .unwrap_or(0);
            if count as usize > max_rows + 5_000 {
                let excess = count - max_rows as i64;
                let _ = self.conn.execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id ASC LIMIT ?1)",
                    params![excess],
                );
            }
        }

        Ok(())
    }

    pub fn query(&self, filter: &LogFilter) -> Result<Vec<SyslogEvent>> {
        let mut sql = String::from(
            "SELECT id, received_at, timestamp, source_ip, source_port, hostname, app_name,
                    proc_id, msg_id, facility, facility_name, severity, severity_name,
                    protocol, topic, message, raw, explanation, tags_json, fields_json
             FROM events WHERE 1=1",
        );
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(ip) = filter.source_ip.as_ref().filter(|s| !s.trim().is_empty()) {
            sql.push_str(" AND source_ip = ?");
            bind_vals.push(rusqlite::types::Value::Text(ip.trim().to_string()));
        }

        if let Some(sevs) = filter.severities.as_ref().filter(|v| !v.is_empty()) {
            let placeholders: Vec<&str> = sevs.iter().map(|_| "?").collect();
            sql.push_str(&format!(" AND severity IN ({})", placeholders.join(",")));
            for &s in sevs {
                bind_vals.push(rusqlite::types::Value::Integer(s as i64));
            }
        }

        if let Some(fac) = filter.facility {
            sql.push_str(" AND facility = ?");
            bind_vals.push(rusqlite::types::Value::Integer(fac as i64));
        }

        if let Some(topic) = filter.topic.as_ref().filter(|s| !s.trim().is_empty()) {
            sql.push_str(" AND (LOWER(COALESCE(topic, '')) LIKE ? OR LOWER(app_name) LIKE ?)");
            let pat = format!("%{}%", topic.trim().to_lowercase());
            bind_vals.push(rusqlite::types::Value::Text(pat.clone()));
            bind_vals.push(rusqlite::types::Value::Text(pat));
        }

        if let Some(q) = filter.search.as_ref().filter(|s| !s.trim().is_empty()) {
            sql.push_str(" AND (LOWER(message) LIKE ? OR LOWER(hostname) LIKE ? OR LOWER(app_name) LIKE ? OR LOWER(source_ip) LIKE ? OR LOWER(explanation) LIKE ?)");
            let pat = format!("%{}%", q.trim().to_lowercase());
            for _ in 0..5 {
                bind_vals.push(rusqlite::types::Value::Text(pat.clone()));
            }
        }

        let limit = filter.limit.unwrap_or(1000).min(10_000) as i64;
        let offset = filter.offset.unwrap_or(0) as i64;
        sql.push_str(" ORDER BY id DESC LIMIT ? OFFSET ?");
        bind_vals.push(rusqlite::types::Value::Integer(limit));
        bind_vals.push(rusqlite::types::Value::Integer(offset));

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind_vals), |r| {
            let proto_str: String = r.get(13)?;
            let tags_json: String = r.get(18)?;
            let fields_json: String = r.get(19)?;
            Ok(SyslogEvent {
                id: r.get(0)?,
                received_at: r.get(1)?,
                timestamp: r.get(2)?,
                source_ip: r.get(3)?,
                source_port: r.get::<_, i64>(4)? as u16,
                hostname: r.get(5)?,
                app_name: r.get(6)?,
                proc_id: r.get(7)?,
                msg_id: r.get(8)?,
                facility: r.get::<_, i64>(9)? as u8,
                facility_name: r.get(10)?,
                severity: r.get::<_, i64>(11)? as u8,
                severity_name: r.get(12)?,
                protocol: if proto_str == "tcp" {
                    Protocol::Tcp
                } else {
                    Protocol::Udp
                },
                topic: r.get(14)?,
                message: r.get(15)?,
                raw: r.get(16)?,
                explanation: r.get(17)?,
                tags: serde_json::from_str(&tags_json).unwrap_or_default(),
                fields: serde_json::from_str::<BTreeMap<String, String>>(&fields_json)
                    .unwrap_or_default(),
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT ip, hostname, alias, first_seen, last_seen, message_count, error_count, warn_count
             FROM devices ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceRecord {
                ip: r.get(0)?,
                hostname: r.get(1)?,
                alias: r.get(2)?,
                first_seen: r.get(3)?,
                last_seen: r.get(4)?,
                message_count: r.get::<_, i64>(5)? as u64,
                error_count: r.get::<_, i64>(6)? as u64,
                warn_count: r.get::<_, i64>(7)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn set_device_alias(&self, ip: &str, alias: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE devices SET alias = ?1 WHERE ip = ?2",
            params![alias.trim(), ip.trim()],
        )?;
        Ok(())
    }

    pub fn summary_counts(&self) -> (usize, u64, u64) {
        let devices: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))
            .unwrap_or(0);
        let errs: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events WHERE severity <= 3", [], |r| r.get(0))
            .unwrap_or(0);
        let warns: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events WHERE severity = 4", [], |r| r.get(0))
            .unwrap_or(0);
        (devices as usize, errs as u64, warns as u64)
    }

    pub fn clear_all(&self) -> Result<()> {
        self.conn.execute_batch("DELETE FROM events; DELETE FROM devices;")?;
        Ok(())
    }
}
