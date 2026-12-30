mod commands;
mod state;
mod updates;

use parking_lot::Mutex;
use logpie_core::{listen_on_start, SyslogEvent};
use logpie_server::SyslogServer;
use logpie_storage::{store_batch, AppPaths, ConfigStore, LogDb, LogFileWriter};
use state::AppState;
use std::sync::Arc;
use tauri::{Emitter, Manager};
use tokio::sync::{mpsc, oneshot};

pub fn run() {
    // Before the database opens: after an update the old version may still be closing.
    app_update::finish_update();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    tauri::Builder::default()
        .setup(|app| {
            let paths = AppPaths::resolve()?;
            let config_store = ConfigStore::new(paths.config_path.clone());
            let config = config_store.load();
            let db = Arc::new(Mutex::new(LogDb::open(&paths.db_path)?));
            let file_writer = Arc::new(LogFileWriter::new(paths.logs_dir.clone()));

            let (tx, mut rx) = mpsc::channel::<SyslogEvent>(16_384);

            // Spawn SyslogServer inside Tauri's async runtime
            let server = tauri::async_runtime::block_on(async {
                Arc::new(SyslogServer::new(tx))
            });

            let args: Vec<String> = std::env::args().collect();
            let auto_start = listen_on_start(&args, config.listener.auto_start);
            let initial_listener = config.listener.clone();

            let app_state = AppState {
                paths,
                config: Mutex::new(config),
                config_store,
                db: db.clone(),
                file_writer: file_writer.clone(),
                server: server.clone(),
            };
            app.manage(app_state);
            let (save_now, mut save_asked) = mpsc::channel::<oneshot::Sender<()>>(1);
            updates::start(app.handle(), save_now);

            // Background batcher: persists to logs/ + SQLite and emits batched events to UI
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_millis(150));
                let mut batch: Vec<SyslogEvent> = Vec::with_capacity(256);

                loop {
                    tokio::select! {
                        Some(ev) = rx.recv() => {
                            batch.push(ev);
                            while batch.len() < 250 {
                                match rx.try_recv() {
                                    Ok(next) => batch.push(next),
                                    Err(_) => break,
                                }
                            }
                        }
                        _ = ticker.tick() => {
                            if batch.is_empty() {
                                continue;
                            }
                            let st = handle.state::<AppState>();
                            let storage_cfg = st.config.lock().storage.clone();
                            store_batch(&mut st.db.lock(), &st.file_writer, &storage_cfg, &mut batch);
                            let _ = handle.emit("logpie://events-batch", &batch);
                            batch.clear();
                        }
                        Some(done) = save_asked.recv() => {
                            while let Ok(ev) = rx.try_recv() {
                                batch.push(ev);
                            }
                            let st = handle.state::<AppState>();
                            let storage_cfg = st.config.lock().storage.clone();
                            store_batch(&mut st.db.lock(), &st.file_writer, &storage_cfg, &mut batch);
                            batch.clear();
                            let _ = done.send(());
                        }
                    }
                }
            });

            // Background stats emitter (every 1s)
            let stats_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    ticker.tick().await;
                    let st = stats_handle.state::<AppState>();
                    let (dev_count, err_count, warn_count) = st.db.lock().summary_counts();
                    let stats = st.server.stats(dev_count, err_count, warn_count);
                    let _ = stats_handle.emit("logpie://stats", &stats);
                }
            });

            // Auto-start syslog listener if configured
            if auto_start {
                let srv = server.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = srv.start(initial_listener).await;
                });
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap,
            commands::start_server,
            commands::stop_server,
            commands::send_test_syslog,
            commands::query_logs,
            commands::get_devices,
            commands::set_device_alias,
            commands::clear_logs,
            commands::list_log_files,
            commands::read_log_file,
            commands::export_logs,
            commands::save_config,
            commands::open_logs_folder,
            commands::get_local_ips,
            commands::open_url,
            commands::app_info,
            updates::update_status,
            updates::update_choose,
            updates::update_action,
        ])
        .run(tauri::generate_context!())
        .expect("error while running LogPie");
}
