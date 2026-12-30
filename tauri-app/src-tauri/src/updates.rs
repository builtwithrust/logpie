//! Updates from inside the app: the commands the window calls, and how LogPie restarts.
use std::time::Duration;

use app_update::{Check, Host, Install, Status, Tool, Updater};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::{mpsc, oneshot};

use crate::state::AppState;

/// Asks the batcher to save everything received so far; it answers when that is done.
pub type SaveNow = mpsc::Sender<oneshot::Sender<()>>;

struct LogPie {
    app: AppHandle,
    save_now: SaveNow,
}

impl Host for LogPie {
    fn changed(&self, status: &Status) {
        let _ = self.app.emit("update-status", status);
    }

    /// Listening or stopped, as it is now: the user may have started or stopped it by hand.
    fn restart_args(&self) -> Vec<String> {
        let running = self.app.state::<AppState>().server.stats(0, 0, 0).running;
        vec![if running { "--listen" } else { "--stopped" }.into()]
    }

    fn close(&self) {
        self.app.state::<AppState>().server.stop();
        let (done, saved) = oneshot::channel();
        let _ = tauri::async_runtime::block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                if self.save_now.send(done).await.is_ok() {
                    let _ = saved.await;
                }
            })
            .await
        });
        self.app.exit(0);
    }
}

pub fn start(app: &AppHandle, save_now: SaveNow) {
    // The version About and the file details show (tauri.conf.json).
    let version = app.package_info().version.to_string();
    let tool = Tool { id: "logpie", name: "LogPie", version: Box::leak(version.into_boxed_str()) };
    app.manage(app_update::start(tool, LogPie { app: app.clone(), save_now }));
    app_update::clean_up();
}

#[tauri::command]
pub fn update_status(updater: State<Updater>) -> Status {
    updater.status()
}

#[tauri::command]
pub fn update_choose(updater: State<Updater>, check: Check, install: Install) {
    updater.choose(check, install);
}

#[tauri::command]
pub fn update_action(updater: State<Updater>, action: &str) {
    match action {
        "check" => updater.check_now(),
        "install" => updater.install(),
        _ => {}
    }
}
