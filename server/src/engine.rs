use anyhow::Result;
use chrono::Utc;
use parking_lot::Mutex;
use logpie_core::{parse_syslog, ListenerConfig, Protocol, ServerStats, SyslogEvent};
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Semaphore};

/// Longest syslog line accepted over TCP; longer lines are split so a peer cannot grow memory unbounded.
const MAX_TCP_LINE: u64 = 64 * 1024;
/// Concurrent TCP syslog senders; extra connections are refused.
const MAX_TCP_CLIENTS: usize = 256;
/// Idle TCP connections are dropped after this long without a complete line.
const TCP_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

pub struct SyslogServer {
    tx: mpsc::Sender<SyslogEvent>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    running: Arc<AtomicBool>,
    udp_listening: Arc<AtomicBool>,
    tcp_listening: Arc<AtomicBool>,
    udp_error: Arc<Mutex<Option<String>>>,
    tcp_error: Arc<Mutex<Option<String>>>,
    config: Arc<Mutex<ListenerConfig>>,
    started_at: Arc<Mutex<Option<String>>>,
    total_received: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    sec_counter: Arc<AtomicU64>,
    last_mps: Arc<AtomicU64>,
}

impl SyslogServer {
    pub fn new(tx: mpsc::Sender<SyslogEvent>) -> Self {
        let sec_counter = Arc::new(AtomicU64::new(0));
        let last_mps = Arc::new(AtomicU64::new(0));
        let sc = sec_counter.clone();
        let lm = last_mps.clone();

        // Background 1-second rate sampler
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                interval.tick().await;
                let count = sc.swap(0, Ordering::Relaxed);
                lm.store(count, Ordering::Relaxed);
            }
        });

        Self {
            tx,
            shutdown_tx: Mutex::new(None),
            running: Arc::new(AtomicBool::new(false)),
            udp_listening: Arc::new(AtomicBool::new(false)),
            tcp_listening: Arc::new(AtomicBool::new(false)),
            udp_error: Arc::new(Mutex::new(None)),
            tcp_error: Arc::new(Mutex::new(None)),
            config: Arc::new(Mutex::new(ListenerConfig::default())),
            started_at: Arc::new(Mutex::new(None)),
            total_received: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            sec_counter,
            last_mps,
        }
    }

    pub async fn start(&self, cfg: ListenerConfig) -> Result<ServerStats> {
        self.stop();

        let (shut_tx, shut_rx) = watch::channel(false);
        *self.shutdown_tx.lock() = Some(shut_tx);
        *self.config.lock() = cfg.clone();
        *self.udp_error.lock() = None;
        *self.tcp_error.lock() = None;
        self.udp_listening.store(false, Ordering::SeqCst);
        self.tcp_listening.store(false, Ordering::SeqCst);

        let mut any_started = false;

        if cfg.udp_enabled {
            let bind_str = format!("{}:{}", cfg.bind_addr, cfg.udp_port);
            match UdpSocket::bind(&bind_str).await {
                Ok(socket) => {
                    any_started = true;
                    self.udp_listening.store(true, Ordering::SeqCst);
                    let mut rx = shut_rx.clone();
                    let tx = self.tx.clone();
                    let total = self.total_received.clone();
                    let dropped = self.dropped.clone();
                    let sec = self.sec_counter.clone();
                    let udp_flag = self.udp_listening.clone();

                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65535];
                        loop {
                            tokio::select! {
                                _ = rx.changed() => {
                                    break;
                                }
                                res = socket.recv_from(&mut buf) => {
                                    match res {
                                        Ok((len, peer)) => {
                                            if len == 0 { continue; }
                                            let ev = parse_syslog(
                                                &buf[..len],
                                                peer.ip().to_string(),
                                                peer.port(),
                                                Protocol::Udp,
                                            );
                                            total.fetch_add(1, Ordering::Relaxed);
                                            sec.fetch_add(1, Ordering::Relaxed);
                                            if tx.try_send(ev).is_err() {
                                                dropped.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                        Err(e) => {
                                            tracing::warn!("UDP recv error: {}", e);
                                        }
                                    }
                                }
                            }
                        }
                        udp_flag.store(false, Ordering::SeqCst);
                    });
                }
                Err(e) => {
                    *self.udp_error.lock() = Some(format!("UDP bind {} failed: {}", bind_str, e));
                }
            }
        }

        if cfg.tcp_enabled {
            let bind_str = format!("{}:{}", cfg.bind_addr, cfg.tcp_port);
            match TcpListener::bind(&bind_str).await {
                Ok(listener) => {
                    any_started = true;
                    self.tcp_listening.store(true, Ordering::SeqCst);
                    let mut rx = shut_rx.clone();
                    let tx = self.tx.clone();
                    let total = self.total_received.clone();
                    let dropped = self.dropped.clone();
                    let sec = self.sec_counter.clone();
                    let tcp_flag = self.tcp_listening.clone();
                    let slots = Arc::new(Semaphore::new(MAX_TCP_CLIENTS));

                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = rx.changed() => {
                                    break;
                                }
                                res = listener.accept() => {
                                    match res {
                                        Ok((stream, peer)) => {
                                            let Ok(permit) = slots.clone().try_acquire_owned() else {
                                                tracing::warn!("TCP syslog client limit reached; refusing {}", peer);
                                                continue;
                                            };
                                            let c_tx = tx.clone();
                                            let c_total = total.clone();
                                            let c_dropped = dropped.clone();
                                            let c_sec = sec.clone();
                                            let c_rx = rx.clone();
                                            tokio::spawn(async move {
                                                handle_tcp_client(
                                                    stream, peer, c_tx, c_total, c_dropped, c_sec, c_rx
                                                ).await;
                                                drop(permit);
                                            });
                                        }
                                        Err(e) => {
                                            tracing::warn!("TCP accept error: {}", e);
                                        }
                                    }
                                }
                            }
                        }
                        tcp_flag.store(false, Ordering::SeqCst);
                    });
                }
                Err(e) => {
                    *self.tcp_error.lock() = Some(format!("TCP bind {} failed: {}", bind_str, e));
                }
            }
        }

        self.running.store(any_started, Ordering::SeqCst);
        if any_started {
            *self.started_at.lock() =
                Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        } else {
            *self.started_at.lock() = None;
        }

        Ok(self.stats(0, 0, 0))
    }

    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(true);
        }
        self.running.store(false, Ordering::SeqCst);
        self.udp_listening.store(false, Ordering::SeqCst);
        self.tcp_listening.store(false, Ordering::SeqCst);
        *self.started_at.lock() = None;
    }

    pub fn stats(&self, active_devices: usize, error_count: u64, warn_count: u64) -> ServerStats {
        let cfg = self.config.lock().clone();
        ServerStats {
            running: self.running.load(Ordering::SeqCst),
            udp_listening: self.udp_listening.load(Ordering::SeqCst),
            tcp_listening: self.tcp_listening.load(Ordering::SeqCst),
            udp_port: cfg.udp_port,
            tcp_port: cfg.tcp_port,
            bind_addr: cfg.bind_addr,
            udp_error: self.udp_error.lock().clone(),
            tcp_error: self.tcp_error.lock().clone(),
            total_received: self.total_received.load(Ordering::Relaxed),
            msgs_per_sec: self.last_mps.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            started_at: self.started_at.lock().clone(),
            active_devices,
            error_count,
            warn_count,
        }
    }
}

async fn handle_tcp_client(
    stream: TcpStream,
    peer: SocketAddr,
    tx: mpsc::Sender<SyslogEvent>,
    total: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    sec: Arc<AtomicU64>,
    mut shut_rx: watch::Receiver<bool>,
) {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::with_capacity(1024);
    loop {
        line.clear();
        let mut limited = (&mut reader).take(MAX_TCP_LINE);
        tokio::select! {
            _ = shut_rx.changed() => break,
            res = tokio::time::timeout(TCP_IDLE_TIMEOUT, limited.read_until(b'\n', &mut line)) => {
                let Ok(res) = res else { break };
                match res {
                    Ok(0) => break,
                    Ok(_) => {
                        let ev = parse_syslog(
                            &line,
                            peer.ip().to_string(),
                            peer.port(),
                            Protocol::Tcp,
                        );
                        total.fetch_add(1, Ordering::Relaxed);
                        sec.fetch_add(1, Ordering::Relaxed);
                        if tx.try_send(ev).is_err() {
                            dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

/// Sends a realistic sample syslog packet to localhost on the configured UDP port.
pub async fn send_test_packet(port: u16, kind: &str) -> Result<()> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let target = format!("127.0.0.1:{}", port);
    let now = chrono::Local::now().format("%b %e %H:%M:%S");

    let payload = match kind {
        "firewall" => format!(
            "<134>{} MikroTik-GW firewall,info forward: in:ether1 out:bridge1, connection-state:new src-mac 48:a9:8a:11:22:33, proto TCP (SYN), 192.168.88.50:54321->1.1.1.1:443, len 60",
            now
        ),
        "dhcp" => format!(
            "<134>{} MikroTik-GW dhcp,info dhcp1 assigned 192.168.88.42 for AA:BB:CC:DD:EE:FF",
            now
        ),
        "auth_fail" => format!(
            "<131>{} MikroTik-GW system,error,critical login failure for user admin from 203.0.113.45 via winbox",
            now
        ),
        "link_down" => format!(
            "<132>{} MikroTik-GW interface,warning ether2 link down",
            now
        ),
        _ => format!(
            "<134>{} MikroTik-GW system,info Test syslog message from LogPie",
            now
        ),
    };

    sock.send_to(payload.as_bytes(), target).await?;
    Ok(())
}

/// Best-effort detection of the primary local LAN IPv4 address for MikroTik setup instructions.
pub fn detect_local_ips() -> Vec<String> {
    let mut ips = Vec::new();
    for probe in ["8.8.8.8:80", "1.1.1.1:80", "192.168.1.1:80", "10.0.0.1:80"] {
        if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if let IpAddr::V4(v4) = local.ip() {
                        let s = v4.to_string();
                        if !v4.is_loopback() && !ips.contains(&s) {
                            ips.push(s);
                        }
                    }
                }
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    ips
}
