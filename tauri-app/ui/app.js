const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const { getCurrentWindow } = window.__TAURI__.window;

const state = {
  config: null,
  stats: null,
  events: [],
  devices: [],
  deviceMap: new Map(),
  selectedEventId: null,
  paused: false,
  activeSev: "all",
  search: "",
  deviceFilter: "",
  localIps: ["127.0.0.1"],
  logsDir: "",
};

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 2600);
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function sevBadgeClass(sev) {
  if (sev <= 3) return "badge-err";
  if (sev === 4) return "badge-warn";
  if (sev === 5) return "badge-notice";
  if (sev === 6) return "badge-info";
  return "badge-debug";
}

function formatTime(iso) {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  } catch {
    return iso.slice(11, 19);
  }
}

function deviceDisplay(ev) {
  const dev = state.deviceMap.get(ev.source_ip);
  if (dev && dev.alias) return `${dev.alias} (${ev.source_ip})`;
  if (ev.hostname && ev.hostname !== ev.source_ip) return `${ev.hostname}`;
  return ev.source_ip;
}

function updateStatsUI(stats) {
  if (!stats) return;
  state.stats = stats;
  const pill = $("status-pill");
  const pillText = $("status-pill-text");
  const btn = $("btn-toggle-server");

  if (stats.running) {
    pill.className = "status-pill running";
    pillText.textContent = "Listening";
    btn.textContent = "Stop Server";
    btn.className = "btn btn-danger btn-sm";
  } else {
    pill.className = "status-pill stopped";
    pillText.textContent = "Stopped";
    btn.textContent = "Start Server";
    btn.className = "btn btn-primary btn-sm";
  }

  const parts = [];
  if (stats.udp_listening) parts.push(`UDP ${stats.udp_port}`);
  if (stats.tcp_listening) parts.push(`TCP ${stats.tcp_port}`);
  $("kpi-listener").textContent = parts.length ? parts.join(" / ") : "Stopped";
  $("kpi-total").textContent = (stats.total_received ?? 0).toLocaleString();
  $("kpi-rate").textContent = `${stats.msgs_per_sec ?? 0} /s`;
  $("kpi-devices").textContent = (stats.active_devices ?? 0).toLocaleString();
  $("kpi-warns").textContent = (stats.warn_count ?? 0).toLocaleString();
  $("kpi-errs").textContent = (stats.error_count ?? 0).toLocaleString();
}

function matchesFilter(ev) {
  if (state.deviceFilter && ev.source_ip !== state.deviceFilter) return false;
  if (state.activeSev !== "all") {
    const allowed = state.activeSev.split(",").map(Number);
    if (!allowed.includes(ev.severity)) return false;
  }
  if (state.search) {
    const q = state.search.toLowerCase();
    const hay = `${ev.message} ${ev.hostname} ${ev.source_ip} ${ev.app_name} ${ev.topic || ""} ${ev.explanation}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

function renderLogTable() {
  const tbody = $("log-tbody");
  const empty = $("empty-state");
  const filtered = state.events.filter(matchesFilter).slice(0, 600);

  if (filtered.length === 0) {
    tbody.innerHTML = "";
    empty.style.display = "block";
    return;
  }
  empty.style.display = "none";

  const rows = filtered.map((ev) => {
    const sel = ev.id === state.selectedEventId ? "selected" : "";
    const topic = ev.topic || ev.app_name || "syslog";
    return `<tr data-id="${ev.id}" class="${sel}">
      <td>${escapeHtml(formatTime(ev.received_at))}</td>
      <td><span class="badge ${sevBadgeClass(ev.severity)}">${escapeHtml(ev.severity_name)}</span></td>
      <td title="${escapeHtml(ev.source_ip)}">${escapeHtml(deviceDisplay(ev))}</td>
      <td><span class="badge badge-topic">${escapeHtml(topic)}</span></td>
      <td class="msg-cell" title="${escapeHtml(ev.message)}">${escapeHtml(ev.message)}</td>
    </tr>`;
  });
  tbody.innerHTML = rows.join("");
}

function renderInspector(ev) {
  const body = $("inspector-body");
  if (!ev) {
    body.innerHTML = `<div class="inspector-placeholder">Select any log row to see its plain-English explanation, parsed fields, and raw packet.</div>`;
    return;
  }
  const fieldsHtml = Object.entries(ev.fields || {})
    .map(([k, v]) => `<div class="kv-key">${escapeHtml(k)}</div><div class="kv-val">${escapeHtml(v)}</div>`)
    .join("");

  const tagsHtml = (ev.tags || [])
    .map((t) => `<span class="badge badge-topic" style="margin-right:4px">${escapeHtml(t)}</span>`)
    .join("");

  body.innerHTML = `
    <div class="explain-box">
      <div class="explain-title">What this log means</div>
      <div>${escapeHtml(ev.explanation)}</div>
    </div>
    ${tagsHtml ? `<div style="margin-bottom:10px">${tagsHtml}</div>` : ""}
    <div class="kv-grid">
      <div class="kv-key">Received</div><div class="kv-val">${escapeHtml(ev.received_at)}</div>
      <div class="kv-key">Source</div><div class="kv-val">${escapeHtml(ev.source_ip)}:${ev.source_port} (${escapeHtml(ev.protocol.toUpperCase())})</div>
      <div class="kv-key">Hostname</div><div class="kv-val">${escapeHtml(ev.hostname)}</div>
      <div class="kv-key">Severity</div><div class="kv-val"><span class="badge ${sevBadgeClass(ev.severity)}">${ev.severity} — ${escapeHtml(ev.severity_name)}</span></div>
      <div class="kv-key">Facility</div><div class="kv-val">${ev.facility} — ${escapeHtml(ev.facility_name)}</div>
      <div class="kv-key">App / Topic</div><div class="kv-val">${escapeHtml(ev.topic || ev.app_name)}</div>
      ${fieldsHtml}
    </div>
    <div class="explain-title" style="margin-bottom:4px">Raw Syslog Packet</div>
    <div class="raw-box">${escapeHtml(ev.raw)}</div>
  `;
}

// Reload the device list (filter dropdown + Devices tab). Calls that arrive during a load run once after it.
let devicesLoading = false;
let devicesReloadQueued = false;
async function refreshDevices() {
  if (devicesLoading) { devicesReloadQueued = true; return; }
  devicesLoading = true;
  try {
    state.devices = await invoke("get_devices");
    renderDevices();
  } catch (_) {
    // keep the current list; the next stats tick retries
  } finally {
    devicesLoading = false;
    if (devicesReloadQueued) { devicesReloadQueued = false; refreshDevices(); }
  }
}

function renderDevices() {
  state.deviceMap.clear();
  for (const d of state.devices) state.deviceMap.set(d.ip, d);

  // Update dropdown
  const sel = $("filter-device");
  const prev = sel.value;
  sel.innerHTML = `<option value="">All Devices (${state.devices.length})</option>` +
    state.devices.map((d) => {
      const label = d.alias ? `${d.alias} (${d.ip})` : `${d.hostname} (${d.ip})`;
      return `<option value="${escapeHtml(d.ip)}">${escapeHtml(label)}</option>`;
    }).join("");
  sel.value = prev;

  const tbody = $("devices-tbody");
  tbody.innerHTML = state.devices.map((d) => `
    <tr>
      <td><code>${escapeHtml(d.ip)}</code></td>
      <td>${escapeHtml(d.hostname)}</td>
      <td><input class="input alias-input" data-ip="${escapeHtml(d.ip)}" value="${escapeHtml(d.alias)}" placeholder="Add friendly name..." /></td>
      <td>${d.message_count.toLocaleString()}</td>
      <td>${d.warn_count.toLocaleString()}</td>
      <td>${d.error_count.toLocaleString()}</td>
      <td>${escapeHtml(formatTime(d.last_seen))}</td>
      <td><button class="btn btn-ghost btn-xs filter-by-dev" data-ip="${escapeHtml(d.ip)}">View Logs</button></td>
    </tr>
  `).join("");
}

function renderSetup() {
  const primaryIp = state.localIps[0] || "192.168.88.10";
  const udpPort = state.config?.listener?.udp_port || 514;
  $("local-ips-list").innerHTML = state.localIps.map((ip) => `<span class="ip-chip">${escapeHtml(ip)}</span>`).join("");
  $("setup-logs-dir").textContent = state.logsDir;

  $("mikrotik-snippet").textContent =
`/system logging action add name=logpie target=remote remote=${primaryIp} remote-port=${udpPort}
/system logging add topics=info,warning,error,critical action=logpie`;

  $("firewall-snippet").textContent =
`New-NetFirewallRule -DisplayName "LogPie (UDP ${udpPort})" -Direction Inbound -Protocol UDP -LocalPort ${udpPort} -Action Allow
New-NetFirewallRule -DisplayName "LogPie (TCP ${udpPort})" -Direction Inbound -Protocol TCP -LocalPort ${udpPort} -Action Allow`;
}

function loadConfigIntoForm(cfg) {
  if (!cfg) return;
  $("cfg-bind").value = cfg.listener.bind_addr;
  $("cfg-udp-port").value = cfg.listener.udp_port;
  $("cfg-tcp-port").value = cfg.listener.tcp_port;
  $("cfg-udp-enabled").checked = cfg.listener.udp_enabled;
  $("cfg-tcp-enabled").checked = cfg.listener.tcp_enabled;
  $("cfg-auto-start").checked = cfg.listener.auto_start;
  $("cfg-write-text").checked = cfg.storage.write_text_logs;
  $("cfg-layout").value = cfg.storage.log_layout;
  $("cfg-max-rows").value = cfg.storage.max_db_rows;
}

async function refreshFiles() {
  const files = await invoke("list_log_files");
  const list = $("files-list");
  if (!files.length) {
    list.innerHTML = `<div class="muted" style="padding:12px">No .log files saved yet.</div>`;
    return;
  }
  list.innerHTML = files.map((f) => `
    <div class="file-item" data-path="${escapeHtml(f.rel_path)}">
      <div class="file-item-name">${escapeHtml(f.rel_path)}</div>
      <div class="file-item-meta">${(f.size_bytes / 1024).toFixed(1)} KB • ${escapeHtml(f.modified_at)}</div>
    </div>
  `).join("");
}

let aboutLoaded = false;
async function loadAbout() {
  if (aboutLoaded) return;
  try {
    const info = await invoke("app_info");
    $("about-version").textContent = info.version;
    const link = (id, text, url) => {
      const a = $(id);
      a.textContent = text;
      a.dataset.url = url;
    };
    link("about-author", info.author, `mailto:${info.author}`);
    link("about-repository", info.repository, info.repository);
    aboutLoaded = true;
  } catch (_) {
    // Leave the placeholders; updates below still work.
  }
}

function openAbout() {
  loadAbout();
  $("about-modal").classList.remove("hidden");
}

function closeAbout() {
  $("about-modal").classList.add("hidden");
}

function switchView(name) {
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
  if (name === "files") refreshFiles();
  if (name === "devices") invoke("get_devices").then((d) => { state.devices = d; renderDevices(); });
}

async function init() {
  const win = getCurrentWindow();
  $("win-min").onclick = () => win.minimize();
  $("win-max").onclick = () => win.toggleMaximize();
  $("win-close").onclick = () => win.close();

  $("btn-theme").onclick = () => {
    const html = document.documentElement;
    const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
    html.setAttribute("data-theme", next);
  };

  $("openAbout").onclick = openAbout;
  $("about-close").onclick = closeAbout;
  $("about-modal").onclick = async (e) => {
    const link = e.target.closest(".about-link");
    if (link) {
      e.preventDefault();
      try {
        await invoke("open_url", { url: link.dataset.url });
      } catch (err) {
        showToast(`Could not open the link: ${err}`);
      }
      return;
    }
    if (e.target === $("about-modal")) closeAbout();
  };
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("about-modal").classList.contains("hidden")) closeAbout();
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => switchView(btn.dataset.view);
  });

  $("btn-toggle-server").onclick = async () => {
    if (state.stats?.running) {
      const s = await invoke("stop_server");
      updateStatsUI(s);
      showToast("Syslog server stopped");
    } else {
      const s = await invoke("start_server", { listener: null });
      updateStatsUI(s);
      showToast("Syslog server started");
    }
  };

  $("filter-search").oninput = (e) => {
    state.search = e.target.value;
    renderLogTable();
  };
  $("filter-device").onchange = (e) => {
    state.deviceFilter = e.target.value;
    renderLogTable();
  };
  $("sev-pills").onclick = (e) => {
    const btn = e.target.closest(".sev-pill");
    if (!btn) return;
    document.querySelectorAll(".sev-pill").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.activeSev = btn.dataset.sev;
    renderLogTable();
  };

  $("btn-pause").onclick = () => {
    state.paused = !state.paused;
    $("btn-pause").textContent = state.paused ? "Resume" : "Pause";
    showToast(state.paused ? "Live stream paused" : "Live stream resumed");
  };

  $("btn-test-pkt").onclick = async () => {
    const kinds = ["firewall", "dhcp", "auth_fail", "link_down"];
    const pick = kinds[Math.floor(Math.random() * kinds.length)];
    await invoke("send_test_syslog", { kind: pick });
    showToast(`Sent test ${pick} packet`);
  };

  document.querySelectorAll(".test-kind").forEach((btn) => {
    btn.onclick = async () => {
      await invoke("send_test_syslog", { kind: btn.dataset.kind });
      showToast(`Sent test ${btn.dataset.kind} packet`);
    };
  });

  $("btn-clear").onclick = async () => {
    await invoke("clear_logs");
    state.events = [];
    state.devices = [];
    state.selectedEventId = null;
    renderLogTable();
    renderInspector(null);
    renderDevices();
    showToast("Cleared indexed logs (text files in logs/ are preserved)");
  };

  $("btn-export").onclick = async () => {
    const out = await invoke("export_logs", {
      filter: {
        search: state.search || null,
        source_ip: state.deviceFilter || null,
        limit: 10000,
      },
      format: "csv",
    });
    showToast(`Exported to ${out}`);
  };

  $("log-tbody").onclick = (e) => {
    const tr = e.target.closest("tr");
    if (!tr) return;
    const id = Number(tr.dataset.id);
    state.selectedEventId = id;
    const ev = state.events.find((x) => x.id === id);
    renderInspector(ev);
    renderLogTable();
  };

  $("btn-copy-raw").onclick = () => {
    const ev = state.events.find((x) => x.id === state.selectedEventId);
    if (!ev) return;
    navigator.clipboard.writeText(ev.raw);
    showToast("Raw syslog copied");
  };

  $("devices-tbody").addEventListener("change", async (e) => {
    if (!e.target.classList.contains("alias-input")) return;
    const ip = e.target.dataset.ip;
    state.devices = await invoke("set_device_alias", { ip, alias: e.target.value });
    renderDevices();
    renderLogTable();
    showToast(`Saved alias for ${ip}`);
  });

  $("devices-tbody").addEventListener("click", (e) => {
    const btn = e.target.closest(".filter-by-dev");
    if (!btn) return;
    state.deviceFilter = btn.dataset.ip;
    $("filter-device").value = btn.dataset.ip;
    switchView("live");
    renderLogTable();
  });

  $("btn-refresh-devices").onclick = async () => {
    state.devices = await invoke("get_devices");
    renderDevices();
  };

  $("btn-refresh-files").onclick = refreshFiles;
  $("btn-open-logs-dir").onclick = () => invoke("open_logs_folder");

  $("files-list").onclick = async (e) => {
    const item = e.target.closest(".file-item");
    if (!item) return;
    document.querySelectorAll(".file-item").forEach((el) => el.classList.remove("active"));
    item.classList.add("active");
    const rel = item.dataset.path;
    $("file-viewer-title").textContent = rel;
    const lines = await invoke("read_log_file", { relPath: rel, maxLines: 1500 });
    $("file-viewer-content").textContent = lines.join("\n");
  };

  $("btn-copy-mikrotik").onclick = () => {
    navigator.clipboard.writeText($("mikrotik-snippet").textContent);
    showToast("MikroTik commands copied");
  };
  $("btn-copy-firewall").onclick = () => {
    navigator.clipboard.writeText($("firewall-snippet").textContent);
    showToast("Firewall PowerShell commands copied");
  };

  $("btn-save-cfg").onclick = async () => {
    const nextCfg = {
      ...state.config,
      listener: {
        bind_addr: $("cfg-bind").value.trim() || "0.0.0.0",
        udp_enabled: $("cfg-udp-enabled").checked,
        udp_port: Number($("cfg-udp-port").value) || 514,
        tcp_enabled: $("cfg-tcp-enabled").checked,
        tcp_port: Number($("cfg-tcp-port").value) || 514,
        auto_start: $("cfg-auto-start").checked,
      },
      storage: {
        ...state.config.storage,
        write_text_logs: $("cfg-write-text").checked,
        log_layout: $("cfg-layout").value,
        max_db_rows: Number($("cfg-max-rows").value) || 200000,
      },
    };
    state.config = await invoke("save_config", { config: nextCfg });
    const stats = await invoke("start_server", { listener: nextCfg.listener });
    updateStatsUI(stats);
    renderSetup();
    showToast("Configuration saved & listener restarted");
  };

  // Bootstrap initial data
  const boot = await invoke("get_bootstrap");
  state.config = boot.config;
  state.localIps = boot.local_ips;
  state.logsDir = boot.logs_dir;
  state.events = boot.recent_events || [];
  state.devices = boot.devices || [];

  updateStatsUI(boot.stats);
  loadConfigIntoForm(boot.config);
  renderDevices();
  renderSetup();
  renderLogTable();

  // Live event listeners
  await listen("logpie://events-batch", (event) => {
    const incoming = event.payload || [];
    if (!incoming.length) return;
    // A new sender: show it in the device filter right away (even while paused).
    if (incoming.some((ev) => !state.deviceMap.has(ev.source_ip))) refreshDevices();
    if (state.paused) return;
    // Prepend newest first
    state.events = [...incoming.reverse(), ...state.events].slice(0, state.config?.max_ui_rows || 5000);
    renderLogTable();
  });

  await listen("logpie://stats", (event) => {
    updateStatsUI(event.payload);
    // Both count the same devices table: a difference means the list is stale (new device, or cleared).
    if ((event.payload?.active_devices ?? 0) !== state.devices.length) refreshDevices();
  });
}

window.addEventListener("DOMContentLoaded", init);
