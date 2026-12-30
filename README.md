# LogPie

A syslog server and viewer for Windows 10 and 11. It listens for syslog messages from routers, switches and other
network devices, saves them as plain text files and in a SQLite database, and shows them live in a window with a
plain-English explanation of each message. One portable exe: settings and data stay next to it.

## What works today

- **Listening** on UDP and TCP (port 514 by default, both on). The bind address, the ports, which of the two is on, and
  whether listening starts with the program are settings. Over TCP one line is one message.
- **Parsing** of RFC 3164 and RFC 5424 messages, and of MikroTik RouterOS messages with their topics
  (`firewall,info`, `dhcp,info`, ...). A message in no known format is kept as it came.
- **Explanations**: firewall, DHCP, login, interface link, wireless and VPN/PPP messages get a short sentence saying
  what happened. From firewall messages the interfaces, MAC address, protocol, length, source and destination are picked
  out as fields. Other messages get the meaning of their severity and facility.
- **Live view**: newest messages first, with pause, a text search, a device filter and severity filters. The inspector
  beside the table shows the explanation, the fields and the raw packet of the selected message, with a button to copy
  the raw packet.
- **Storage**, both at once:
  - text files in `logs/`, one line per message: one file per day (`logs/YYYY-MM-DD.log`) or one folder per device
    (`logs/<IP>/YYYY-MM-DD.log`). Writing text files can be switched off.
  - a SQLite database (`logpie.db`, WAL mode) that the window reads. It keeps the newest messages up to a number you
    set (200,000 by default); older rows are removed.
- **Devices**: every address that sent a message, with its host name, message, warning and error counts and when it
  was last seen. A device can be given a friendly name.
- **Files**: lists the `.log` files in `logs/`, shows the last 1,500 lines of one, and opens the folder.
- **Export** of the newest messages that match the search and the device filter (up to 10,000) to a CSV file in `logs/`.
- **Clear** empties the database. The text files stay.
- **Setup page**: shows this PC's LAN address, RouterOS commands to copy that point a MikroTik router at it, PowerShell
  commands to copy that allow the port through Windows Firewall, and buttons that send a sample message (firewall, DHCP,
  login failure, link down) to LogPie itself to check that it is listening.
- Counters at the top: messages received and per second, devices, warnings, errors.
- A dark and a light theme.
- Updates itself from its GitHub releases (About, in the title bar): checks every week, every month or never, and
  installs on a click or by itself. Only downloads signed by the author are installed.

## Not built yet

- **Full-text search.** The search box filters the messages loaded in the window: the last 500 from the database when
  the program starts, plus those that arrive after, up to 5,000. Older messages in the database can't be searched from
  the window, and the database has no full-text index.
- **Export formats and filters.** Export writes CSV only, and doesn't apply the severity filter.
- **Deleting old data by age.** `retention_days` in `logpie.json` is not used. The program never deletes text files.
- **RFC 5424 structured data** is skipped, not shown as fields.
- **TCP with octet counting, and TLS.**
- **Changing Windows Firewall.** LogPie only shows the commands; you run them yourself.
- **Listener errors in the window.** When a port can't be opened (in use, for example), the window shows only that it
  is not listening, not why. Messages dropped under load are counted but not shown.
- **Remembering the theme.** It starts dark every time.

## Requirements

- Windows 10 or 11 with the WebView2 runtime (part of Windows 11).
- To build: Rust (stable), Node.js with npm, and PowerShell 7 (`pwsh`) for the publish script.

## Run, test and build

```powershell
cargo test --workspace                 # the libraries and the update code
cd tauri-app; npm install
cargo test --manifest-path src-tauri/Cargo.toml   # the app's own tests
node --test tests/updates.test.js      # the update section of About
npm run dev                            # run it
pwsh ../scripts/publish-win-x64.ps1    # dist/logpie.exe
```

The program writes `logpie.json` (settings), `logpie-update.json` (the update choices), `logpie.db` and `logs/` next to
its exe.

## Layout

| Path | What |
| --- | --- |
| `core/` | Parsing syslog messages and explaining them |
| `server/` | The UDP and TCP listeners, the sample message sender |
| `storage/` | Log files, the SQLite database, the settings file, export |
| `tauri-app/` | The window: Tauri 2 shell (`src-tauri/`) and plain HTML/CSS/JS (`ui/`) |
| `update/` | Self-update: finds the newest release, checks its signature, swaps the exe, restarts. No UI in it |
| `scripts/publish-win-x64.ps1` | Builds the release exe into `dist/` |
| `assets/` | The icon |

Issues and releases: <https://github.com/builtwithrust/logpie>

## Releases

Download the newest from [Releases](https://github.com/builtwithrust/logpie/releases/latest): unpack the zip into a folder of its own and start `logpie.exe`.

Releases are made by the workflow in `.github/workflows/build.yml`, not by hand: it runs the tests, builds the exe, zips and signs it (`scripts/package.py`), and publishes it when the version in `Cargo.toml` has no release yet.

## License

MIT. See [LICENSE](LICENSE).
