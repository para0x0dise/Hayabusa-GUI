# Hayabusa GUI

**From a folder of Windows event logs to a finished attack timeline, in one program.**

![Hayabusa GUI in one minute: start it, analyse a folder of event logs, search like in Kibana, mark detections, edit the attack timeline, export it](docs/media/hayabusa-gui.gif)

1. **Start**: [download the zip](https://github.com/AhmadAnasweh/Hayabusa-GUI/releases/latest), unzip, double-click
   `Hayabusa-GUI.exe`. It opens in your browser and runs on your PC only.
2. **Analyse**: name the case, choose the folder with the `.evtx` files, start. Hayabusa does the detection.
3. **Search**: every detection with KQL or Lucene, like Kibana Discover.
4. **Mark**: right-click a detection, choose its attack phase.
5. **Look**: drag over the detection timeline to see what happened in that period.
6. **Build**: the Hayabusa Timeline builds itself from what you marked. Select, move, delete, write notes, pick a template.
7. **Export**: your timeline for the report, or the full details of every alert.

An unofficial investigation front end for [Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato
Security). A single Windows executable for SOC analysts and DFIR investigators: it runs Hayabusa 4.4.0 over EVTX
logs from many endpoints and turns the results into timelines, an alert channel, network topologies, per-device
pages, baseline anomaly dashboards, a process tree, a Kibana Discover-style search and an attack summary. Since 2.0
it is a **local web app**: double-click the executable and it opens in your browser (127.0.0.1 only). Mark detections
anywhere with a right-click and they build the **Hayabusa Timeline**, a report-ready attack timeline you copy into
Word as an image. Optional threat intelligence checks the case's public IP addresses with VirusTotal and/or AbuseIPDB
(your own keys).

Hayabusa is the detection engine. Everything Hayabusa GUI adds is labelled as such:

| Source | What it is | Where it appears |
|---|---|---|
| Hayabusa rules | the pinned hayabusa-rules set (Hayabusa's own rules + the complete SigmaHQ Windows set) | Hayabusa timeline, Alerts (high/critical) |
| Your Sigma rules | any folder of `.yml`/`.yaml` you choose before the analysis (default: `rules\custom` next to the exe); generic Sigma is converted for Sysmon and built-in logs (Rust port of `sigma-to-hayabusa-converter`, identical output on all 4,824 SigmaHQ Windows rules) | Alerts, Custom Sigma timeline |
| Community packs | mdecrevoisier (CC0), mbabinski, joesecurity, tsale (GPL-3.0), shipped in `rules\packs`; rules that duplicate a built-in rule are skipped | Alerts, Custom Sigma timeline |
| Baseline anomalies | built-in statistical rules (BA-001…014): connection/failed-logon/process spikes per host-day, first-time SMB/RDP contact between hosts, successful logon after password guessing, new accounts, rare processes, new services | Alerts, Anomaly dashboard |
| Threat intel (optional, online) | VirusTotal / AbuseIPDB answers for the case's public IP addresses, a high-risk country list (default NL, RU, UA, CN, SG, TH, VN, IR), and the first-seen rules BA-015 (an address or country new to a device within N days, default 1) and BA-016 (new to the case) | Threat intel, Alerts, Indicator search, Network topology |
| Analyst-view links | relationships inferred by joining events | graph, timeline |

All rules above are executed by Hayabusa except the baseline anomalies and the threat-intel verdicts, which are
computed by this tool and never stored as detections. The tool makes no network connection unless you start a
threat-intel lookup; only public IP addresses are sent, and API keys are stored encrypted with Windows DPAPI.

* Download: the latest Windows build is on the [Releases page](https://github.com/AhmadAnasweh/Hayabusa-GUI/releases/latest)
  (unzip, run `Hayabusa-GUI.exe`). Manual with screenshots: <https://ahmad.anasweh.com/#/notes/hayabusa-gui>

* Build: `powershell -ExecutionPolicy Bypass -File scripts\build.ps1` → `dist\Hayabusa-GUI.exe`
  (portable toolchain: `scripts\env.ps1` uses `toolchain\` in the repository or `..\toolchain`: Rust GNU target,
  WinLibs MinGW, Node; `-SkipBundle` reuses the Hayabusa bundle)
* Linux server: `docker compose up -d --build` runs it in a container (tested on Ubuntu Server 26.04 LTS), used from
  your own browser through an SSH tunnel or HTTPS: [Docker guide](docs/docker.md)
* Docs: [architecture](docs/architecture.md) · [user guide](docs/user-guide.md) ·
  [developer guide](docs/developer-guide.md) · [known limitations](docs/known-limitations.md) ·
  [test report](reports/TEST_REPORT.md) · [1.x test report](docs/test-report.md) ·
  [Hayabusa findings](docs/hayabusa-findings.md) · [Defender log](docs/defender-log.md)

## 2.0: a local web app

**How it launches.** `Hayabusa-GUI.exe` starts a small web server on `127.0.0.1` (a free port; a fixed one with
`--port N` or `launcher.json`) and opens your default browser, already signed in. Starting it again opens another
signed-in tab of the same instance. Its notification-area icon reopens the UI or quits; **Quit** in the header does the
same, and it also ends by itself 30 minutes after the last browser tab closed (`--idle-exit-min`). Settings, marks and
the last view come back on the next start. Command line: `Hayabusa-GUI.exe [--port N] [--no-browser] [--url-file F]
[--case DIR] [--idle-exit-min N] [--no-tray]`; `HAYABUSA_GUI_HOME` keeps every setting in one folder (portable use).

**Architecture.** One Rust process: the launcher (single instance, tray icon), the axum web server and the same core
as before (Hayabusa runner, SQLite case database, Tantivy indexes). The Svelte 5 web UI is embedded in the executable;
nothing is loaded from the internet. The detections of a case get their own Tantivy index (fast field:value, wildcard,
range and phrase queries, statistics and sorted scrolling over 650k+ detections in well under a second; why Tantivy:
[architecture](docs/architecture.md#technology-choices)). One global store, kept by the server, holds the time range,
query, filters, selection, marks, timeline entries and page settings: every page and every browser window shows a
change at once and it survives restarts. **Default** returns to the settings saved with **Save as default**.

**Security model.** Bound to 127.0.0.1 only. Every start creates a new session token; the browser is signed in with a
one-time URL (HttpOnly, SameSite=Strict cookie) and every API call carries the token, so other programs and web sites
on the same computer cannot use the API. Wrong `Host` headers (DNS rebinding), foreign `Origin`s and CORS preflights
are refused, no CORS headers are sent, the page runs under a strict Content-Security-Policy, downloads are single-use
links, and the log keeps only method names and timings. Tabs of a previous start say so and never sign in again.

**New and rebuilt pages.**
* **Search**: Kibana Discover over every Hayabusa detection: KQL or Lucene with colouring, autocomplete of fields,
  operators and real values, inline errors with "did you mean", history, saved searches, presets; field list with top
  values; filter pills (include / exclude, pin, disable, edit); a histogram (click or drag to set the time range);
  a virtual results table (columns add / remove / reorder / resize / fit to the data, sorting, Table / JSON rows,
  surrounding events), copy a whole column (all, unique, with counts), CSV / JSONL export.
* **Hayabusa Timeline**: the alert list on the left, a timeline graphic on the right that builds itself from what you
  mark: re-sorts and re-flows (animated) when an earlier event is added, phase boxes ordered by their first event;
  eight templates (vertical, horizontal, boxes, two sides, kill chain, by host, table, story); select many entries with
  the mouse and delete or move them together, notes on entries and phase boxes, free-text entries, undo / redo;
  **Copy image** (PNG at 2x, pastes into Word) and two export versions: **My timeline** (times, phases, notes) and
  **Full details** (plus everything about every alert) as Word, HTML, CSV, Markdown, PNG, SVG; redaction of hosts,
  IPs and users.
* **Marking everywhere**: right-click a detection on any page: phase (13 ATT&CK-style phases + your own, each with a
  colour), verdict, add to the timeline, note, pivots (same computer / user / rule, ±5 minutes), suggestions from
  MitreTactics that are never applied without your click; undo / redo (Ctrl+Z / Ctrl+Y).
* **Detection timeline** (rebuilt): drag selects a time range (also inside the current one), edges resize, the top
  band moves it, presets and start / end inputs, every host lane reachable, tooltips that stay on screen; the
  detections of the selected range are listed below it.
* **Open in new window** on any page or panel; all windows stay in sync and remember their size and position.
* **Import Hayabusa results** (Cases page): csv-timeline or json-timeline output of any profile as a new case.

**Tests.** `powershell -ExecutionPolicy Bypass -File tests\e2e\run.ps1` runs the end-to-end tests (Playwright,
headed Chrome and Edge, real mouse and keyboard) against `dist\Hayabusa-GUI.exe` on fresh copies of the public test
cases; `-Project chrome`, `-Spec search,marking`, `-Grep "..."` narrow it down, `-NoMainInstance` for the launcher spec.
Results and screenshots: [reports/TEST_REPORT.md](reports/TEST_REPORT.md), `reports/screenshots/`. Unit tests:
`cargo test -p soc-core -p soc-server` (from `scripts\env.ps1`).

## Licenses

* Hayabusa GUI (this code): GNU AGPL v3.0 (`LICENSE`).
* Hayabusa 4.4.0: GNU AGPL v3.0, © Yamato Security. Source: https://github.com/Yamato-Security/hayabusa/tree/v4.4.0.
  It is embedded unmodified; this tool only adds an output profile to its `config/profiles.yaml`.
* Detection rules (hayabusa-rules commit `58f8f145c65ed0bc0dcf888efde4ca9ca87ba846`, Sigma): Detection Rule
  License 1.1.
* Sigma conversion: port of Yamato Security's sigma-to-hayabusa-converter (GPL-3.0); its mapping tables are
  embedded unmodified (`crates/core/assets/sigma-mapping`).
* Community packs: licence of each pack in `rules/packs/<name>/PACK.json` and its LICENSE file.

All license texts ship in `dist/licenses/` and inside the embedded Hayabusa bundle.
