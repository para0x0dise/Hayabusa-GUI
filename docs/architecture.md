# Hayabusa GUI architecture

## Principle

Hayabusa is the only detection engine. Hayabusa GUI runs it, reads its output verbatim, parses the same EVTX files
(parsing only) so analysts can see raw events, and links and displays what Hayabusa found. No component
decides whether an event is malicious. Relationships the tool infers itself are stored separately, drawn in
a different style and always labelled **analyst-view link**.

## Components

```
 Hayabusa-GUI.exe (launcher: single instance, notification-area icon, embedded web UI + Hayabusa bundle)
   └─ soc_server (axum, 127.0.0.1 only, session token)                      default browser (Chrome, Edge, …)
        ├─ GET  /auth?code=…   one-time sign-in → HttpOnly cookie ◀──────── opened by the launcher / tray icon
        ├─ GET  / , /assets/*  the Svelte 5 web UI (embedded, no CDN)  ──▶  frontend (Svelte 5, TypeScript)
        ├─ POST /api/<method>  X-HG-Token header  ──▶  soc-core dispatcher ◀── fetch from every tab / window
        ├─ GET  /api/_events   live-update stream (changes from other windows, index ready, analysis done)
        ├─ GET  /dl/<id>       single-use download of an export
        ├─ POST /upload/<batch>/<path>  one .evtx file, streamed to disk (server installations only)
        └─ POST /__control/*   launcher-only (secret header): hand-over, quit
 soc-server.exe: the same server without the launcher (CLI: serve / ingest / import / call) for scripts and tests

soc-core
  ingest     enumerate .evtx → SHA-256 (read-only) → run Hayabusa ║ parse records → index → post-process
  hayabusa   verified binary (SHA-256 pinned), per-case rule set, dfir-timeline -t jsonl, verbatim load
  extract    field mapping by event ID → entities, edges, key events, processes, network connections
  store      SQLite case database (alerts, entities, edges, links, processes, annotations, offsets)
  search     Tantivy index of raw events (the "Raw events" data view)
  discover   Tantivy "detections index" of every Hayabusa detection: KQL / Lucene (kql.rs), virtual scrolling,
             histogram, field statistics, autocomplete values, surrounding events, CSV / JSONL export
  inv        the investigation: marks (phase, verdict, note, on-timeline, label, pin, tie, group), free-text
             timeline entries, exact undo, JSON export / import
  uistate    the global store on disk: global settings (ui-state.json), per-case state (case DB), defaults
  import     Hayabusa CSV / JSON / JSONL results (any profile) as a case
  links      alert↔event ties, process ancestry, correlation candidates, analyst-view links, clock skew
  narrative  template sentences + dashboard cards for a time range
  graph      graph / timeline / process-tree queries
  export     HTML, PDF (Edge), DOCX, CSV, JSON, IOC list, Sigma
  ioc        IOC list → Sigma rules for Hayabusa
  sigma      Sigma → Hayabusa logsource conversion (Rust port of sigma-to-hayabusa-converter; parity-tested
             against the Python tool on all SigmaHQ Windows rules: 4,824/4,824 identical)
  net        endpoint connection table (logon, RDP, SMB, NTLM, Kerberos, Sysmon 3, Security 5156) and the
             topology / device / connection-detail queries
  anomaly    built-in baseline rules (BA-001…014), stored apart from detections
  live       wevtutil export of local logs into the case (admin)
  api        one dispatcher for both transports
```

### Ingest pipeline

1. **Enumerate and hash.** Folders are searched recursively for `.evtx`. Every file is opened with
   `File::open` (read-only) and hashed (SHA-256) before anything else touches it.
2. **Rule set.** The pinned rules (hayabusa-rules `58f8f145…`) plus soc-tool's correlation rules, custom
   Sigma folders and IOC-generated rules are copied into `case/rules/` and every rule file is hashed. One
   configuration change is applied to the copy: `generate: true` on correlation rules, so the detections
   that make up a correlation are emitted by Hayabusa itself (listed in `case/rules/soc-tool-modified-rules.txt`).
3. **Hayabusa** (`dfir-timeline -t jsonl -w -O -b -A -m <level> -p soc-tool`) runs as a subprocess,
   once per input root, while the tool parses records with the **same EVTX parser revision Hayabusa
   uses** (hayabusa-evtx `152eb1b`). The UI stays responsive; progress is polled.
4. **Alerts** are loaded line by line from Hayabusa's JSONL. `raw_line` keeps each line byte-for-byte and
   `raw_sha256` its hash. Each alert is tied to its event by (input file, `EventRecordID`, `SystemTime`),
   the identity Hayabusa reports.
5. **Post-processing:** detection-backed edges, process ancestry (Sysmon GUIDs; 4688 by PID+time),
   correlation candidates, analyst-view links and clock-skew estimates, then the `conns` table.
6. **Baseline rules** over `conns`, `key_events`, `processes` and `alerts` (robust median/MAD per host-day,
   learning windows for first-time rules). Results go to `anomalies`, never to `alerts`.

### Rule sources

Before every analysis the analyst chooses extra rule sources: own folders (default `rules\custom` beside the exe),
community packs (`rules\packs\<name>\PACK.json`) and IOC lists. Each source is converted into
`case\rules\soc-tool-custom\NN-<kind>-<name>`; pack rules whose id or original Sigma id is already in the pinned set
are dropped; the analyst's rules are never dropped (a clashing id is re-derived). `rule_sources` maps every added
rule id to its source, and each alert row carries `source` / `source_name`, which drive the Hayabusa timeline (pinned
rules), the Custom Sigma timeline and the Alerts page.

### Progress

The pipeline is a list of weighted steps. A step's weight is its expected duration for this input
(seconds per GB × input size + fixed cost), learnt from earlier runs on the same machine
(`%APPDATA%\soc-tool\progress-calibration.json`). Parse progress counts records against the record total read from
each file's chunk headers; Hayabusa's scan phase is tracked through its process I/O counters, and its
post-processing phase (sorting/writing the timeline) and the index commit advance on elapsed time against their
expected duration. The ETA corrects the calibration by the speed observed so far.

### Child processes

Every child process (Hayabusa, wevtutil, Edge for PDF, reg) is started with `CREATE_NO_WINDOW`. Elevation is read
from the process token (no `whoami` child).

### Event identity

Each raw event's uid is (file id, EVTX record header number), unique within a file. Hayabusa reports
`<EventRecordID>`, which normally equals the header number, but differs in exported/re-saved logs and can
repeat inside merged files (EVTX-ATTACK-SAMPLES contains such files). Those records are recorded in
`erid_map` and alerts are joined on (file, EventRecordID, SystemTime). The acceptance test
`verify.event_links` checks that every alert resolves to an event with the same record ID, the same
microsecond timestamp and the same event ID.

## Technology choices

| Area | Choice | Why | Alternatives considered |
|---|---|---|---|
| Shell (2.0) | **Local web app**: a launcher starts an axum server on 127.0.0.1 and opens the default browser | Any number of real browser windows (detached pages and panels), the analyst's own browser (zoom, find, printing), the Clipboard API (localhost is a secure context), no WebView2 runtime; still a single 32 MB executable | Tauri 2 / WebView2 (1.x: one window, no multi-window sync), Electron (≥120 MB) |
| Detections index | **Tantivy** (per case, `case/discover/<build>/`) | Kibana Discover needs field:value / wildcard / range / phrase queries, top-N field statistics, histograms and sorted virtual scrolling over 650k+ rows in < 1 s: an inverted index with fast (columnar) fields does all of it in one place; the same engine already indexes the raw events | SQLite FTS5 (no per-field ranges / aggregations, slow sorting of large results), DuckDB (fast scans, weak full-text, no word positions; +30 MB) |
| Live sync | one global store (server side: `ui-state.json` + the case DB) + a fetch-streamed event channel | every window (tabs, detached pages, a second browser) sees changes at once; state survives restarts | BroadcastChannel only (same browser profile, lost on restart), WebSocket (more code, same effect) |
| Hayabusa packaging | **Embedded zip** (exe + rules + config + licenses), extracted once to `%LOCALAPPDATA%\soc-tool\hayabusa-4.4.0-<hash>` and checked against the pinned SHA-256 before every run | Single executable, tamper-evident, reproducible | Folder next to Hayabusa GUI; live-response build with encoded rules (fewer AV hits, but rule files can't be hashed or shown) |
| Raw-event parsing | **hayabusa-evtx** crate, same git revision as Hayabusa 4.4.0 | Records parse exactly as Hayabusa sees them; streaming, no temporary JSON | `hayabusa search -r ".*"` dump (2–4× input size on disk, slower) |
| Raw-event store | **Tantivy** full-text index | Lucene query syntax suits a Kibana-style bar; JSON field indexing gives `Field:value` on any event field; fast fields give time histograms and sorting; compressed doc store holds the raw event JSON. Handles tens of millions of documents. | SQLite FTS5 (slower and larger at this scale), DuckDB (weak full-text, +30 MB) |
| Case store | **SQLite** (bundled, WAL) | Relational joins for graph edges, links, process trees, annotations; one portable file; safe concurrent readers | DuckDB (column store, better for scans, not needed for these queries) |
| Frontend | **Svelte 5 + Vite + TypeScript** | Small runtime, fine-grained reactivity for large tables | React (larger bundle) |
| Graph | **Cytoscape.js + fcose** | Built-in A* path finding, compound styling, drag/zoom, layouts; enough for thousands of elements (server aggregates edges and caps by strongest detections) | Sigma.js/WebGL (scales further, weaker styling and algorithms), vis-network |
| Timeline | **Canvas** with d3-scale/d3-time-format | DOM timelines stall past ~10k items; canvas draws swimlanes, brush and density strip; server switches to binned squares when there are too many markers | vis-timeline |
| PDF | Microsoft Edge headless print of the HTML report | Same content and styling as the HTML report, no PDF library | WebView2 PrintToPdf (desktop only), a Rust PDF layout crate |
| DOCX | docx-rs | Pure Rust | — |

Bundle sizes: frontend JS 0.77 MB (0.24 MB gzip); Hayabusa GUI 35 MB including the 16 MB Hayabusa bundle.

## Scale

* Parsing is parallel per file (rayon) and per chunk inside large files. A single writer thread owns SQLite;
  Tantivy is written from the parser threads with periodic commits. Measured: 599 files (133 MB EVTX) →
  47,699 events and 40,653 Hayabusa detections in 38 s on this 8-vCPU VM, Hayabusa included.
* Raw JSON is kept only in Tantivy's compressed doc store; SQLite holds typed subsets (key events,
  processes, network connections, edges). For >10 GB of EVTX, plan on roughly 0.5–1× the EVTX size for the
  case folder.
* Views query on demand and cap results (graph edges, timeline markers fall back to bins, summary sentences).
* **Page cache (frontend).** Pages are rebuilt when opened and the backend answers one request at a time (one
  shared SQLite connection), so switching quickly between pages used to queue the same large queries behind each
  other. The frontend keeps the last 64 answers keyed by case folder, data version, method and parameters, shows
  them at once, and joins an identical request that is already on its way. Any call that is not on the read-only
  list (`api.ts`) clears the cache; the data version changes when a case is opened, an analysis finishes, offsets
  or annotations change. While an analysis runs nothing is cached.
* **Alerts table layout.** One row per Hayabusa output line, small columns first. The exact output line is not
  copied into the database: `raw_off` / `raw_len` point at it in Hayabusa's output file (kept in the case's
  `hayabusa` folder) and `raw_sha256` proves it unchanged when it is read back (`alert.raw`, **Show line**).
  The event fields (Hayabusa's AllFieldInfo) live in `alert_fields`, read through the `alert_all_fields` view by
  the detail panel, cross-host links and the attack summary. Measured on a real 745-file case (745 files, 649,258
  detections): database 3.48 GB → 1.88 GB; loading the detections 150 s → 112 s; building links 140 s → 66 s;
  every API answer identical (`work/tests/compare_cases.py`, 58 calls on both layouts). Cases from older builds
  keep their layout (line and fields inside the alerts rows); the view and `alert.raw` read both.
* **Search index text analysis.** New cases index words up to 256 characters (`soc_text`: Tantivy's default
  analysis with a higher length limit), so SHA-1 and SHA-256 hashes are searchable; older indexes keep
  Tantivy's default, which drops words of 40+ characters.
* **Warm-up and memory-mapping.** Opening a case starts one background job at background CPU and disk priority:
  it folds a large leftover journal back, then reads the database file once from start to end so the pages'
  first queries find it in Windows' file cache (skipped when the file is larger than half the free memory,
  stopped when the case closes or an analysis starts). SQLite reads through a memory map on local drives.
* **Indicator search** (`pivot`). Mentions come from the search index (exact user / ip / host fields, or the
  value as a phrase over the event and detection text), counted per host and over time with index
  aggregations; the rules from the detections' ids grouped in SQL; roles from `conns`, `host_ips` and
  `processes`.
* **Database journal.** An analysis writes gigabytes through SQLite's write-ahead log; while they stay there every
  page read first looks through the log's index. The log is folded back and truncated at the end of every analysis
  (finalize step), in the background when a case is opened with a log over 64 MB left behind, and on exit (the
  window closing closes the case). `journal_size_limit` keeps a reset log at most 64 MB.

## Offline and security

* No network access at runtime except a threat-intelligence lookup the analyst starts. `update-rules` is never
  called; the header shows **Local · offline**. The web UI loads nothing from other hosts (checked by the e2e security
  tests on every page).
* **Local web server security (2.0).** The server binds to 127.0.0.1 only (a random free port, or a fixed one from
  `--port` / `launcher.json`, with a fallback when it is taken). Every start makes a new 256-bit session token. The
  launcher opens the browser on a one-time sign-in URL (`/auth?code=…`, 2 minutes, single use) that sets an HttpOnly,
  SameSite=Strict cookie for the page; the page then receives the token in its HTML and sends it in the `X-HG-Token`
  header with every API call. Requests with a foreign `Host` header (DNS rebinding) get 421, a foreign `Origin` 401,
  CORS preflights 403; no CORS headers are ever sent. The page's CSP allows only its own origin (`default-src 'self'`,
  no inline scripts, no frames). Downloads are single-use links that need the cookie. The launcher's control endpoint
  (hand-over to a second start, quit) needs a secret from `instance.json` and refuses browsers. The log keeps method
  names and timings only; paths in warnings are replaced by `<path>`. A restarted server invalidates old tabs: they
  show "This tab is no longer signed in" and never sign themselves in again.
* **Uploads** exist only where `HAYABUSA_GUI_UPLOADS` names a folder (the Docker image; not the Windows program). They
  need the same token, host and origin as every API call. Each upload gets a new folder; names that could leave it,
  other file types, files without the EVTX signature and uploads that would fill the drive are refused; nothing is
  overwritten, and a finished upload is never changed or deleted by the program (`crates/core/src/upload.rs`).
* EVTX content is treated as data: never executed, never written to disk outside the case folder, HTML
  exports escape every value.
* Live collection exports with `wevtutil epl` into the case and analyses the copies.

## Provenance

Every case records the Hayabusa version and executable hash, release-zip hash, rules commit, rule-set hash,
rule options, custom/IOC rule sources, each Hayabusa run's exact arguments, exit code, output hash and
rule-parse-error count, and each input file's SHA-256. Every export embeds this block.
