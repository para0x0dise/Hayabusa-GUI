//! One JSON dispatcher used by both transports: Tauri IPC (1.exe) and HTTP (browser / Playwright).

use crate::case::Case;
use crate::hayabusa::HayabusaDist;
use crate::ingest::{IngestRequest, Progress, ProgressHandle};
use crate::search::SearchRequest;
use crate::store::query_json;
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::{Mutex, RwLock};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

pub struct AppState {
    pub case: RwLock<Option<Arc<Case>>>,
    pub progress: ProgressHandle,
    pub dist: RwLock<Option<HayabusaDist>>,
    pub dist_error: RwLock<Option<String>>,
    pub settings_dir: PathBuf,
    pub mode: String,
    /// `rules` folder next to the executable: `packs\<name>` (community packs) and `custom` (the
    /// analyst's own rules, picked up automatically)
    pub rules_root: PathBuf,
    /// the threat-intelligence lookup in the background (at most one at a time) and its Stop switch
    pub intel: crate::intel::IntelHandle,
    pub intel_stop: Arc<std::sync::atomic::AtomicBool>,
    /// providers to check right after the analysis that is running (asked before it started)
    pub intel_after_ingest: Mutex<Vec<crate::intel::Provider>>,
    /// live changes for every open page and window (streamed by the web server)
    pub bus: Arc<crate::events::EventBus>,
    /// marks of the open case, cached per revision (searches join them)
    marks_cache: Mutex<Option<(PathBuf, u64, Arc<crate::discover::Marks>)>>,
    /// set by the web server: how to end the program cleanly ("Quit")
    pub quit: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// set by the web server: address, start time, connected windows
    pub server_info: RwLock<Value>,
    /// set by the launcher: restart elevated (live collection of the Security log needs administrator rights)
    pub elevate: Mutex<Option<Box<dyn Fn() -> std::result::Result<(), String> + Send + Sync>>>,
    /// evidence sent by the browser (server installations only)
    pub uploads: crate::upload::Uploads,
}

/// The `rules` folder that ships next to the executable (dist\rules). Developers running from
/// target\release get the repository's `rules` folder.
pub fn find_rules_root() -> PathBuf {
    if let Ok(v) = std::env::var("SOC_RULES_ROOT") {
        return PathBuf::from(v);
    }
    let exe = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_else(|| PathBuf::from("."));
    let mut d = Some(exe.clone());
    for _ in 0..4 {
        if let Some(x) = &d {
            if x.join("rules").join("packs").is_dir() {
                return x.join("rules");
            }
            d = x.parent().map(|p| p.to_path_buf());
        }
    }
    exe.join("rules")
}

/// How a case folder is written in the recent list. On Windows D:/x and D:\\x are the same folder.
fn case_path(dir: &str) -> String {
    if cfg!(windows) { dir.replace('/', "\\") } else { dir.to_string() }
}
/// What makes two case folders the same one (Windows ignores case, Linux does not).
fn case_key(dir: &str) -> String {
    if cfg!(windows) { dir.to_ascii_lowercase() } else { dir.to_string() }
}
/// Folders offered first by the folder browser of a server installation (HAYABUSA_GUI_ROOTS=/evidence:/cases).
fn browse_roots() -> Vec<PathBuf> {
    std::env::var_os("HAYABUSA_GUI_ROOTS").map(|v| std::env::split_paths(&v).filter(|p| p.is_dir()).collect()).unwrap_or_default()
}

impl AppState {
    pub fn new(dist_dir: Option<PathBuf>, settings_dir: PathBuf, mode: &str) -> Self {
        let (dist, err) = match dist_dir.map(|d| HayabusaDist::open(&d)) {
            Some(Ok(d)) => (Some(d), None),
            Some(Err(e)) => (None, Some(format!("{e:#}"))),
            None => (None, Some("Hayabusa distribution not configured".into())),
        };
        let _ = std::fs::create_dir_all(&settings_dir);
        let rules_root = find_rules_root();
        let _ = std::fs::create_dir_all(rules_root.join("custom"));
        Self {
            case: RwLock::new(None), progress: Arc::new(Mutex::new(Progress::default())), dist: RwLock::new(dist), dist_error: RwLock::new(err), settings_dir, mode: mode.into(), rules_root,
            intel: Arc::new(Mutex::new(crate::intel::IntelProgress::default())), intel_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)), intel_after_ingest: Mutex::new(Vec::new()),
            bus: Arc::new(crate::events::EventBus::default()), marks_cache: Mutex::new(None), quit: Mutex::new(None), server_info: RwLock::new(Value::Null), elevate: Mutex::new(None),
            uploads: crate::upload::Uploads::from_env(),
        }
    }
    fn case(&self) -> Result<Arc<Case>> {
        self.case.read().clone().ok_or_else(|| anyhow!("no_case: open or create a case first"))
    }
    pub fn calibration_path(&self) -> PathBuf {
        self.settings_dir.join("progress-calibration.json")
    }
    fn recent_path(&self) -> PathBuf {
        self.settings_dir.join("recent-cases.json")
    }
    /// Recent cases, one entry per case folder (D:/x and D:\x are the same folder), newest first, only
    /// folders that still hold a case.
    fn recent(&self) -> Vec<String> {
        let v: Vec<String> = std::fs::read(self.recent_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        v.into_iter()
            .map(|d| case_path(&d))
            .filter(|d| std::path::Path::new(d).join("case.json").exists() && seen.insert(case_key(d)))
            .collect()
    }
    fn remember(&self, dir: &str) {
        let dir = case_path(dir);
        let mut v = self.recent();
        v.retain(|x| case_key(x) != case_key(&dir));
        v.insert(0, dir);
        v.truncate(12);
        let _ = std::fs::write(self.recent_path(), serde_json::to_vec_pretty(&v).unwrap_or_default());
    }
}

fn p<T: DeserializeOwned + Default>(v: &Value) -> Result<T> {
    if v.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(v.clone()).context("invalid parameters")
}
fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| anyhow!("missing parameter {k}"))
}
fn i(v: &Value, k: &str) -> Result<i64> {
    v.get(k).and_then(Value::as_i64).ok_or_else(|| anyhow!("missing parameter {k}"))
}
fn oi(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(Value::as_i64)
}

pub fn dispatch(st: &Arc<AppState>, method: &str, params: &Value) -> Result<Value> {
    if let Some(r) = dispatch_web(st, method, params) {
        return r;
    }
    match method {
        "status" => {
            let case = st.case.read().clone();
            let intel = {
                let g = st.intel.lock();
                json!({"running": g.running, "done": g.done, "total": g.total, "providers": g.providers, "case_dir": g.case_dir, "finished": g.finished})
            };
            Ok(json!({
                "tool": crate::TOOL_NAME, "tool_version": crate::TOOL_VERSION, "mode": st.mode,
                "hayabusa": st.dist.read().clone(), "hayabusa_error": st.dist_error.read().clone(),
                "case": case.as_ref().map(|c| json!({"dir": c.dir.to_string_lossy(), "manifest": c.manifest.read().clone()})),
                "progress": st.progress.lock().clone(), "elevated": crate::live::is_elevated(),
                "recent": st.recent(),
                "intel": intel,
                "discover": case.as_ref().map(|c| json!({"ready": c.discover.read().is_some(), "state": &*c.discover_state.lock()})),
                "server": st.server_info.read().clone(),
                "platform": {"os": std::env::consts::OS, "sep": std::path::MAIN_SEPARATOR_STR, "cases_root": std::env::var("HAYABUSA_GUI_CASES").ok(), "uploads": st.uploads.root().map(|p| p.to_string_lossy().into_owned())},
            }))
        }
        "progress" => Ok(json!(st.progress.lock().clone())),
        "upload.begin" => st.uploads.begin(params.get("label").and_then(Value::as_str).unwrap_or(""), oi(params, "bytes").unwrap_or(0).max(0) as u64),
        "upload.finish" => st.uploads.finish(s(params, "id")?),
        "upload.discard" => st.uploads.discard(s(params, "id")?),
        "case.create" => {
            ensure_idle(st)?;
            let dir = PathBuf::from(s(params, "dir")?);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("case");
            let c = Arc::new(Case::create(&dir, name)?);
            *st.case.write() = Some(c);
            st.remember(&dir.to_string_lossy());
            st.bus.publish(json!({"type": "case", "dir": dir.to_string_lossy()}));
            Ok(json!({"dir": dir.to_string_lossy()}))
        }
        "case.open" => {
            ensure_idle(st)?;
            let dir = PathBuf::from(s(params, "dir")?);
            let c = Arc::new(Case::open(&dir)?);
            *st.case.write() = Some(c.clone());
            st.remember(&dir.to_string_lossy());
            *st.progress.lock() = Progress::default();
            // the detections index is checked (and built in the background if needed) right away
            crate::discover::ensure(&c, Some(publisher(st)));
            st.bus.publish(json!({"type": "case", "dir": dir.to_string_lossy()}));
            Ok(json!({"dir": dir.to_string_lossy()}))
        }
        "case.close" => {
            ensure_idle(st)?;
            *st.case.write() = None;
            st.bus.publish(json!({"type": "case", "dir": null}));
            Ok(json!({}))
        }
        "case.overview" => {
            let c = st.case()?;
            let db = c.db.lock();
            let files = query_json(&db, "SELECT id, path, sha256, size, host, host_source, channel, records, parse_errors, first_ts, last_ts FROM files ORDER BY host, path", &[])?;
            let hosts = query_json(&db, "SELECT host, COUNT(*) AS files, SUM(records) AS records, MIN(first_ts) AS first_ts, MAX(last_ts) AS last_ts, GROUP_CONCAT(DISTINCT host_source) AS host_source FROM files GROUP BY host ORDER BY host", &[])?;
            let runs = query_json(&db, "SELECT id, started, finished, args, exit_code, output_path, output_sha256, rows, stderr_tail, COALESCE(rule_parse_errors, 0) AS rule_parse_errors, rules_loaded FROM hayabusa_runs ORDER BY id", &[])?;
            let counts = query_json(&db, "SELECT (SELECT COUNT(*) FROM alerts) AS alerts, (SELECT COALESCE(SUM(records),0) FROM files) AS events, (SELECT COUNT(*) FROM links) AS links, (SELECT COUNT(*) FROM entities) AS entities, (SELECT COUNT(*) FROM processes) AS processes, (SELECT MIN(ts) FROM alerts) AS first_alert, (SELECT MAX(ts) FROM alerts) AS last_alert, (SELECT MIN(first_ts) FROM files) AS first_event, (SELECT MAX(last_ts) FROM files) AS last_event", &[])?;
            let modified_rules = std::fs::read_to_string(c.dir.join("rules").join("soc-tool-modified-rules.txt")).unwrap_or_default();
            Ok(json!({"manifest": c.manifest.read().clone(), "files": files, "hosts": hosts, "runs": runs, "counts": counts.into_iter().next(), "modified_rules": modified_rules.lines().collect::<Vec<_>>()}))
        }
        "case.set_notes" => {
            let c = st.case()?;
            c.manifest.write().notes = s(params, "notes")?.to_string();
            c.save_manifest()?;
            Ok(json!({}))
        }
        "ingest.start" => {
            ensure_idle(st)?;
            let c = st.case()?;
            let dist = st.dist.read().clone().ok_or_else(|| anyhow!("Hayabusa is not available: {}", st.dist_error.read().clone().unwrap_or_default()))?;
            let req: IngestRequest = p(params)?;
            if req.inputs.is_empty() {
                bail!("Choose at least one folder or .evtx file");
            }
            crate::ingest::check_inputs(&c.dir, &req.inputs)?;
            // threat intel asked for before the analysis: checked as soon as it has finished
            let wanted: Vec<crate::intel::Provider> = params.get("intel_providers").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().and_then(crate::intel::Provider::parse)).collect()).unwrap_or_default();
            for prov in &wanted {
                if crate::intel::stored_key(&st.settings_dir, *prov).is_none() {
                    bail!("no_key: enter the {} API key first", prov.name());
                }
            }
            *st.intel_after_ingest.lock() = wanted;
            start_ingest(st, c, dist, req);
            Ok(json!({"started": true}))
        }
        "live.collect" => {
            ensure_idle(st)?;
            let c = st.case()?;
            let dist = st.dist.read().clone().ok_or_else(|| anyhow!("Hayabusa is not available"))?;
            if !cfg!(windows) {
                bail!("Live collection exports the event logs of the Windows computer Hayabusa GUI runs on; it is not available on Linux. Copy the .evtx files here and add them as evidence.");
            }
            if !crate::live::is_elevated() {
                bail!("needs_admin: restart Hayabusa GUI as administrator to collect live logs (the Security log is admin-only)");
            }
            let st2 = st.clone();
            let cal = st.calibration_path();
            let mut base: IngestRequest = p(params)?;
            {
                let mut g = st.progress.lock();
                *g = Progress { running: true, phase: "live-collect".into(), message: "Exporting local event logs with wevtutil".into(), ..Default::default() };
            }
            std::thread::spawn(move || {
                let prog = st2.progress.clone();
                match crate::live::collect(&c.dir, |m| prog.lock().message = m.to_string()) {
                    Ok(folder) => {
                        base.inputs = vec![folder.to_string_lossy().into_owned()];
                        let _ = crate::ingest::run_ingest(c, dist, base, prog, Some(cal));
                    }
                    Err(e) => {
                        let mut g = prog.lock();
                        g.running = false;
                        g.phase = "failed".into();
                        g.error = Some(format!("{e:#}"));
                    }
                }
            });
            Ok(json!({"started": true}))
        }
        "alerts.list" => {
            let c = st.case()?;
            let q = params.get("query").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let lo = oi(params, "from_ts").unwrap_or(i64::MIN);
            let hi = oi(params, "to_ts").unwrap_or(i64::MAX);
            let min = oi(params, "min_level").unwrap_or(0);
            let limit = oi(params, "limit").unwrap_or(200).clamp(1, 5000);
            let offset = oi(params, "offset").unwrap_or(0).max(0);
            let host = params.get("host").and_then(Value::as_str).unwrap_or("").to_ascii_uppercase();
            let rule = params.get("rule_id").and_then(Value::as_str).unwrap_or("").to_string();
            let ids_param: Vec<i64> = params.get("ids").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
            let mut id_filter: Option<Vec<i64>> = if ids_param.is_empty() { None } else { Some(ids_param) };
            let mut warnings = Vec::new();
            let filters: Vec<crate::search::Filter> = match params.get("filters") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone()).context("invalid filters")?,
                _ => vec![],
            };
            if !q.is_empty() || filters.iter().any(|f| !f.disabled) {
                // every matching detection (not only the first few thousand), then the page from the database
                let req = SearchRequest { query: q.clone(), kind: "alert".into(), from_ts: oi(params, "from_ts"), to_ts: oi(params, "to_ts"), min_level: if min > 0 { Some(min) } else { None }, filters, ..Default::default() };
                let (query, w) = c.index.request_query(&req)?;
                warnings = w;
                let ids: Vec<i64> = c.index.collect_u64(&*query, "alert_id", 5_000_000)?.into_iter().map(|x| x as i64).collect();
                id_filter = Some(match id_filter {
                    Some(prev) => {
                        let set: std::collections::HashSet<i64> = ids.into_iter().collect();
                        prev.into_iter().filter(|x| set.contains(x)).collect()
                    }
                    None => ids,
                });
            }
            let db = c.db.lock();
            let mut sql = String::from("SELECT a.id, a.uid, a.ts, a.host, a.computer, a.channel, a.event_id, a.record_id, a.rule_title, a.rule_id, a.level, a.level_num, a.mitre_tactics, a.mitre_tags, a.details, a.is_correlation, a.evtx_file, a.rule_file, a.source, a.source_name, n.tag AS tag FROM alerts a LEFT JOIN annotations n ON n.target_kind='alert' AND n.target_id = CAST(a.id AS TEXT) WHERE a.ts BETWEEN ?1 AND ?2 AND a.level_num >= ?3");
            if !host.is_empty() {
                sql.push_str(" AND a.host = ?4");
            } else {
                sql.push_str(" AND ?4 = ''");
            }
            if !rule.is_empty() {
                sql.push_str(" AND a.rule_id = ?5");
            } else {
                sql.push_str(" AND ?5 = ''");
            }
            match params.get("sources").and_then(Value::as_str).unwrap_or("") {
                "builtin" => sql.push_str(" AND a.source IN ('hayabusa','soc-tool')"),
                "custom" => sql.push_str(" AND a.source IN ('pack','custom','ioc')"),
                _ => {}
            }
            if let Some(ids) = &id_filter {
                if ids.is_empty() {
                    return Ok(json!({"total": 0, "rows": [], "warnings": warnings}));
                }
                // a temporary id list instead of a giant IN (...) clause
                db.execute_batch("CREATE TEMP TABLE IF NOT EXISTS q_ids(id INTEGER PRIMARY KEY); DELETE FROM temp.q_ids;")?;
                {
                    let tx = db.unchecked_transaction()?;
                    {
                        let mut ins = tx.prepare("INSERT OR IGNORE INTO temp.q_ids(id) VALUES (?1)")?;
                        for x in ids {
                            ins.execute([x])?;
                        }
                    }
                    tx.commit()?;
                }
                sql.push_str(" AND a.id IN (SELECT id FROM temp.q_ids)");
            }
            let total: i64 = db.query_row(&format!("SELECT COUNT(*) FROM ({sql})"), rusqlite::params![lo, hi, min, host, rule], |r| r.get(0))?;
            let sort = if params.get("sort").and_then(Value::as_str) == Some("level") { "a.level_num DESC, a.ts" } else { "a.ts" };
            let rows = query_json(&db, &format!("{sql} ORDER BY {sort} LIMIT {limit} OFFSET {offset}"), &[&lo, &hi, &min, &host, &rule])?;
            Ok(json!({"total": total, "rows": rows, "warnings": warnings}))
        }
        "alert.get" => {
            let c = st.case()?;
            let id = i(params, "id")?;
            let (alert, rule, cands, ann, run) = {
                let db = c.db.lock();
                let mut a = query_json(&db, "SELECT * FROM alerts WHERE id = ?1", &[&id])?.into_iter().next().ok_or_else(|| anyhow!("alert {id} not found"))?;
                if let Some(o) = a.as_object_mut() {
                    // the line itself is shown on request (alert.raw); the event fields live beside the alert
                    o.remove("raw_line");
                    if o.get("all_fields").map(Value::is_null).unwrap_or(true) {
                        let af: Option<String> = db.query_row("SELECT all_fields FROM alert_all_fields WHERE id = ?1", [id], |r| r.get(0)).ok();
                        o.insert("all_fields".into(), json!(af));
                    }
                }
                let rid = a["rule_id"].as_str().unwrap_or("").to_string();
                let r = query_json(&db, "SELECT * FROM rules WHERE rule_id = ?1", &[&rid])?.into_iter().next();
                let cands = query_json(&db, "SELECT c.uid, c.alert_ref, a.ts, a.host, a.rule_title, a.event_id, a.record_id FROM correlation_candidates c JOIN alerts a ON a.id = c.alert_ref WHERE c.alert_id = ?1 ORDER BY a.ts LIMIT 2000", &[&id])?;
                let ann = query_json(&db, "SELECT * FROM annotations WHERE target_kind='alert' AND target_id = ?1", &[&id.to_string()])?.into_iter().next();
                let run = query_json(&db, "SELECT id, args, output_path, output_sha256 FROM hayabusa_runs WHERE id = ?1", &[&a["run_id"].as_i64().unwrap_or(0)])?.into_iter().next();
                (a, r, cands, ann, run)
            };
            let uid = alert["uid"].as_i64();
            let event = match uid {
                Some(u) => c.index.get_by_uid(u)?,
                None => None,
            };
            let referenced: Vec<Value> = rule.as_ref().and_then(|r| r["referenced_fields"].as_str()).and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
            let event_data = event.as_ref().map(|e| flatten_raw(&e["raw"])).unwrap_or(Value::Null);
            let shown = crate::rules::field_values_for_display(&referenced, if event_data.is_null() { &Value::Null } else { &event_data });
            let hayabusa_fields: Value = serde_json::from_str(alert["all_fields"].as_str().unwrap_or("null")).unwrap_or(Value::Null);
            Ok(json!({"alert": alert, "rule": rule, "event": event, "rule_fields": shown, "hayabusa_fields": hayabusa_fields,
                      "correlation_candidates": cands, "annotation": ann, "hayabusa_run": run,
                      "note": "rule_fields lists the fields named in the rule's detection block and this event's value for each. It is not a match result: Hayabusa decided the match."}))
        }
        "events.search" => {
            let c = st.case()?;
            let req: SearchRequest = p(params)?;
            Ok(serde_json::to_value(c.index.search(&req)?)?)
        }
        "search.fields" => {
            // field names for the filter builder: the index fields under their usual names, then every
            // event data field in this case's index
            let c = st.case()?;
            let core = ["host", "channel", "EventID", "provider", "record_id", "user", "ip", "rule", "rule_id", "level"];
            Ok(json!({"core": core, "data": &*c.index.data_fields()}))
        }
        "search.field_stats" => {
            let c = st.case()?;
            let req: SearchRequest = p(params)?;
            let sample = oi(params, "sample").unwrap_or(500) as usize;
            let top = oi(params, "top").unwrap_or(8) as usize;
            c.index.field_stats(&req, sample, top)
        }
        "search.explain" => {
            // what the typed query becomes (shown under the query bar when it was changed)
            let c = st.case()?;
            let q = params.get("query").and_then(Value::as_str).unwrap_or("");
            Ok(json!({"query": q, "rewritten": c.index.rewrite_query(q)}))
        }
        "search.histogram" => {
            // the Search page histogram: over the chosen range, or over the span of what the search finds
            let c = st.case()?;
            let req: SearchRequest = p(params)?;
            let bins = oi(params, "bins").unwrap_or(120) as usize;
            c.index.histogram_auto(&req, bins)
        }
        "events.histogram" => {
            let c = st.case()?;
            let req: SearchRequest = p(params)?;
            let bins = oi(params, "bins").unwrap_or(200) as usize;
            Ok(json!(c.index.histogram(&req, bins)?))
        }
        "event.get" => {
            let c = st.case()?;
            let uid = i(params, "uid")?;
            let ev = c.index.get_by_uid(uid)?;
            let db = c.db.lock();
            let alerts = query_json(&db, "SELECT id, rule_title, rule_id, level, level_num, mitre_tags, mitre_tactics, ts FROM alerts WHERE uid = ?1 ORDER BY level_num DESC", &[&uid])?;
            let ann = query_json(&db, "SELECT * FROM annotations WHERE target_kind='event' AND target_id = ?1", &[&uid.to_string()])?.into_iter().next();
            let file = query_json(&db, "SELECT path, sha256, host FROM files WHERE id = ?1", &[&crate::util::uid_parts(uid).0])?.into_iter().next();
            let links = query_json(&db, "SELECT id, label, confidence, kind FROM links WHERE evidence LIKE ?1 LIMIT 50", &[&format!("%{uid}%")])?;
            Ok(json!({"event": ev, "alerts": alerts, "annotation": ann, "file": file, "links": links}))
        }
        "graph" => {
            let c = st.case()?;
            let req: crate::graph::GraphRequest = p(params)?;
            let db = c.db.lock();
            crate::graph::graph(&db, &req)
        }
        "graph.edge_events" => {
            let c = st.case()?;
            let db = c.db.lock();
            Ok(json!(crate::graph::edge_events(&db, i(params, "src")?, i(params, "dst")?, s(params, "kind")?, s(params, "style")?, oi(params, "from_ts"), oi(params, "to_ts"))?))
        }
        "entity.get" => {
            let c = st.case()?;
            let id = i(params, "id")?;
            let db = c.db.lock();
            let e = query_json(&db, "SELECT * FROM entities WHERE id = ?1", &[&id])?.into_iter().next();
            let ann = query_json(&db, "SELECT * FROM annotations WHERE target_kind='entity' AND target_id = ?1", &[&id.to_string()])?.into_iter().next();
            Ok(json!({"entity": e, "annotation": ann}))
        }
        "link.get" => {
            let c = st.case()?;
            let db = c.db.lock();
            let ids: Vec<i64> = match params.get("ids").and_then(Value::as_array) {
                Some(a) => a.iter().filter_map(Value::as_i64).collect(),
                None => vec![i(params, "id")?],
            };
            let list = ids.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
            Ok(json!(query_json(&db, &format!("SELECT * FROM links WHERE id IN ({list}) ORDER BY ts"), &[])?))
        }
        "timeline" => {
            let c = st.case()?;
            let req: crate::graph::TimelineRequest = p(params)?;
            let mut out = {
                let db = c.db.lock();
                crate::graph::timeline(&db, &req)?
            };
            let (lo, hi) = (out["from_ts"].as_i64(), out["to_ts"].as_i64());
            out["density"] = json!(c.index.histogram(&SearchRequest { kind: "event".into(), from_ts: lo, to_ts: hi, ..Default::default() }, 300)?);
            Ok(out)
        }
        "summary" => {
            let c = st.case()?;
            let req: crate::narrative::SummaryRequest = p(params)?;
            crate::narrative::summary(&c, &req)
        }
        "process.hosts" => {
            let c = st.case()?;
            let db = c.db.lock();
            crate::graph::process_hosts(&db)
        }
        "process.tree" => {
            let c = st.case()?;
            let req: crate::graph::ProcTreeRequest = p(params)?;
            let db = c.db.lock();
            crate::graph::process_tree(&db, &req)
        }
        "process.detail" => {
            let c = st.case()?;
            let db = c.db.lock();
            crate::graph::process_detail(&db, s(params, "pkey")?)
        }
        "annotations.set" => {
            let c = st.case()?;
            let kind = s(params, "target_kind")?;
            if !matches!(kind, "alert" | "event" | "entity" | "link" | "process") {
                bail!("target_kind must be alert, event, entity, link or process");
            }
            let tag = params.get("tag").and_then(Value::as_str).unwrap_or("");
            if !matches!(tag, "" | "suspicious" | "benign" | "needs review") {
                bail!("tag must be suspicious, benign or needs review");
            }
            let id = params.get("target_id").map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).ok_or_else(|| anyhow!("missing target_id"))?;
            let note = params.get("note").and_then(Value::as_str).unwrap_or("");
            let now = crate::util::now_iso();
            let db = c.db.lock();
            if tag.is_empty() && note.trim().is_empty() {
                db.execute("DELETE FROM annotations WHERE target_kind=?1 AND target_id=?2", rusqlite::params![kind, id])?;
            } else {
                db.execute("INSERT INTO annotations(target_kind, target_id, tag, note, created, updated) VALUES (?1,?2,?3,?4,?5,?5) ON CONFLICT(target_kind,target_id) DO UPDATE SET tag=excluded.tag, note=excluded.note, updated=excluded.updated", rusqlite::params![kind, id, tag, note, now])?;
            }
            Ok(json!({}))
        }
        "annotations.list" => {
            let c = st.case()?;
            let db = c.db.lock();
            Ok(json!(query_json(&db, "SELECT n.*, CASE n.target_kind WHEN 'alert' THEN (SELECT rule_title || ' @ ' || host FROM alerts WHERE id = CAST(n.target_id AS INTEGER)) WHEN 'entity' THEN (SELECT kind || ': ' || label FROM entities WHERE id = CAST(n.target_id AS INTEGER)) WHEN 'link' THEN (SELECT label FROM links WHERE id = CAST(n.target_id AS INTEGER)) WHEN 'process' THEN (SELECT image FROM processes WHERE pkey = n.target_id) ELSE n.target_id END AS target_label FROM annotations n ORDER BY n.updated DESC", &[])?))
        }
        "offsets.set" => {
            let c = st.case()?;
            let host = s(params, "host")?.to_ascii_uppercase();
            let db = c.db.lock();
            match params.get("offset_s").and_then(Value::as_f64) {
                Some(sec) => {
                    db.execute("INSERT INTO host_offsets(host, offset_us, note, set_at) VALUES (?1,?2,?3,?4) ON CONFLICT(host) DO UPDATE SET offset_us=excluded.offset_us, note=excluded.note, set_at=excluded.set_at", rusqlite::params![host, (sec * 1e6) as i64, params.get("note").and_then(Value::as_str).unwrap_or(""), crate::util::now_iso()])?;
                }
                None => {
                    db.execute("DELETE FROM host_offsets WHERE host = ?1", rusqlite::params![host])?;
                }
            }
            crate::links::rebuild_links(&db)?;
            crate::links::skew_report(&db)
        }
        "skew.report" => {
            let c = st.case()?;
            let db = c.db.lock();
            crate::links::skew_report(&db)
        }
        "views.save" => {
            let c = st.case()?;
            let db = c.db.lock();
            db.execute("INSERT INTO saved_views(name, state, created) VALUES (?1, ?2, ?3)", rusqlite::params![s(params, "name")?, params.get("state").cloned().unwrap_or(Value::Null).to_string(), crate::util::now_iso()])?;
            Ok(json!({"id": db.last_insert_rowid()}))
        }
        "views.list" => {
            let c = st.case()?;
            let db = c.db.lock();
            Ok(json!(query_json(&db, "SELECT id, name, state, created FROM saved_views ORDER BY id DESC", &[])?))
        }
        "views.delete" => {
            let c = st.case()?;
            let db = c.db.lock();
            db.execute("DELETE FROM saved_views WHERE id = ?1", rusqlite::params![i(params, "id")?])?;
            Ok(json!({}))
        }
        "export" => {
            let c = st.case()?;
            let req: crate::export::ExportRequest = p(params)?;
            crate::export::export(&c, &req)
        }
        "ioc.preview" => {
            let text = s(params, "text")?;
            let list = crate::ioc::parse_list(text)?;
            let rules = crate::ioc::render_rules("preview", &crate::util::sha256_bytes(text.as_bytes()), &list, &chrono::Utc::now().format("%Y-%m-%d").to_string());
            Ok(json!({"counts": list.iter().map(|(k, v)| (k.name().to_string(), v.len())).collect::<std::collections::BTreeMap<_, _>>(), "rules": rules.into_iter().map(|(f, y)| json!({"file": f, "yaml": y})).collect::<Vec<_>>()}))
        }
        "ioc.save" => {
            // Save an IOC list typed in the UI so it can be used for the next ingest.
            let c = st.case()?;
            let text = s(params, "text")?;
            crate::ioc::parse_list(text)?;
            let name = params.get("name").and_then(Value::as_str).unwrap_or("iocs");
            let dir = c.dir.join("ioc-lists");
            std::fs::create_dir_all(&dir)?;
            let path = dir.join(format!("{}.txt", name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect::<String>()));
            std::fs::write(&path, text)?;
            Ok(json!({"path": path.to_string_lossy()}))
        }
        "fs.list" => {
            // Minimal folder browser for the browser-mode UI (the desktop app uses native dialogs).
            let dir = params.get("dir").and_then(Value::as_str).unwrap_or("");
            if dir.is_empty() {
                let drives: Vec<Value> = if cfg!(windows) {
                    (b'C'..=b'Z').map(|c| format!("{}:\\", c as char)).filter(|d| std::path::Path::new(d).exists()).map(|d| json!({"name": d, "path": d, "dir": true})).collect()
                } else {
                    let mut roots = browse_roots();
                    if roots.is_empty() {
                        roots.push(PathBuf::from("/"));
                    }
                    roots.iter().map(|d| json!({"name": d.to_string_lossy(), "path": d.to_string_lossy(), "dir": true})).collect()
                };
                return Ok(json!({"dir": "", "entries": drives}));
            }
            let mut entries = Vec::new();
            for e in std::fs::read_dir(dir)?.filter_map(Result::ok) {
                let md = e.metadata().ok();
                let isdir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let name = e.file_name().to_string_lossy().into_owned();
                let lower = name.to_ascii_lowercase();
                if isdir || [".evtx", ".txt", ".yml", ".yaml", ".csv", ".json", ".jsonl"].iter().any(|x| lower.ends_with(x)) || name == "case.json" {
                    entries.push(json!({"name": name, "path": e.path().to_string_lossy(), "dir": isdir, "size": md.map(|m| m.len()).unwrap_or(0)}));
                }
            }
            entries.sort_by(|a, b| (!a["dir"].as_bool().unwrap_or(false), a["name"].as_str().unwrap_or("").to_lowercase()).cmp(&(!b["dir"].as_bool().unwrap_or(false), b["name"].as_str().unwrap_or("").to_lowercase())));
            Ok(json!({"dir": dir, "parent": std::path::Path::new(dir).parent().map(|p| p.to_string_lossy().into_owned()), "entries": entries}))
        }
        "alert.raw" => {
            // The exact Hayabusa output line of a detection, read back from Hayabusa's output file in the case
            // (older cases: from the copy in the database), checked against the SHA-256 stored at load time.
            let c = st.case()?;
            let id = i(params, "id")?;
            let (row, run) = {
                let db = c.db.lock();
                let copy_col = if crate::store::has_column(&db, "alerts", "raw_line")? { "raw_line, " } else { "" };
                let row = query_json(&db, &format!("SELECT {copy_col}raw_off, raw_len, raw_sha256, run_id FROM alerts WHERE id = ?1"), &[&id])?.into_iter().next().ok_or_else(|| anyhow!("alert {id} not found"))?;
                let run = query_json(&db, "SELECT output_path FROM hayabusa_runs WHERE id = ?1", &[&row["run_id"].as_i64().unwrap_or(0)])?.into_iter().next();
                (row, run)
            };
            let mut line: Option<String> = None;
            let mut from = "";
            let mut path: Option<String> = None;
            if let (Some(off), Some(len), Some(p)) = (row["raw_off"].as_u64(), row["raw_len"].as_u64(), run.as_ref().and_then(|r| r["output_path"].as_str())) {
                let mut pb = PathBuf::from(p);
                if !pb.exists() {
                    // the case folder was moved or copied (perhaps from Windows to Linux, so the stored path may use
                    // the other separator): the run's file is in its own hayabusa folder
                    if let Some(name) = p.rsplit(['\\', '/']).next().filter(|n| !n.is_empty()) {
                        pb = c.dir.join("hayabusa").join(name);
                    }
                }
                use std::io::{Read, Seek, SeekFrom};
                if let Ok(mut f) = std::fs::File::open(&pb) {
                    let mut b = vec![0u8; len as usize];
                    if f.seek(SeekFrom::Start(off)).is_ok() && f.read_exact(&mut b).is_ok() {
                        line = String::from_utf8(b).ok();
                        from = "Hayabusa output file";
                        path = Some(pb.to_string_lossy().into_owned());
                    }
                }
            }
            if line.is_none() {
                if let Some(l) = row["raw_line"].as_str() {
                    line = Some(l.to_string());
                    from = "case database";
                }
            }
            let expected = row["raw_sha256"].as_str().unwrap_or("").to_string();
            let actual = line.as_deref().map(crate::hayabusa::raw_hash);
            Ok(json!({"line": line, "from": from, "path": path, "offset": row["raw_off"], "sha256": expected, "verified": actual.as_deref() == Some(expected.as_str())}))
        }
        "pivot.search" => {
            let c = st.case()?;
            crate::pivot::search(&c, &p(params)?)
        }
        "pivot.events" => {
            let c = st.case()?;
            crate::pivot::events(&c, &p(params)?)
        }
        "pivot.suggest" => {
            let c = st.case()?;
            crate::pivot::suggest(&c)
        }
        "fs.storage" => {
            // Where should the case live? The drive of the chosen location, every drive with its kind and
            // free space, the computer's memory, and the size of the chosen evidence (.evtx only).
            let target = params.get("path").and_then(Value::as_str).filter(|p| !p.trim().is_empty()).and_then(|p| crate::drive::info(std::path::Path::new(p.trim())));
            let evidence: Vec<String> = params.get("evidence").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            let (mut ev_bytes, mut ev_files) = (0u64, 0usize);
            for e in &evidence {
                for f in crate::ingest::find_evtx(std::path::Path::new(e)) {
                    ev_bytes += std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
                    ev_files += 1;
                }
            }
            Ok(json!({"target": target, "drives": crate::drive::all(), "memory": crate::drive::memory(), "evidence_bytes": ev_bytes, "evidence_files": ev_files}))
        }
        "verify.parity" => {
            // Acceptance check: the alert table is exactly Hayabusa's output (no line missing, none added).
            let c = st.case()?;
            let db = c.db.lock();
            let runs = query_json(&db, "SELECT output_path, output_sha256, rows FROM hayabusa_runs ORDER BY id", &[])?;
            let mut want: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
            let mut file_lines = 0i64;
            let mut file_hash_ok = true;
            for r in &runs {
                let path = r["output_path"].as_str().unwrap_or("");
                if path.is_empty() || !std::path::Path::new(path).exists() {
                    continue;
                }
                if crate::util::sha256_file(std::path::Path::new(path))? != r["output_sha256"].as_str().unwrap_or("") {
                    file_hash_ok = false;
                }
                let f = std::io::BufReader::new(std::fs::File::open(path)?);
                for l in std::io::BufRead::lines(f) {
                    let l = l?;
                    if l.trim().is_empty() {
                        continue;
                    }
                    file_lines += 1;
                    *want.entry(crate::hayabusa::raw_hash(&l)).or_default() += 1;
                }
            }
            let mut have: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
            let mut st2 = db.prepare("SELECT raw_sha256 FROM alerts")?;
            for h in st2.query_map([], |r| r.get::<_, String>(0))? {
                *have.entry(h?).or_default() += 1;
            }
            let missing: i64 = want.iter().map(|(k, n)| (n - have.get(k).copied().unwrap_or(0)).max(0)).sum();
            let extra: i64 = have.iter().map(|(k, n)| (n - want.get(k).copied().unwrap_or(0)).max(0)).sum();
            let unmapped: i64 = db.query_row("SELECT COUNT(*) FROM alerts WHERE is_correlation = 0 AND uid IS NULL", [], |r| r.get(0))?;
            let no_event: i64 = db.query_row("SELECT COUNT(*) FROM alerts a WHERE a.is_correlation = 0 AND a.uid IS NOT NULL AND NOT EXISTS (SELECT 1 FROM files f WHERE f.id = a.file_id)", [], |r| r.get(0))?;
            let db_rows: i64 = db.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
            Ok(json!({"hayabusa_output_lines": file_lines, "alert_rows": db_rows, "missing_from_tool": missing, "added_by_tool": extra,
                      "output_files_unchanged": file_hash_ok, "alerts_without_source_event": unmapped, "alerts_with_unknown_file": no_event,
                      "pass": missing == 0 && extra == 0 && file_hash_ok}))
        }
        "rules.sources" => {
            // what the pre-analysis prompt offers: bundled packs and the analyst's default rule folder
            let packs = crate::hayabusa::list_packs(&[st.rules_root.join("packs")]);
            let custom = st.rules_root.join("custom");
            let recent: Vec<String> = std::fs::read(st.settings_dir.join("recent-rule-dirs.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
            let recent: Vec<Value> = recent.into_iter().filter(|d| std::path::Path::new(d).is_dir()).map(|d| json!({"path": d, "files": crate::hayabusa::count_rule_files(std::path::Path::new(&d))})).collect();
            Ok(json!({
                "packs": packs, "custom_default": custom.to_string_lossy(), "custom_default_files": crate::hayabusa::count_rule_files(&custom),
                "recent": recent, "rules_root": st.rules_root.to_string_lossy(),
            }))
        }
        "rules.remember_dirs" => {
            let dirs: Vec<String> = params.get("dirs").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            let path = st.settings_dir.join("recent-rule-dirs.json");
            let mut v: Vec<String> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
            for d in dirs.into_iter().rev() {
                v.retain(|x| x != &d);
                v.insert(0, d);
            }
            v.truncate(10);
            std::fs::write(&path, serde_json::to_vec_pretty(&v)?)?;
            Ok(json!({}))
        }
        "rules.preview_dir" => {
            // convert a folder into a temp dir to show the analyst what will run, before the analysis
            let dir = PathBuf::from(s(params, "dir")?);
            let tmp = std::env::temp_dir().join(format!("hayabusa-gui-preview-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            let conv = crate::sigma::Converter::embedded()?.lenient();
            let r = crate::sigma::prepare_dir(&conv, &dir, &tmp)?;
            let _ = std::fs::remove_dir_all(&tmp);
            Ok(json!(r))
        }
        "rules.case_report" => {
            let c = st.case()?;
            let db = c.db.lock();
            let rep: Value = crate::store::get_meta(&db, "rule_source_reports")?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!([]));
            let by_source = query_json(&db, "SELECT source, COALESCE(source_name,'') AS source_name, COUNT(*) AS n, COUNT(DISTINCT rule_id) AS rules, MAX(level_num) AS level FROM alerts GROUP BY source, source_name ORDER BY source", &[])?;
            Ok(json!({"reports": rep, "alerts_by_source": by_source}))
        }
        "net.topology" => {
            let c = st.case()?;
            let req: crate::net::TopologyRequest = p(params)?;
            let db = c.db.lock();
            crate::net::topology(&db, &req)
        }
        "net.edge_detail" => {
            let c = st.case()?;
            let req: crate::net::EdgeRequest = p(params)?;
            let db = c.db.lock();
            crate::net::edge_detail(&db, &req)
        }
        "net.edge_events" => {
            let c = st.case()?;
            let req: crate::net::EdgeRequest = p(params)?;
            let db = c.db.lock();
            Ok(json!(crate::net::edge_uids(&db, &req)?))
        }
        "devices.list" => {
            let c = st.case()?;
            let db = c.db.lock();
            crate::net::devices(&db)
        }
        "device.detail" => {
            let c = st.case()?;
            let db = c.db.lock();
            crate::net::device_detail(&db, s(params, "host")?)
        }
        "anomaly.dashboard" => {
            let c = st.case()?;
            let db = c.db.lock();
            crate::anomaly::dashboard(&db)
        }
        "anomaly.get" => {
            let c = st.case()?;
            let db = c.db.lock();
            let id = i(params, "id")?;
            let mut v = query_json(&db, "SELECT * FROM anomalies WHERE id = ?1", &[&id])?.into_iter().next().ok_or_else(|| anyhow!("no such anomaly"))?;
            v["rule"] = json!({"id": v["rule_id"], "description": crate::anomaly::rule(v["rule_id"].as_str().unwrap_or("")).description});
            Ok(v)
        }
        "anomaly.rerun" => {
            ensure_idle(st)?;
            let c = st.case()?;
            let conn = crate::store::open(&c.dir.join("case.sqlite"))?;
            crate::net::build_conns(&conn)?;
            crate::anomaly::run(&conn, |_, _| {})
        }
        "alerts.feed" => {
            // SIEM-style alert channel: custom / pack / IOC rule hits, baseline anomalies and Hayabusa
            // high/critical detections, grouped by (source, rule, host).
            let c = st.case()?;
            // cases from before alert_groups existed get it once
            {
                let db = c.db.lock();
                let empty: bool = db.query_row("SELECT NOT EXISTS(SELECT 1 FROM alert_groups)", [], |r| r.get(0))?;
                let has_alerts: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM alerts)", [], |r| r.get(0))?;
                if empty && has_alerts {
                    crate::store::build_alert_groups(&db)?;
                }
            }
            let db = c.db.lock();
            let ranged = oi(params, "from_ts").is_some() || oi(params, "to_ts").is_some();
            let lo = oi(params, "from_ts").unwrap_or(i64::MIN);
            let hi = oi(params, "to_ts").unwrap_or(i64::MAX);
            let min = oi(params, "min_level").unwrap_or(0);
            let host = params.get("host").and_then(Value::as_str).unwrap_or("").to_ascii_uppercase();
            let want: Vec<String> = params.get("sources").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_else(|| vec!["custom".into(), "pack".into(), "ioc".into(), "anomaly".into(), "hayabusa-high".into()]);
            let hb_min = oi(params, "hayabusa_min_level").unwrap_or(4);
            let mut parts: Vec<String> = Vec::new();
            let alert_sources: Vec<String> = want.iter().filter(|w| matches!(w.as_str(), "custom" | "pack" | "ioc" | "soc-tool")).map(|w| format!("'{w}'")).collect();
            let host_clause = " AND (?4 = '' OR host = ?4)".to_string();
            // no time range: the precomputed per-(source, rule, host) summary; with a range: aggregate live
            let g_cols = "SELECT 'alert' AS kind, source, source_name, rule_id, rule_title, host, level, n, first_ts, last_ts, files, mitre_tags, rule_file, sample_id, details, channel, event_id FROM alert_groups";
            if !ranged && !alert_sources.is_empty() {
                parts.push(format!("{g_cols} WHERE source IN ({}) AND ?1 <= ?2 AND level >= ?3{host_clause}", alert_sources.join(",")));
            }
            if !ranged && want.iter().any(|w| w == "hayabusa-high") {
                parts.push(format!("{g_cols} WHERE source IN ('hayabusa','soc-tool') AND level >= {} AND level >= ?3{host_clause}", hb_min.max(1)));
            }
            if ranged && !alert_sources.is_empty() {
                parts.push(format!("SELECT 'alert' AS kind, source, COALESCE(source_name,'') AS source_name, rule_id, rule_title, host, MAX(level_num) AS level, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts, GROUP_CONCAT(DISTINCT evtx_file) AS files, MIN(mitre_tags) AS mitre_tags, MIN(rule_file) AS rule_file, MIN(id) AS sample_id, MIN(details) AS details, MIN(channel) AS channel, MIN(event_id) AS event_id FROM alerts WHERE source IN ({}) AND ts BETWEEN ?1 AND ?2 AND level_num >= ?3{host_clause} GROUP BY source, rule_id, host", alert_sources.join(",")));
            }
            if ranged && want.iter().any(|w| w == "hayabusa-high") {
                parts.push(format!("SELECT 'alert' AS kind, source, COALESCE(source_name,'') AS source_name, rule_id, rule_title, host, MAX(level_num) AS level, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts, GROUP_CONCAT(DISTINCT evtx_file) AS files, MIN(mitre_tags) AS mitre_tags, MIN(rule_file) AS rule_file, MIN(id) AS sample_id, MIN(details) AS details, MIN(channel) AS channel, MIN(event_id) AS event_id FROM alerts WHERE +source IN ('hayabusa','soc-tool') AND level_num >= {} AND +ts BETWEEN ?1 AND ?2 AND +level_num >= ?3{host_clause} GROUP BY source, rule_id, host", hb_min.max(1)));
            }
            if want.iter().any(|w| w == "anomaly") {
                parts.push(format!("SELECT 'anomaly' AS kind, 'anomaly' AS source, category AS source_name, rule_id, rule_title, host, MAX(level_num) AS level, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts, NULL AS files, NULL AS mitre_tags, NULL AS rule_file, MIN(id) AS sample_id, MIN(description) AS details, NULL AS channel, NULL AS event_id FROM anomalies WHERE ts BETWEEN ?1 AND ?2 AND level_num >= ?3{host_clause} GROUP BY rule_id, host"));
            }
            if parts.is_empty() {
                return Ok(json!({"groups": [], "totals": []}));
            }
            let union = parts.join(" UNION ALL ");
            let mut groups = query_json(&db, &format!("SELECT g.*, t.status AS triage, t.note AS triage_note FROM ({union}) g LEFT JOIN alert_triage t ON t.group_key = g.kind || '|' || g.source || '|' || g.rule_id || '|' || COALESCE(g.host,'') ORDER BY g.level DESC, g.last_ts DESC LIMIT 1500"), &[&lo, &hi, &min, &host])?;
            // antivirus rules: which malware they reported on that host (one rule covers many names). `+ts` keeps SQLite on
            // the (host, rule) index: by (host, ts) it read every detection of the host for every group
            for g in groups.iter_mut().filter(|g| g["kind"] == "alert" && g["channel"].as_str().is_some_and(|c| c.contains("Defender")) && g["details"].as_str().is_some_and(|d| d.contains("\"Threat"))) {
                let names = query_json(&db, &format!("SELECT threat, COUNT(*) AS n FROM (SELECT {} AS threat FROM alerts WHERE rule_id = ?1 AND host = ?2 AND source = ?3 AND +ts BETWEEN ?4 AND ?5) WHERE threat IS NOT NULL AND threat NOT IN ('', '-', 'n/a') GROUP BY threat ORDER BY n DESC LIMIT 12", crate::graph::THREAT_SQL), &[&g["rule_id"].as_str().unwrap_or(""), &g["host"].as_str().unwrap_or(""), &g["source"].as_str().unwrap_or(""), &lo, &hi])?;
                g["threats"] = json!(names);
            }
            let mut tot: std::collections::BTreeMap<(String, i64), (i64, i64)> = std::collections::BTreeMap::new();
            for g in &groups {
                let e = tot.entry((g["source"].as_str().unwrap_or("").to_string(), g["level"].as_i64().unwrap_or(0))).or_default();
                e.0 += 1;
                e.1 += g["n"].as_i64().unwrap_or(0);
            }
            let totals: Vec<Value> = tot.into_iter().map(|((s, l), (g, n))| json!({"source": s, "level": l, "groups": g, "n": n})).collect();
            Ok(json!({"groups": groups, "totals": totals}))
        }
        "alerts.group_items" => {
            let c = st.case()?;
            let db = c.db.lock();
            let kind = s(params, "kind")?;
            let rule_id = s(params, "rule_id")?.to_string();
            let host = params.get("host").and_then(Value::as_str).unwrap_or("").to_string();
            let source = params.get("source").and_then(Value::as_str).unwrap_or("").to_string();
            if kind == "anomaly" {
                return Ok(json!(query_json(&db, "SELECT id, rule_id, rule_title, level_num, host, ts, first_ts, last_ts, entity, observed, baseline, score, description, details, uids FROM anomalies WHERE rule_id = ?1 AND COALESCE(host,'') = ?2 ORDER BY ts LIMIT 1000", &[&rule_id, &host])?));
            }
            Ok(json!(query_json(&db, "SELECT id, uid, ts, host, level_num, rule_title, evtx_file, record_id, event_id, channel, details FROM alerts WHERE rule_id = ?1 AND host = ?2 AND source = ?3 ORDER BY ts LIMIT 1000", &[&rule_id, &host, &source])?))
        }
        "alerts.triage_set" => {
            let c = st.case()?;
            let db = c.db.lock();
            let key = s(params, "key")?;
            let status = params.get("status").and_then(Value::as_str).unwrap_or("");
            if status.is_empty() {
                db.execute("DELETE FROM alert_triage WHERE group_key = ?1", rusqlite::params![key])?;
            } else {
                db.execute("INSERT INTO alert_triage(group_key, status, note, updated) VALUES (?1,?2,?3,?4) ON CONFLICT(group_key) DO UPDATE SET status=excluded.status, note=excluded.note, updated=excluded.updated", rusqlite::params![key, status, params.get("note").and_then(Value::as_str), crate::util::now_iso()])?;
            }
            Ok(json!({}))
        }
        "intel.settings_get" => Ok(crate::intel::settings_view(&st.settings_dir)),
        "intel.settings_set" => {
            let v = crate::intel::update_settings(&st.settings_dir, params)?;
            // a changed high-risk list changes verdicts at once (no request is sent)
            if let Ok(c) = st.case() {
                let risky: std::collections::HashSet<String> = crate::intel::load_settings(&st.settings_dir).risky_countries.into_iter().collect();
                let db = c.db.lock();
                crate::intel::recompute(&db, &risky)?;
            }
            Ok(v)
        }
        "intel.test" => {
            let prov = crate::intel::Provider::parse(s(params, "provider")?).ok_or_else(|| anyhow!("unknown provider"))?;
            let key = match params.get("key").and_then(Value::as_str).filter(|k| !k.trim().is_empty()) {
                Some(k) => k.trim().to_string(),
                None => crate::intel::stored_key(&st.settings_dir, prov).ok_or_else(|| anyhow!("no_key: enter the {} API key first", prov.name()))?,
            };
            crate::intel::test_key(prov, &key)
        }
        "intel.list" => {
            let c = st.case()?;
            let db = c.db.lock();
            let mut v = crate::intel::list(&db)?;
            v["progress"] = json!(st.intel.lock().clone());
            Ok(v)
        }
        "intel.get" => {
            let c = st.case()?;
            let db = c.db.lock();
            crate::intel::get(&db, s(params, "ip")?)
        }
        "intel.status" => Ok(json!(st.intel.lock().clone())),
        "intel.start" => {
            let c = st.case()?;
            let provs: Vec<crate::intel::Provider> = params.get("providers").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().and_then(crate::intel::Provider::parse)).collect()).unwrap_or_default();
            let only: Vec<String> = params.get("ips").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            let rescan = params.get("rescan").and_then(Value::as_bool).unwrap_or(false);
            crate::intel::start(st.intel.clone(), st.intel_stop.clone(), st.settings_dir.clone(), c.dir.clone(), provs, rescan, only)?;
            Ok(json!({"started": true}))
        }
        "intel.stop" => {
            st.intel_stop.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({}))
        }
        "intel.rules_rerun" => {
            let c = st.case()?;
            crate::intel::rerun_rules(&st.settings_dir, &c.dir)
        }
        "verify.event_links" => {
            // Every non-correlation alert must resolve to a raw event in the index with the same record id.
            let c = st.case()?;
            let sample: Vec<(i64, i64, i64, i64, i64)> = {
                let db = c.db.lock();
                let mut s2 = db.prepare("SELECT id, uid, record_id, ts, COALESCE(event_id, -1) FROM alerts WHERE uid IS NOT NULL")?;
                let v = s2.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?.collect::<Result<_, _>>()?;
                v
            };
            let mut bad = Vec::new();
            let mut unresolved = 0usize;
            // same record id, same timestamp (microseconds) and same event ID as the Hayabusa row
            for (id, uid, rec, ts, eid) in &sample {
                match c.index.get_by_uid(*uid)? {
                    Some(ev) if ev["record_id"].as_i64() == Some(*rec) && ev["ts"].as_i64() == Some(*ts) && (*eid < 0 || ev["event_id"].as_i64() == Some(*eid)) => {}
                    _ => {
                        unresolved += 1;
                        if bad.len() < 50 {
                            bad.push(json!({"alert_id": id, "uid": uid, "record_id": rec}));
                        }
                    }
                }
            }
            Ok(json!({"checked": sample.len(), "unresolved": unresolved, "examples": bad, "pass": unresolved == 0}))
        }
        m => bail!("unknown method {m}"),
    }
}

fn ensure_idle(st: &AppState) -> Result<()> {
    if st.progress.lock().running {
        bail!("busy: an ingest is running");
    }
    Ok(())
}

fn start_ingest(st: &Arc<AppState>, c: Arc<Case>, dist: HayabusaDist, req: IngestRequest) {
    let prog = st.progress.clone();
    let cal = st.calibration_path();
    let st2 = st.clone();
    {
        let mut g = prog.lock();
        *g = Progress { running: true, phase: "starting".into(), ..Default::default() };
    }
    std::thread::Builder::new()
        .name("ingest".into())
        .spawn(move || {
            let dir = c.dir.clone();
            match crate::ingest::run_ingest(c, dist, req, prog, Some(cal)) {
                Err(e) => {
                    log::error!("ingest failed: {e:#}");
                    st2.bus.publish(json!({"type": "analysis", "ok": false}));
                }
                Ok(_) => {
                    if let Some(c) = st2.case.read().clone() {
                        *c.discover.write() = None;
                        *c.discover_state.lock() = Default::default();
                        crate::discover::ensure(&c, Some(publisher(&st2)));
                    }
                    st2.bus.publish(json!({"type": "analysis", "ok": true}));
                    // the threat-intel lookup the analyst asked for before the analysis
                    let provs = std::mem::take(&mut *st2.intel_after_ingest.lock());
                    if !provs.is_empty() {
                        if let Err(e) = crate::intel::start(st2.intel.clone(), st2.intel_stop.clone(), st2.settings_dir.clone(), dir, provs, false, vec![]) {
                            log::error!("threat intel after the analysis: {e:#}");
                        }
                    }
                }
            }
        })
        .expect("spawn ingest thread");
}

/// Flatten a raw evtx JSON event's EventData/UserData for field display.
pub fn flatten_raw(raw: &Value) -> Value {
    let n = crate::extract::normalize(raw, 0, 0, 0, None);
    let mut m = n.data;
    m.insert("Channel".into(), json!(n.channel));
    m.insert("EventID".into(), json!(n.event_id));
    m.insert("Computer".into(), json!(n.computer));
    m.insert("Provider_Name".into(), json!(n.provider));
    Value::Object(m)
}


pub fn publisher(st: &Arc<AppState>) -> crate::events::Publish {
    let bus = st.bus.clone();
    Arc::new(move |v| bus.publish(v))
}

/// Phases offered by default (the analyst can rename, recolour and add phases in the UI).
pub const DEFAULT_PHASES: &[&str] = &[
    "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "C2", "Exfiltration", "Impact", "Post-Exploitation",
];

fn origin(params: &Value) -> Value {
    params.get("_origin").cloned().unwrap_or(Value::Null)
}

impl AppState {
    /// The open case's marks (cached per revision) and the revision.
    pub fn marks_for(&self, c: &Case) -> Result<(Arc<crate::discover::Marks>, u64)> {
        let db = c.db.lock();
        let rev = crate::inv::rev(&db)?;
        let mut g = self.marks_cache.lock();
        if let Some((d, r, m)) = &*g {
            if d == &c.dir && *r == rev {
                return Ok((m.clone(), rev));
            }
        }
        let m = Arc::new(crate::inv::marks(&db)?);
        *g = Some((c.dir.clone(), rev, m.clone()));
        Ok((m, rev))
    }
    fn phases(&self) -> Vec<String> {
        let g = crate::uistate::get_global(&self.settings_dir);
        let custom: Vec<String> = g.get("phases").and_then(Value::as_array).map(|a| a.iter().filter_map(|p| p.get("name").and_then(Value::as_str).map(String::from)).collect()).unwrap_or_default();
        if custom.is_empty() {
            DEFAULT_PHASES.iter().map(|s| s.to_string()).collect()
        } else {
            custom
        }
    }
}

fn discover_index(st: &Arc<AppState>, c: &Arc<Case>) -> Result<Arc<crate::discover::DiscoverIndex>> {
    match crate::discover::ensure(c, Some(publisher(st))) {
        Some(ix) => Ok(ix),
        None => {
            let s = c.discover_state.lock().clone();
            if let Some(e) = s.error.filter(|_| !s.running) {
                bail!("index_failed: the detections index could not be built: {e}");
            }
            let pct = if s.total > 0 { 100.0 * s.done as f64 / s.total as f64 } else { 0.0 };
            bail!("indexing: preparing the detections index for search ({pct:.0}% of {} detections, {})", s.total, s.phase)
        }
    }
}

/// Methods of the web UI: the detections index (Search page, Hayabusa Timeline), the investigation (marks and
/// timeline entries), shared view state, importing Hayabusa results, and the app itself.
fn dispatch_web(st: &Arc<AppState>, method: &str, params: &Value) -> Option<Result<Value>> {
    let r = (|| -> Result<Value> {
        Ok(match method {
            "discover.status" => {
                let c = st.case()?;
                let ready = crate::discover::ensure(&c, Some(publisher(st))).is_some();
                json!({"ready": ready, "state": &*c.discover_state.lock()})
            }
            "discover.rebuild" => {
                let c = st.case()?;
                *c.discover.write() = None;
                *c.discover_state.lock() = Default::default();
                let _ = std::fs::write(crate::discover::root_dir(&c.dir).join("CURRENT"), "");
                crate::discover::ensure(&c, Some(publisher(st)));
                json!({"started": true})
            }
            "discover.search" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, rev) = st.marks_for(&c)?;
                ix.search(&p(params)?, &marks, rev)?
            }
            "discover.ids" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, rev) = st.marks_for(&c)?;
                let cap = oi(params, "cap").unwrap_or(200_000).clamp(1, 1_000_000) as usize;
                json!({"ids": ix.ids(&p(params)?, &marks, rev, cap)?})
            }
            "discover.field_stats" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, rev) = st.marks_for(&c)?;
                ix.field_stats(&p(params)?, s(params, "field")?, &marks, rev, oi(params, "top").unwrap_or(5) as usize)?
            }
            "discover.values" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, _) = st.marks_for(&c)?;
                ix.values(s(params, "field")?, params.get("prefix").and_then(Value::as_str).unwrap_or(""), oi(params, "limit").unwrap_or(12) as usize, &marks, &st.phases())?
            }
            "discover.column" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, rev) = st.marks_for(&c)?;
                let unique = params.get("unique").and_then(Value::as_bool).unwrap_or(false);
                let local = params.get("tz").and_then(Value::as_str) == Some("local");
                ix.column(&p(params)?, s(params, "field")?, unique, &marks, rev, local)?
            }
            "discover.fields" => {
                let c = st.case()?;
                discover_index(st, &c)?.fields()
            }
            "discover.validate" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, _) = st.marks_for(&c)?;
                ix.validate(params.get("query").and_then(Value::as_str).unwrap_or(""), params.get("lang").and_then(Value::as_str).unwrap_or("kql"), &marks, oi(params, "tz_offset_min").unwrap_or(0) as i32)
            }
            "discover.get" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, _) = st.marks_for(&c)?;
                ix.get(i(params, "id")? as u64, &marks)?.ok_or_else(|| anyhow!("not_found: detection not found"))?
            }
            "discover.get_many" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, _) = st.marks_for(&c)?;
                let ids: Vec<u64> = params.get("ids").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_u64).collect()).unwrap_or_default();
                json!(ix.get_many(&ids, &marks)?)
            }
            "discover.surrounding" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, _) = st.marks_for(&c)?;
                ix.surrounding(i(params, "id")? as u64, oi(params, "before").unwrap_or(5).clamp(0, 500) as usize, oi(params, "after").unwrap_or(5).clamp(0, 500) as usize, params.get("same_host").and_then(Value::as_bool).unwrap_or(false), &marks)?
            }
            "discover.export" => {
                let c = st.case()?;
                let ix = discover_index(st, &c)?;
                let (marks, rev) = st.marks_for(&c)?;
                let req: crate::discover::DiscoverRequest = p(params.get("request").unwrap_or(&Value::Null))?;
                let format = params.get("format").and_then(Value::as_str).unwrap_or("csv");
                let cols: Vec<String> = params.get("columns").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
                let ext = if format == "csv" { "csv" } else { "jsonl" };
                let dest = c.dir.join("exports").join(format!("search-{}.{ext}", chrono::Utc::now().format("%Y%m%d-%H%M%S")));
                let local = params.get("tz").and_then(Value::as_str) == Some("local");
                ix.export(&req, &marks, rev, format, &cols, &dest, local)?
            }
            "inv.list" => {
                let c = st.case()?;
                let db = c.db.lock();
                crate::inv::list(&db)?
            }
            "inv.timeline" => {
                let c = st.case()?;
                let db = c.db.lock();
                crate::inv::timeline(&db)?
            }
            "inv.mark" | "inv.restore" | "inv.manual_set" | "inv.manual_delete" | "inv.import" | "inv.mark_query" | "inv.batch" | "inv.reset" | "inv.box_note" => {
                let c = st.case()?;
                let out = match method {
                    "inv.mark_query" => {
                        // every detection a search finds (Alerts page groups, "mark all results")
                        let ix = discover_index(st, &c)?;
                        let (marks, rev) = st.marks_for(&c)?;
                        let req: crate::discover::DiscoverRequest = p(params.get("request").unwrap_or(&Value::Null))?;
                        let ids = ix.ids(&req, &marks, rev, 200_000)?;
                        let mut pm = params.clone();
                        pm["ids"] = json!(ids);
                        if let Some(o) = pm.as_object_mut() {
                            o.remove("request");
                        }
                        let db = c.db.lock();
                        crate::inv::mark(&db, &pm)?
                    }
                    _ => {
                        let db = c.db.lock();
                        match method {
                            "inv.mark" => crate::inv::mark(&db, params)?,
                            "inv.restore" => crate::inv::restore(&db, params)?,
                            "inv.manual_set" => crate::inv::manual_set(&db, params)?,
                            "inv.manual_delete" => crate::inv::manual_delete(&db, i(params, "id")?)?,
                            "inv.batch" => crate::inv::batch(&db, params)?,
                            "inv.reset" => crate::inv::reset(&db, params)?,
                            "inv.box_note" => crate::inv::box_note(&db, params)?,
                            _ => crate::inv::import(&db, params.get("data").unwrap_or(&Value::Null))?,
                        }
                    }
                };
                st.bus.publish(json!({"type": "inv", "rev": out["rev"], "origin": origin(params), "method": method}));
                out
            }
            "inv.export" => {
                let c = st.case()?;
                let name = c.manifest.read().name.clone();
                let db = c.db.lock();
                crate::inv::export(&db, &name)?
            }
            "ui.get" => {
                let global = crate::uistate::get_global(&st.settings_dir);
                let case = match st.case.read().clone() {
                    Some(c) => {
                        let db = c.db.lock();
                        Value::Object(crate::uistate::get_case(&db)?)
                    }
                    None => Value::Null,
                };
                json!({"global": global, "case": case, "defaults": crate::uistate::get_defaults(&st.settings_dir), "phases_default": DEFAULT_PHASES})
            }
            "ui.set" => {
                let scope = params.get("scope").and_then(Value::as_str).unwrap_or("global");
                let patch = params.get("patch").cloned().unwrap_or(json!({}));
                match scope {
                    "case" => {
                        let c = st.case()?;
                        let db = c.db.lock();
                        crate::uistate::patch_case(&db, &patch)?;
                    }
                    _ => {
                        crate::uistate::patch_global(&st.settings_dir, &patch)?;
                    }
                }
                st.bus.publish(json!({"type": "ui", "scope": scope, "patch": patch, "origin": origin(params)}));
                json!({"ok": true})
            }
            "ui.save_default" => {
                let v = crate::uistate::save_defaults(&st.settings_dir, params)?;
                st.bus.publish(json!({"type": "ui.defaults", "origin": origin(params)}));
                v
            }
            "case.import" => {
                // a new case (or the open one) from Hayabusa results files
                ensure_idle(st)?;
                let files: Vec<PathBuf> = params.get("files").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(PathBuf::from)).collect()).unwrap_or_default();
                if files.is_empty() {
                    bail!("choose at least one Hayabusa results file (.csv, .json or .jsonl)");
                }
                for f in &files {
                    if !f.is_file() {
                        bail!("not a file: {}", f.display());
                    }
                }
                let c = match params.get("dir").and_then(Value::as_str).filter(|d| !d.is_empty()) {
                    Some(dir) => {
                        let dir = PathBuf::from(dir);
                        let c = if dir.join("case.json").exists() { Case::open(&dir)? } else { Case::create(&dir, params.get("name").and_then(Value::as_str).unwrap_or("Imported Hayabusa results"))? };
                        let c = Arc::new(c);
                        *st.case.write() = Some(c.clone());
                        st.remember(&dir.to_string_lossy());
                        c
                    }
                    None => st.case()?,
                };
                {
                    let mut g = st.progress.lock();
                    *g = Progress { running: true, phase: "import".into(), message: "Importing Hayabusa results".into(), ..Default::default() };
                }
                let st2 = st.clone();
                std::thread::Builder::new()
                    .name("import".into())
                    .spawn(move || {
                        let r = crate::import::import_files(&c, &files, &st2.progress);
                        *c.discover.write() = None;
                        *c.discover_state.lock() = Default::default();
                        crate::discover::ensure(&c, Some(publisher(&st2)));
                        st2.bus.publish(json!({"type": "analysis", "ok": r.is_ok(), "import": r.as_ref().ok()}));
                    })
                    .ok();
                st.bus.publish(json!({"type": "case", "dir": st.case.read().as_ref().map(|c| c.dir.to_string_lossy().into_owned())}));
                json!({"started": true})
            }
            "case.import_report" => {
                let c = st.case()?;
                let db = c.db.lock();
                crate::store::get_meta(&db, "import_reports")?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!([]))
            }
            "app.quit" => {
                // close the case first: SQLite folds its journal back into the database file
                if st.progress.lock().running {
                    if !params.get("force").and_then(Value::as_bool).unwrap_or(false) {
                        bail!("busy: an analysis is running. Quit anyway? (the analysis would be lost)");
                    }
                }
                *st.case.write() = None;
                st.bus.publish(json!({"type": "quit"}));
                if let Some(q) = st.quit.lock().as_ref() {
                    q();
                }
                json!({"ok": true})
            }
            "app.set_port" => {
                // the launcher's fixed port (0 = random), used at the next start
                let port = oi(params, "port").unwrap_or(0);
                if port != 0 && !(1024..=65535).contains(&port) {
                    bail!("choose a port between 1024 and 65535 (or leave it empty for a random port)");
                }
                crate::uistate::write_atomic(&st.settings_dir.join("launcher.json"), json!({"port": port}).to_string().as_bytes())?;
                json!({"ok": true})
            }
            "app.relaunch_elevated" => {
                ensure_idle(st)?;
                match st.elevate.lock().as_ref() {
                    Some(f) => f().map_err(|e| anyhow!("elevation: {e}"))?,
                    None => bail!("elevation: only the Hayabusa GUI launcher can restart as administrator"),
                }
                json!({"ok": true})
            }
            "app.info" => json!({"tool": crate::TOOL_NAME, "version": crate::TOOL_VERSION, "mode": st.mode, "settings_dir": st.settings_dir.to_string_lossy(), "server": st.server_info.read().clone(), "subscribers": st.bus.subscribers()}),
            _ => return Err(anyhow!("__not_web__")),
        })
    })();
    match r {
        Err(e) if e.to_string() == "__not_web__" => None,
        other => Some(other),
    }
}
