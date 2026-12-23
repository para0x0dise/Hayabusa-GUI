//! Ingest pipeline (runs in the background):
//!   1. enumerate .evtx files, hash them read-only, record them
//!   2. build the case rule set (pinned rules + custom Sigma + IOC-generated)
//!   3. run Hayabusa (subprocess) while, in parallel, parsing every record for the raw-event index
//!   4. load Hayabusa's JSONL verbatim into the alert table and the index
//!   5. post-process: tie alerts to events, build links, estimate clock skew

use crate::case::{Case, InputRecord};
use crate::extract::{self, EntRef, Extracted, NormEvent};
use crate::hayabusa::{self, HayabusaDist, RuleSetOptions, RunSpec};
use crate::util;
use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use rayon::prelude::*;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IngestRequest {
    pub inputs: Vec<String>,
    pub custom_rule_dirs: Vec<String>,
    /// community rule packs to run (folders containing PACK.json)
    pub rule_packs: Vec<String>,
    pub ioc_files: Vec<String>,
    /// skip the built-in baseline (anomaly) rules
    pub skip_anomaly: bool,
    pub options: RuleSetOptions,
    /// "computer" (Computer field, default) or "folder" (first folder under the input root).
    pub host_from: String,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Progress {
    pub running: bool,
    pub phase: String,
    pub message: String,
    pub files_total: u64,
    pub files_done: u64,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub events: u64,
    pub alerts: u64,
    pub hayabusa_state: String,
    pub started: String,
    pub finished: String,
    pub error: Option<String>,
    pub log: Vec<String>,
    /// Overall completion 0..100, weighted by the expected duration of every step (see `Step`).
    pub pct: f64,
    /// Estimated seconds left (None until enough work is done to estimate).
    pub eta_s: Option<f64>,
    pub elapsed_s: f64,
    pub steps: Vec<Step>,
    #[serde(skip)]
    pub(crate) t0: Option<std::time::Instant>,
}

/// One pipeline step. `weight` is the expected duration in seconds for this input (from the
/// calibration of earlier runs, or defaults), so the overall bar moves at a steady rate.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Step {
    pub id: String,
    pub label: String,
    pub weight: f64,
    pub frac: f64,
    pub state: String,
    pub detail: String,
    /// Steps that run at the same time share a group; the ETA uses the slowest step of a group.
    pub group: String,
    pub secs: f64,
    #[serde(skip)]
    pub(crate) started: Option<std::time::Instant>,
}

/// (id, label, parallel group, default seconds per GB of EVTX, fixed seconds)
const STEPS: &[(&str, &str, &str, f64, f64)] = &[
    // defaults measured on a 3.35 GB / 745-file case; replaced by this machine's own timings after a run
    ("enumerate", "Find .evtx files", "enumerate", 0.2, 0.5),
    ("hash", "Hash evidence (SHA-256)", "hash", 25.0, 0.5),
    ("rules", "Prepare rule set", "rules", 0.0, 8.0),
    ("parse", "Parse & index raw events", "scan", 50.0, 2.0),
    ("hayabusa", "Hayabusa detection scan", "scan", 122.0, 10.0),
    ("alerts", "Load detections", "alerts", 34.0, 1.0),
    ("link", "Link events & hosts", "link", 20.0, 2.0),
    ("anomaly", "Baseline anomaly rules", "anomaly", 6.0, 1.0),
    ("finalize", "Finalize case", "finalize", 0.5, 1.0),
];

impl Progress {
    fn init_steps(&mut self, calib: &Calibration, gb: f64) {
        self.steps = STEPS
            .iter()
            .map(|(id, label, group, per_gb, fixed)| {
                let (pg, fx) = calib.0.get(*id).copied().unwrap_or((*per_gb, *fixed));
                Step { id: id.to_string(), label: label.to_string(), group: group.to_string(), weight: (pg * gb + fx).max(0.2), state: "pending".into(), ..Default::default() }
            })
            .collect();
        self.t0 = Some(std::time::Instant::now());
    }
    fn recompute(&mut self) {
        let now = std::time::Instant::now();
        let t0 = *self.t0.get_or_insert(now);
        self.elapsed_s = now.duration_since(t0).as_secs_f64();
        let total: f64 = self.steps.iter().map(|s| s.weight).sum();
        if total <= 0.0 {
            return;
        }
        let done: f64 = self.steps.iter().map(|s| s.weight * s.frac.clamp(0.0, 1.0)).sum();
        self.pct = (100.0 * done / total).clamp(0.0, 100.0);
        // Remaining expected seconds: steps of one group run in parallel, so take the slowest of each group.
        let mut groups: Vec<(String, f64, f64)> = Vec::new(); // group, remaining, expected total
        for s in &self.steps {
            let rem = s.weight * (1.0 - s.frac.clamp(0.0, 1.0));
            match groups.iter_mut().find(|g| g.0 == s.group) {
                Some(g) => {
                    g.1 = g.1.max(rem);
                    g.2 = g.2.max(s.weight);
                }
                None => groups.push((s.group.clone(), rem, s.weight)),
            }
        }
        let rem: f64 = groups.iter().map(|g| g.1).sum();
        let expected_done: f64 = groups.iter().map(|g| g.2 - g.1).sum();
        // Correct the calibration by how fast this machine actually is on this input so far.
        if expected_done > 2.0 && self.elapsed_s > 4.0 {
            let speed = (self.elapsed_s / expected_done).clamp(0.2, 5.0);
            self.eta_s = Some(rem * speed);
        } else {
            self.eta_s = None;
        }
    }
}

pub(crate) fn step_update(p: &ProgressHandle, id: &str, frac: f64, detail: Option<String>) {
    let mut g = p.lock();
    if let Some(s) = g.steps.iter_mut().find(|s| s.id == id) {
        if s.state == "pending" {
            s.state = "running".into();
            s.started = Some(std::time::Instant::now());
        }
        // never move backwards, never claim done before step_done
        s.frac = s.frac.max(frac.clamp(0.0, 0.995));
        if let Some(d) = detail {
            s.detail = d;
        }
        if let Some(t) = s.started {
            s.secs = t.elapsed().as_secs_f64();
        }
    }
    g.recompute();
}
pub(crate) fn step_done(p: &ProgressHandle, id: &str, detail: Option<String>) {
    let mut g = p.lock();
    if let Some(s) = g.steps.iter_mut().find(|s| s.id == id) {
        if s.state == "pending" {
            s.started = Some(std::time::Instant::now());
        }
        if let Some(t) = s.started {
            s.secs = t.elapsed().as_secs_f64();
        }
        s.frac = 1.0;
        s.state = "done".into();
        if let Some(d) = detail {
            s.detail = d;
        }
    }
    g.recompute();
}

/// Measured seconds per GB (and fixed overhead) of every step, kept in the settings folder so the
/// progress bar of the next run is weighted by how long each step really takes on this machine.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Calibration(pub HashMap<String, (f64, f64)>);
impl Calibration {
    pub fn load(path: Option<&Path>) -> Self {
        path.and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    fn learn(&mut self, steps: &[Step], gb: f64) {
        if gb < 0.05 {
            return; // tiny inputs are dominated by fixed costs; they would skew the per-GB rates
        }
        for s in steps.iter().filter(|s| s.state == "done") {
            let (def_pg, def_fx) = STEPS.iter().find(|x| x.0 == s.id).map(|x| (x.3, x.4)).unwrap_or((1.0, 1.0));
            let (old_pg, fx) = self.0.get(&s.id).copied().unwrap_or((def_pg, def_fx));
            let measured = ((s.secs - fx).max(0.0) / gb).max(0.0);
            // moving average: adapts quickly, but one odd run does not dominate
            self.0.insert(s.id.clone(), (0.4 * old_pg + 0.6 * measured, fx));
        }
    }
}

/// Number of records in an EVTX file, from its chunk headers (first/last record number of each 64 KiB
/// chunk). Lets the parse step report progress inside large files instead of only per finished file.
pub fn evtx_record_count(path: &Path) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut total = 0u64;
    let mut buf = [0u8; 24];
    let mut off = 4096u64;
    while off + 24 <= len {
        f.seek(SeekFrom::Start(off)).ok()?;
        f.read_exact(&mut buf).ok()?;
        if &buf[0..8] == b"ElfChnk\0" {
            let first = u64::from_le_bytes(buf[8..16].try_into().ok()?);
            let last = u64::from_le_bytes(buf[16..24].try_into().ok()?);
            if last >= first && last - first < 100_000 {
                total += last - first + 1;
            }
        }
        off += 65536;
    }
    Some(total)
}

pub type ProgressHandle = Arc<Mutex<Progress>>;

fn plog(p: &ProgressHandle, msg: impl Into<String>) {
    let mut g = p.lock();
    let m = msg.into();
    log::info!("{m}");
    g.message = m.clone();
    g.log.push(format!("{} {}", chrono::Utc::now().format("%H:%M:%S"), m));
    if g.log.len() > 300 {
        g.log.remove(0);
    }
}
fn phase(p: &ProgressHandle, ph: &str) {
    p.lock().phase = ph.into();
    plog(p, format!("Phase: {ph}"));
}

struct FileJob {
    id: i64,
    path: PathBuf,
    size: u64,
    folder_host: Option<String>,
    /// first folder under the input root when it is an IP address (triage collections are often
    /// stored per endpoint address); recorded as one of the host's addresses
    folder_ip: Option<String>,
    records_hint: u64,
}

/// An evidence folder must not contain the case folder: Hayabusa searches input folders recursively and
/// would read the case's own files (live-collected log copies would be analysed twice). Inputs inside the
/// case (live collection) are fine.
pub fn check_inputs(case_dir: &Path, inputs: &[String]) -> Result<()> {
    let key = |p: &Path| PathBuf::from(util::norm_path(&std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())));
    let case_key = key(case_dir);
    for i in inputs {
        let pb = PathBuf::from(i);
        if !pb.is_dir() {
            continue;
        }
        // compared folder by folder: "evidence 2" is not inside "evidence"
        if case_key.starts_with(key(&pb)) {
            anyhow::bail!(
                "The case folder {} is inside the evidence folder {i}. Hayabusa searches evidence folders with all their subfolders, so it would also read the case's own files. Create the case outside the evidence folder (Close case, then New case) and add the folder there.",
                case_dir.display()
            );
        }
    }
    Ok(())
}

pub fn find_evtx(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    let mut v: Vec<PathBuf> = walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().map(|x| x.eq_ignore_ascii_case("evtx")).unwrap_or(false))
        .map(|e| e.into_path())
        .collect();
    v.sort();
    v
}

fn folder_ip(root: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(root).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?.as_os_str().to_string_lossy().into_owned();
    comps.next()?;
    first.parse::<std::net::IpAddr>().ok().map(|_| first)
}

fn folder_host(root: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(root).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?;
    comps.next()?; // must be a folder, not the file itself
    Some(util::host_key(&first.as_os_str().to_string_lossy()))
}

pub fn run_ingest(case: Arc<Case>, dist: HayabusaDist, req: IngestRequest, p: ProgressHandle, calib_path: Option<PathBuf>) -> Result<()> {
    {
        let mut g = p.lock();
        *g = Progress { running: true, started: util::now_iso(), ..Default::default() };
        let calib = Calibration::load(calib_path.as_deref());
        // provisional weights until the input size is known (enumerate step)
        g.init_steps(&calib, 1.0);
    }
    case.stop_background();
    let r = ingest_inner(&case, &dist, &req, &p, calib_path.as_deref());
    let mut g = p.lock();
    g.running = false;
    g.finished = util::now_iso();
    match &r {
        Ok(()) => {
            g.phase = "done".into();
            g.message = "Ingest complete".into();
            g.pct = 100.0;
            g.eta_s = Some(0.0);
        }
        Err(e) => {
            g.phase = "failed".into();
            g.error = Some(format!("{e:#}"));
            g.message = format!("Ingest failed: {e:#}");
            for s in g.steps.iter_mut().filter(|s| s.state == "running") {
                s.state = "failed".into();
            }
        }
    }
    r
}

fn ingest_inner(case: &Arc<Case>, dist: &HayabusaDist, req: &IngestRequest, p: &ProgressHandle, calib_path: Option<&Path>) -> Result<()> {
    phase(p, "enumerate");
    step_update(p, "enumerate", 0.1, Some("searching input folders".into()));
    let host_from = if req.host_from == "folder" { "folder" } else { "computer" };
    case.manifest.write().host_from = host_from.into();
    check_inputs(&case.dir, &req.inputs)?;
    let mut roots: Vec<(PathBuf, bool, Vec<PathBuf>)> = Vec::new();
    for i in &req.inputs {
        let pb = PathBuf::from(i);
        if !pb.exists() {
            anyhow::bail!("Input does not exist: {i}");
        }
        let files = find_evtx(&pb);
        plog(p, format!("{} -> {} .evtx file(s)", pb.display(), files.len()));
        roots.push((pb.clone(), pb.is_dir(), files));
    }
    let all: Vec<(PathBuf, PathBuf)> = roots.iter().flat_map(|(r, _, fs)| fs.iter().map(move |f| (r.clone(), f.clone()))).collect();
    if all.is_empty() {
        anyhow::bail!("No .evtx files found in the selected inputs");
    }
    let sizes: Vec<u64> = all.iter().map(|(_, f)| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)).collect();
    let total_bytes: u64 = sizes.iter().sum();
    {
        let calib = Calibration::load(calib_path);
        let mut g = p.lock();
        g.files_total = all.len() as u64;
        g.bytes_total = total_bytes;
        // real weights for this input size
        let gb = total_bytes as f64 / 1e9;
        let done_enum = g.steps.iter().find(|s| s.id == "enumerate").map(|s| (s.started, s.frac)).unwrap_or((None, 0.0));
        g.init_steps(&calib, gb);
        if let Some(s) = g.steps.iter_mut().find(|s| s.id == "enumerate") {
            s.started = done_enum.0;
            s.frac = done_enum.1;
            s.state = "running".into();
        }
    }
    step_done(p, "enumerate", Some(format!("{} files, {}", all.len(), human_bytes(total_bytes))));

    phase(p, "hash");
    step_update(p, "hash", 0.0, Some("SHA-256 of every input file (read-only)".into()));
    let hashed = AtomicU64::new(0);
    let hashed_bytes = AtomicU64::new(0);
    let hashes: Vec<(Result<String>, u64)> = all
        .par_iter()
        .zip(sizes.par_iter())
        .map(|((_, f), sz)| {
            let h = util::sha256_file(f);
            // record count from chunk headers, for in-file parse progress
            let rc = evtx_record_count(f).unwrap_or(0);
            let n = hashed.fetch_add(1, Ordering::Relaxed) + 1;
            let b = hashed_bytes.fetch_add(*sz, Ordering::Relaxed) + sz;
            if n % 10 == 0 || n as usize == all.len() {
                step_update(p, "hash", b as f64 / total_bytes.max(1) as f64, Some(format!("{n}/{} files", all.len())));
            }
            (h, rc)
        })
        .collect();
    let mut jobs: Vec<FileJob> = Vec::new();
    {
        let db = case.db.lock();
        let tx = db.unchecked_transaction()?;
        for (((root, f), size), (h, rc)) in all.iter().zip(&sizes).zip(hashes) {
            let h = h?;
            let np = util::norm_path(f);
            let exists: Option<i64> = tx.query_row("SELECT id FROM files WHERE norm_path=?1", params![np], |r| r.get(0)).ok();
            if exists.is_some() {
                plog(p, format!("Already in case, skipped: {}", f.display()));
                continue;
            }
            tx.execute(
                "INSERT INTO files(path, norm_path, sha256, size, input_root) VALUES (?1,?2,?3,?4,?5)",
                params![f.to_string_lossy(), np, h, *size as i64, root.to_string_lossy()],
            )?;
            let fh = if host_from == "folder" { folder_host(root, f) } else { None };
            jobs.push(FileJob { id: tx.last_insert_rowid(), path: f.clone(), size: *size, folder_host: fh, folder_ip: folder_ip(root, f), records_hint: rc });
        }
        tx.commit()?;
    }
    step_done(p, "hash", Some(format!("{} files hashed", all.len())));
    {
        let mut m = case.manifest.write();
        for (r, is_dir, fs) in &roots {
            m.inputs.push(InputRecord {
                path: r.to_string_lossy().into_owned(),
                kind: if *is_dir { "folder".into() } else { "file".into() },
                files: fs.len(),
                bytes: fs.iter().map(|f| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)).sum(),
                added: util::now_iso(),
            });
        }
    }
    case.save_manifest()?;

    phase(p, "rules");
    step_update(p, "rules", 0.0, Some("building the case rule set".into()));
    let mut sources: Vec<hayabusa::RuleSource> = Vec::new();
    let bundled_custom = dist.dir.join("soc-tool-rules");
    if bundled_custom.is_dir() {
        sources.push(hayabusa::RuleSource { kind: "soc-tool".into(), name: "soc-tool correlations".into(), path: bundled_custom });
    }
    for pk in &req.rule_packs {
        let pb = PathBuf::from(pk);
        let name = std::fs::read(pb.join("PACK.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).and_then(|v| v["name"].as_str().map(String::from)).unwrap_or_else(|| pb.file_name().unwrap_or_default().to_string_lossy().into_owned());
        sources.push(hayabusa::RuleSource { kind: "pack".into(), name, path: pb });
    }
    for d in &req.custom_rule_dirs {
        let pb = PathBuf::from(d);
        sources.push(hayabusa::RuleSource { kind: "custom".into(), name: pb.file_name().unwrap_or_default().to_string_lossy().into_owned(), path: pb });
    }
    if !req.ioc_files.is_empty() {
        let ioc_dir = case.dir.join("ioc-rules");
        let _ = std::fs::remove_dir_all(&ioc_dir);
        util::ensure_dir(&ioc_dir)?;
        for f in &req.ioc_files {
            let n = crate::ioc::generate_from_file(Path::new(f), &ioc_dir)?;
            plog(p, format!("IOC list {f}: generated {n} Sigma rule file(s)"));
        }
        sources.push(hayabusa::RuleSource { kind: "ioc".into(), name: "IOC list".into(), path: ioc_dir });
    }
    let rules_dir = case.dir.join("rules");
    let prepared = hayabusa::prepare_rules_dir(dist, &rules_dir, &sources, |f, d| step_update(p, "rules", f, Some(d.to_string())))?;
    for r in &prepared.reports {
        plog(
            p,
            format!(
                "Rules [{}] {}: {} file(s), {} converted from generic Sigma, {} rule file(s) added, {} duplicate(s) of built-in rules skipped, {} id(s) reassigned, {} not convertible",
                r.kind, r.name, r.files, r.converted, r.rules_written, r.duplicates_of_builtin, r.reassigned_ids, r.failed.len()
            ),
        );
    }
    {
        let db = case.db.lock();
        let tx = db.unchecked_transaction()?;
        tx.execute("DELETE FROM rule_sources", [])?;
        {
            let mut ins = tx.prepare("INSERT OR REPLACE INTO rule_sources(rule_id, kind, name, file) VALUES (?1,?2,?3,?4)")?;
            for (id, kind, name, file) in &prepared.sources {
                ins.execute(params![id, kind, name, file])?;
            }
        }
        crate::store::set_meta(&tx, "rule_source_reports", &serde_json::to_string(&prepared.reports)?)?;
        tx.commit()?;
    }
    plog(p, format!("Rule set ready: {} rule files, hash {}", prepared.rule_files, &prepared.rules_hash[..16]));
    {
        let mut m = case.manifest.write();
        m.hayabusa.version = dist.version.clone();
        m.hayabusa.exe_sha256 = dist.exe_sha256.clone();
        m.hayabusa.rules_commit = dist.rules_commit.clone();
        m.hayabusa.rule_files = prepared.rule_files;
        m.hayabusa.rules_hash = prepared.rules_hash.clone();
        m.hayabusa.options = req.options.clone();
        m.hayabusa.custom_rule_sources = sources.iter().map(|c| format!("[{}] {}", c.kind, c.path.to_string_lossy())).collect();
        m.hayabusa.ioc_sources = req.ioc_files.clone();
    }
    case.save_manifest()?;
    let rules_bytes: u64 = walkdir::WalkDir::new(&rules_dir).into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file()).map(|e| e.metadata().map(|m| m.len()).unwrap_or(0)).sum();
    step_done(p, "rules", Some(format!("{} rule files", prepared.rule_files)));

    phase(p, "scan");
    // Hayabusa runs in its own thread while records are parsed for the raw index.
    let hb_case = case.clone();
    let hb_dist = dist.clone();
    let hb_rules = rules_dir.clone();
    let hb_p = p.clone();
    let hb_opts = req.options.clone();
    let hb_roots: Vec<(PathBuf, bool, u64)> = roots.iter().map(|(r, d, fs)| (r.clone(), *d, fs.iter().map(|f| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)).sum())).collect();
    let hb_total: u64 = hb_roots.iter().map(|r| r.2).sum::<u64>() + rules_bytes * hb_roots.len() as u64;
    step_update(p, "hayabusa", 0.0, Some("starting".into()));
    let hb_thread = std::thread::spawn(move || -> Result<Vec<PathBuf>> {
        let mut outs = Vec::new();
        let work = hb_case.dir.join("hayabusa");
        let mut base_done = 0u64;
        for (i, (root, is_dir, root_bytes)) in hb_roots.iter().enumerate() {
            let out = work.join(format!("run-{}-{}.jsonl", chrono::Utc::now().format("%Y%m%dT%H%M%S"), i));
            hb_p.lock().hayabusa_state = format!("running {}/{}: {}", i + 1, hb_roots.len(), root.display());
            let started = util::now_iso();
            let spec = RunSpec { dist: &hb_dist, rules_dir: &hb_rules, input: root, input_is_dir: *is_dir, output: &out, work_dir: &work, options: &hb_opts };
            let io_p = hb_p.clone();
            let expect = root_bytes + rules_bytes;
            let base = base_done;
            // Hayabusa works in two phases: scanning (reads rules + EVTX; tracked by its read counter) and
            // post-processing (sorting, de-duplicating and writing the timeline, no reads). The second phase
            // is ~45% of its time, so it advances on elapsed time against the expected duration, and on bytes
            // written, whichever is further. Shares measured on real cases.
            const READ_SHARE: f64 = 0.55;
            let post_expected = (expect as f64 / 1e9 * 54.0).max(5.0);
            let read_done_at: Arc<Mutex<Option<std::time::Instant>>> = Arc::new(Mutex::new(None));
            let res = hayabusa::run(
                &spec,
                |l| {
                    if l.contains("Total") || l.contains("Saved") || l.contains("Elapsed") || l.contains("Error") {
                        plog(&hb_p, format!("hayabusa: {l}"));
                    }
                },
                move |read, written| {
                    let rf = (read.min(expect) as f64) / expect.max(1) as f64;
                    let (inner, what) = if rf < 0.985 {
                        (READ_SHARE * rf, format!("scanned {} of {}", human_bytes(read.min(expect)), human_bytes(expect)))
                    } else {
                        let t = *read_done_at.lock().get_or_insert_with(std::time::Instant::now);
                        let by_time = t.elapsed().as_secs_f64() / post_expected;
                        let by_bytes = written as f64 / (expect as f64 * 0.32).max(1.0);
                        let post = by_time.max(by_bytes).min(0.97);
                        (READ_SHARE + (1.0 - READ_SHARE) * post, if written > 1_000_000 { format!("writing timeline ({})", human_bytes(written)) } else { "sorting and de-duplicating detections".to_string() })
                    };
                    let frac = (base as f64 + inner * expect as f64) / hb_total.max(1) as f64;
                    step_update(&io_p, "hayabusa", frac, Some(what));
                },
            )?;
            base_done += root_bytes + rules_bytes;
            let (sha, rows) = if out.exists() {
                let rows = std::io::BufReader::new(std::fs::File::open(&out)?).lines().count();
                (util::sha256_file(&out)?, rows as i64)
            } else {
                (String::new(), 0)
            };
            {
                let db = hb_case.db.lock();
                db.execute(
                    "INSERT INTO hayabusa_runs(started, finished, args, exit_code, output_path, output_sha256, rows, stderr_tail, rule_parse_errors, rules_loaded) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![started, util::now_iso(), serde_json::to_string(&res.args)?, res.exit_code, out.to_string_lossy(), sha, rows, res.stderr_tail, res.rule_parse_errors as i64, res.rules_loaded.map(|x| x as i64)],
                )?;
            }
            if res.rule_parse_errors > 0 {
                plog(&hb_p, format!("WARNING: Hayabusa could not parse {} rule file(s); those rules did not run. See {}", res.rule_parse_errors, work.join("logs").display()));
            }
            if res.exit_code != 0 {
                plog(&hb_p, format!("Hayabusa exited with code {} on {} (stderr: {})", res.exit_code, root.display(), res.stderr_tail.lines().last().unwrap_or("")));
            }
            plog(&hb_p, format!("Hayabusa finished {}: {rows} detections", root.display()));
            if out.exists() {
                outs.push(out);
            }
        }
        hb_p.lock().hayabusa_state = "finished".into();
        step_done(&hb_p, "hayabusa", Some("finished".into()));
        Ok(outs)
    });

    step_update(p, "parse", 0.0, Some("parsing records".into()));
    parse_all(case, &jobs, p)?;
    step_done(p, "parse", Some(format!("{} events", p.lock().events)));

    let outs = hb_thread.join().map_err(|_| anyhow::anyhow!("Hayabusa thread panicked"))??;

    phase(p, "alerts");
    load_alerts(case, &outs, p)?;
    step_done(p, "alerts", Some(format!("{} detections", p.lock().alerts)));

    phase(p, "link");
    step_update(p, "link", 0.05, Some("process ancestry, cross-host links, clock skew".into()));
    let link_expected = p.lock().steps.iter().find(|s| s.id == "link").map(|s| s.weight).unwrap_or(30.0);
    let lr = {
        let _creep = Creep::start(p, "link", 0.05, 0.85, link_expected * 0.8);
        crate::links::post_process(case, p)
    };
    lr?;
    step_update(p, "link", 0.85, Some("building the connection table".into()));
    let nconn = {
        let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
        crate::net::build_conns(&conn)?
    };
    plog(p, format!("Connections: {nconn} endpoint-to-endpoint records"));
    step_done(p, "link", Some(format!("{nconn} connections")));

    phase(p, "anomaly");
    if req.skip_anomaly {
        step_done(p, "anomaly", Some("skipped".into()));
    } else {
        let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
        let sum = crate::anomaly::run(&conn, |f, d| step_update(p, "anomaly", f, Some(d.to_string())))?;
        plog(p, format!("Baseline rules: {} finding(s)", sum["written"]));
        step_done(p, "anomaly", Some(format!("{} findings", sum["written"])));
    }

    phase(p, "finalize");
    step_update(p, "finalize", 0.05, Some("summarising detections for the alert page".into()));
    crate::store::build_alert_groups(&crate::store::open(&case.dir.join("case.sqlite"))?)?;
    step_update(p, "finalize", 0.1, Some("updating database statistics".into()));
    crate::store::open(&case.dir.join("case.sqlite"))?.execute_batch("PRAGMA analysis_limit=2000; ANALYZE;")?;
    step_update(p, "finalize", 0.2, Some("compacting the database journal".into()));
    {
        let db_path = case.dir.join("case.sqlite");
        let before = crate::store::wal_bytes(&db_path);
        match crate::store::open(&db_path).and_then(|c| crate::store::compact_wal(&c, 10_000)) {
            Ok((0, _, _)) => plog(p, format!("Database journal compacted ({} MB folded back)", before >> 20)),
            Ok(_) => plog(p, "Database journal: a page was still reading; it is compacted the next time the case is opened".to_string()),
            Err(e) => plog(p, format!("Database journal not compacted: {e:#}")),
        }
    }
    step_update(p, "finalize", 0.3, Some("reloading the search index".into()));
    case.index.reload()?;
    case.save_manifest()?;
    step_done(p, "finalize", None);
    if let Some(cp) = calib_path {
        let mut cal = Calibration::load(Some(cp));
        let steps = p.lock().steps.clone();
        cal.learn(&steps, total_bytes as f64 / 1e9);
        let _ = std::fs::write(cp, serde_json::to_vec_pretty(&cal).unwrap_or_default());
    }
    plog(p, "Case ready");
    Ok(())
}

/// Moves a step forward on elapsed time while a long call without its own progress runs (dropped = stops).
struct Creep {
    run: Arc<std::sync::atomic::AtomicBool>,
    th: Option<std::thread::JoinHandle<()>>,
}
impl Creep {
    fn start(p: &ProgressHandle, id: &'static str, from: f64, to: f64, expected_secs: f64) -> Self {
        let run = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (p2, r2) = (p.clone(), run.clone());
        let th = std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            while r2.load(Ordering::Relaxed) {
                let f = (t0.elapsed().as_secs_f64() / expected_secs.max(1.0)).min(0.97);
                step_update(&p2, id, from + (to - from) * f, None);
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        });
        Self { run, th: Some(th) }
    }
}
impl Drop for Creep {
    fn drop(&mut self) {
        self.run.store(false, Ordering::Relaxed);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

pub fn human_bytes(b: u64) -> String {
    let f = b as f64;
    if f >= 1e9 {
        format!("{:.2} GB", f / 1e9)
    } else if f >= 1e6 {
        format!("{:.1} MB", f / 1e6)
    } else {
        format!("{:.0} KB", f / 1e3)
    }
}

enum Msg {
    Batch(Vec<(NormEvent, Extracted)>),
    Remap { file_id: i64, rows: Vec<(i64, i64, i64)> },
    FileDone { id: i64, records: u64, errors: u64, first: Option<i64>, last: Option<i64>, host: String, host_source: String, channel: String, folder_ip: Option<String> },
}

fn parse_all(case: &Arc<Case>, jobs: &[FileJob], p: &ProgressHandle) -> Result<()> {
    let writer = RwLock::new(case.index.writer()?);
    let (tx, rx) = crossbeam_channel::bounded::<Msg>(64);
    let db_case = case.clone();
    let db_p = p.clone();
    let db_thread = std::thread::spawn(move || db_writer(&db_case, rx, &db_p));
    let offsets = { crate::store::host_offsets(&case.db.lock())? };
    let _ = offsets; // offsets are applied at query time, never written into stored timestamps

    let docs_since_commit = AtomicU64::new(0);
    jobs.par_iter().for_each(|job| {
        let r = parse_file(case, job, &writer, &tx, p, &docs_since_commit);
        if let Err(e) = r {
            plog(p, format!("Parse error in {}: {e:#}", job.path.display()));
            p.lock().bytes_done += job.size / 2; // unknown share was credited; keep the bar moving
        }
        {
            let (done, total) = {
                let mut g = p.lock();
                g.files_done += 1;
                (g.bytes_done, g.bytes_total)
            };
            let _ = (done, total);
        }
        if docs_since_commit.load(Ordering::Relaxed) > 2_000_000 {
            docs_since_commit.store(0, Ordering::Relaxed);
            if let Some(mut w) = writer.try_write() {
                let _ = w.commit();
                let _ = case.index.reload();
            }
        }
    });
    drop(tx);
    db_thread.join().map_err(|_| anyhow::anyhow!("database writer panicked"))??;
    writer.write().commit()?;
    case.index.reload()?;
    Ok(())
}

fn parse_file(
    case: &Arc<Case>,
    job: &FileJob,
    writer: &RwLock<tantivy::IndexWriter>,
    tx: &crossbeam_channel::Sender<Msg>,
    p: &ProgressHandle,
    docs: &AtomicU64,
) -> Result<()> {
    // File::open is read-only: the original evidence is never modified.
    let mut parser = evtx::EvtxParser::from_path(&job.path)
        .with_context(|| format!("open {}", job.path.display()))?
        .with_configuration(evtx::ParserSettings::new().num_threads(0));
    let mut batch = Vec::with_capacity(2000);
    let (mut n, mut errs) = (0u64, 0u64);
    let (mut first, mut last): (Option<i64>, Option<i64>) = (None, None);
    let mut host_counts: HashMap<String, u64> = HashMap::new();
    let mut channel = String::new();
    let mut remap: Vec<(i64, i64, i64)> = Vec::new();
    let mut credited = 0u64;
    for rec in parser.records_json_value() {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                errs += 1;
                continue;
            }
        };
        // Time and record number exactly as Hayabusa reports them: <TimeCreated SystemTime> and
        // <EventRecordID>. The record header's own timestamp/number can differ (exported, re-saved or
        // merged logs), and merged logs can repeat an EventRecordID inside one file.
        let ts = rec
            .data
            .pointer("/Event/System/TimeCreated/#attributes/SystemTime")
            .and_then(|v| v.as_str())
            .and_then(util::parse_iso_micros)
            .unwrap_or_else(|| rec.timestamp.timestamp_micros());
        let header_id = rec.event_record_id;
        let erid = rec
            .data
            .pointer("/Event/System/EventRecordID")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())).or_else(|| v.get("#text").and_then(|t| t.as_u64())))
            .unwrap_or(header_id);
        let mut e = extract::normalize(&rec.data, job.id, erid, ts, job.folder_host.as_deref());
        // uid from the header number: unique within the file even when EventRecordIDs repeat
        e.uid = util::make_uid(job.id, header_id);
        if erid != header_id {
            remap.push((erid as i64, ts, e.uid));
        }
        if let Some(fh) = &job.folder_host {
            e.host = fh.clone();
        }
        if channel.is_empty() {
            channel = e.channel.clone();
        }
        *host_counts.entry(e.host.clone()).or_default() += 1;
        // Ignore zero/placeholder timestamps (1601 epoch) when computing the file's time range.
        if ts > 315_532_800_000_000 {
            first = Some(first.map_or(ts, |f: i64| f.min(ts)));
            last = Some(last.map_or(ts, |l: i64| l.max(ts)));
        }
        let x = extract::extract(&e);
        let users: Vec<String> = x.entities.iter().filter(|en| en.kind == "user").map(|en| en.label.clone()).collect();
        let ips: Vec<String> = x.entities.iter().filter(|en| en.kind == "ip").map(|en| en.key.clone()).collect();
        let doc = case.index.event_doc(&e, &rec.data, &users, &ips);
        writer.read().add_document(doc)?;
        n += 1;
        batch.push((e, x));
        if batch.len() >= 2000 {
            tx.send(Msg::Batch(std::mem::take(&mut batch)))?;
            // in-file progress: share of this file's records (from its chunk headers) parsed so far
            let est = if job.records_hint > 0 { ((n as f64 / job.records_hint as f64).min(1.0) * job.size as f64) as u64 } else { 0 };
            let add = est.saturating_sub(credited);
            credited += add;
            let (done, total) = {
                let mut g = p.lock();
                g.events += 2000;
                g.bytes_done += add;
                (g.bytes_done, g.bytes_total)
            };
            step_update(p, "parse", done as f64 / total.max(1) as f64, None);
        }
    }
    let rem = batch.len() as u64;
    if !batch.is_empty() {
        tx.send(Msg::Batch(batch))?;
    }
    p.lock().events += rem;
    docs.fetch_add(n, Ordering::Relaxed);
    let (host, host_source) = if let Some(fh) = &job.folder_host {
        (fh.clone(), "folder name".to_string())
    } else {
        (host_counts.into_iter().max_by_key(|(_, c)| *c).map(|(h, _)| h).unwrap_or_else(|| "UNKNOWN".into()), "Computer field".to_string())
    };
    if !remap.is_empty() {
        tx.send(Msg::Remap { file_id: job.id, rows: remap })?;
    }
    let (done, total) = {
        let mut g = p.lock();
        g.bytes_done += job.size.saturating_sub(credited);
        (g.bytes_done, g.bytes_total)
    };
    step_update(p, "parse", done as f64 / total.max(1) as f64, None);
    tx.send(Msg::FileDone { id: job.id, records: n, errors: errs, first, last, host, host_source, channel, folder_ip: job.folder_ip.clone() })?;
    Ok(())
}

struct EntAgg {
    id: i64,
    label: String,
    host: Option<String>,
    first: i64,
    last: i64,
    count: i64,
}

fn db_writer(case: &Arc<Case>, rx: crossbeam_channel::Receiver<Msg>, p: &ProgressHandle) -> Result<()> {
    // Own connection so API reads are never blocked by ingest writes.
    let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
    let mut ents: HashMap<(String, String), EntAgg> = HashMap::new();
    {
        let mut st = conn.prepare("SELECT id, kind, key, label, host, first_ts, last_ts, count FROM entities")?;
        let rows = st.query_map([], |r| {
            Ok(((r.get::<_, String>(1)?, r.get::<_, String>(2)?), EntAgg { id: r.get(0)?, label: r.get(3)?, host: r.get(4)?, first: r.get::<_, Option<i64>>(5)?.unwrap_or(i64::MAX), last: r.get::<_, Option<i64>>(6)?.unwrap_or(i64::MIN), count: r.get(7)? }))
        })?;
        for r in rows {
            let (k, v) = r?;
            ents.insert(k, v);
        }
    }
    let mut next_id: i64 = conn.query_row("SELECT COALESCE(MAX(id),0)+1 FROM entities", [], |r| r.get(0))?;
    let mut ent_id = |ents: &mut HashMap<(String, String), EntAgg>, e: &EntRef, ts: i64, host: &str| -> i64 {
        let k = (e.kind.to_string(), e.key.clone());
        let a = ents.entry(k).or_insert_with(|| {
            let id = next_id;
            next_id += 1;
            EntAgg { id, label: e.label.clone(), host: if e.kind == "host" { None } else { Some(host.to_string()) }, first: ts, last: ts, count: 0 }
        });
        a.first = a.first.min(ts);
        a.last = a.last.max(ts);
        a.count += 1;
        if e.kind == "host" && a.label.len() < e.label.len() {
            a.label = e.label.clone(); // prefer the FQDN
        }
        a.id
    };
    for msg in rx {
        match msg {
            Msg::Batch(items) => {
                let tx = conn.unchecked_transaction()?;
                {
                    let mut ins_edge = tx.prepare_cached("INSERT INTO edges(kind, src, dst, ts, uid, host, event_id, channel, user, ip, logon_type, label) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)")?;
                    let mut ins_ke = tx.prepare_cached("INSERT OR REPLACE INTO key_events(uid, ts, host, event_id, channel, kind, user, ip, workstation, logon_type, logon_id, target_server, process_guid, image, cmdline, service, extra, record_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)")?;
                    let mut ins_proc = tx.prepare_cached("INSERT OR IGNORE INTO processes(pkey, uid, host, guid, pid, parent_key, parent_guid, ppid, image, cmdline, parent_image, user, logon_id, integrity, hashes, ts, source) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)")?;
                    let mut ins_net = tx.prepare_cached("INSERT INTO net_conns(uid, host, process_guid, image, src_ip, src_port, dst_ip, dst_port, dst_host, protocol, initiated, ts) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)")?;
                    let mut ins_hip = tx.prepare_cached("INSERT OR IGNORE INTO host_ips(host, ip, evidence_uid, source) VALUES (?1,?2,?3,?4)")?;
                    let mut ins_tc = tx.prepare_cached("INSERT OR IGNORE INTO time_changes(uid, host, ts, old_time, new_time, source) VALUES (?1,?2,?3,?4,?5,?6)")?;
                    for (e, x) in &items {
                        for en in &x.entities {
                            ent_id(&mut ents, en, e.ts, &e.host);
                        }
                        for ed in &x.edges {
                            let s = ent_id(&mut ents, &ed.src, e.ts, &e.host);
                            let d = ent_id(&mut ents, &ed.dst, e.ts, &e.host);
                            ins_edge.execute(params![ed.kind, s, d, e.ts, e.uid, e.host, e.event_id, e.channel, ed.user, ed.ip, ed.logon_type, ed.label])?;
                        }
                        if let Some(k) = &x.key_event {
                            ins_ke.execute(params![e.uid, e.ts, e.host, e.event_id, e.channel, k.kind, k.user, k.ip, k.workstation, k.logon_type, k.logon_id, k.target_server, k.process_guid, k.image, k.cmdline, k.service, k.extra, e.record_id as i64])?;
                        }
                        if let Some(pr) = &x.process {
                            ins_proc.execute(params![pr.pkey, e.uid, e.host, pr.guid, pr.pid, pr.parent_key, pr.parent_guid, pr.ppid, pr.image, pr.cmdline, pr.parent_image, pr.user, pr.logon_id, pr.integrity, pr.hashes, e.ts, pr.source])?;
                        }
                        if let Some(n) = &x.netconn {
                            ins_net.execute(params![e.uid, e.host, n.process_guid, n.image, n.src_ip, n.src_port, n.dst_ip, n.dst_port, n.dst_host, n.protocol, n.initiated, e.ts])?;
                        }
                        for (h, ip, src) in &x.host_ips {
                            ins_hip.execute(params![h, ip, e.uid, src])?;
                        }
                        if let Some((o, n, src)) = &x.time_change {
                            ins_tc.execute(params![e.uid, e.host, e.ts, o, n, src])?;
                        }
                    }
                }
                tx.commit()?;
            }
            Msg::Remap { file_id, rows } => {
                let tx = conn.unchecked_transaction()?;
                {
                    let mut ins = tx.prepare_cached("INSERT INTO erid_map(file_id, erid, ts, uid) VALUES (?1,?2,?3,?4)")?;
                    for (erid, ts, uid) in rows {
                        ins.execute(params![file_id, erid, ts, uid])?;
                    }
                }
                tx.commit()?;
            }
            Msg::FileDone { id, records, errors, first, last, host, host_source, channel, folder_ip } => {
                conn.execute(
                    "UPDATE files SET records=?2, parse_errors=?3, first_ts=?4, last_ts=?5, host=?6, host_source=?7, channel=?8 WHERE id=?1",
                    params![id, records as i64, errors as i64, first, last, host, host_source, channel],
                )?;
                if let Some(ip) = folder_ip {
                    if records > 0 && host != "UNKNOWN" {
                        conn.execute("INSERT OR IGNORE INTO host_ips(host, ip, evidence_uid, source) VALUES (?1, ?2, NULL, 'evidence folder name')", params![host, ip])?;
                    }
                }
            }
        }
    }
    plog(p, format!("Writing {} entities", ents.len()));
    let tx = conn.unchecked_transaction()?;
    {
        let mut up = tx.prepare("INSERT INTO entities(id, kind, key, label, host, first_ts, last_ts, count) VALUES (?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(kind,key) DO UPDATE SET label=excluded.label, first_ts=excluded.first_ts, last_ts=excluded.last_ts, count=excluded.count")?;
        for ((kind, key), a) in &ents {
            up.execute(params![a.id, kind, key, a.label, a.host, a.first, a.last, a.count])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn load_alerts(case: &Arc<Case>, outs: &[PathBuf], p: &ProgressHandle) -> Result<()> {
    let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
    let mut file_ids: HashMap<String, (i64, String)> = HashMap::new();
    {
        let mut st = conn.prepare("SELECT norm_path, id, COALESCE(host,'') FROM files")?;
        for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)?, r.get::<_, String>(2)?))))? {
            let (k, v) = r?;
            file_ids.insert(k, v);
        }
    }
    let host_from_folder = case.manifest.read().host_from == "folder";
    let run_ids: HashMap<String, i64> = {
        let mut st = conn.prepare("SELECT output_path, id FROM hayabusa_runs")?;
        let m = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?.collect::<Result<_, _>>()?;
        m
    };
    let rule_src: HashMap<String, (String, String)> = {
        let mut st = conn.prepare("SELECT rule_id, kind, name FROM rule_sources")?;
        let m = st.query_map([], |r| Ok((r.get::<_, String>(0)?.to_ascii_lowercase(), (r.get::<_, String>(1)?, r.get::<_, String>(2)?))))?.collect::<Result<_, _>>()?;
        m
    };
    let total_bytes: u64 = outs.iter().map(|o| std::fs::metadata(o).map(|m| m.len()).unwrap_or(0)).sum::<u64>().max(1);
    let mut read_bytes = 0u64;
    step_update(p, "alerts", 0.0, Some(format!("{} of Hayabusa output", human_bytes(total_bytes))));
    let writer = case.index.writer()?;
    let mut total = 0u64;
    let mut unmapped = 0u64;
    // Cases from older builds keep each line in alerts.raw_line too; new cases only point into the file.
    // and keep the event fields in the alerts row; new cases keep them in alert_fields.
    let keep_raw_line = crate::store::has_column(&conn, "alerts", "raw_line")?;
    let fields_in_alerts = crate::store::has_column(&conn, "alerts", "all_fields")?;
    let mut extra_cols = String::new();
    if fields_in_alerts {
        extra_cols.push_str(", all_fields");
    }
    if keep_raw_line {
        extra_cols.push_str(", raw_line");
    }
    let n_params = 33 + fields_in_alerts as usize + keep_raw_line as usize;
    let insert_sql = format!(
        "INSERT INTO alerts(uid, file_id, record_id, ts, host, computer, channel, provider, event_id, rule_id, rule_title, level, level_num, rule_file, rule_status, rule_author, rule_created, rule_modified, mitre_tactics, mitre_tags, other_tags, details, evtx_file, is_correlation, process_guid, users, ips, run_id, raw_off, raw_len, raw_sha256, source, source_name{extra_cols}) VALUES ({})",
        (1..=n_params).map(|i| format!("?{i}")).collect::<Vec<_>>().join(","),
    );
    for out in outs {
        let run_id = run_ids.get(&out.to_string_lossy().into_owned()).copied();
        let mut f = std::io::BufReader::new(std::fs::File::open(out)?);
        let tx = conn.unchecked_transaction()?;
        {
            let mut ins = tx.prepare_cached(&insert_sql)?;
            let mut ins_fields = tx.prepare_cached("INSERT INTO alert_fields(id, all_fields) VALUES (?1, ?2)")?;
            let mut buf: Vec<u8> = Vec::with_capacity(4096);
            let mut offset: u64 = 0;
            loop {
                buf.clear();
                let n = std::io::BufRead::read_until(&mut f, b'\n', &mut buf)?;
                if n == 0 {
                    break;
                }
                // exact byte position of this line in Hayabusa's output (without its line ending)
                let line_off = offset;
                offset += n as u64;
                read_bytes += n as u64;
                let mut end = buf.len();
                while end > 0 && (buf[end - 1] == b'\n' || buf[end - 1] == b'\r') {
                    end -= 1;
                }
                let line = std::str::from_utf8(&buf[..end]).with_context(|| format!("Hayabusa output line {} is not UTF-8", total + 1))?;
                if line.trim().is_empty() {
                    continue;
                }
                let a = hayabusa::parse_row(line).with_context(|| format!("parse Hayabusa output line {}", total + 1))?;
                let fid = file_ids.get(&util::norm_path(Path::new(&a.evtx_file))).cloned();
                if fid.is_none() && !a.evtx_file.is_empty() {
                    unmapped += 1;
                }
                let host = match (&fid, host_from_folder) {
                    (Some((_, h)), true) if !h.is_empty() => h.clone(),
                    _ => util::host_key(&a.computer),
                };
                let uid = match (&fid, a.record_id) {
                    (Some((id, _)), Some(r)) => Some(resolve_uid(&tx, *id, r, a.ts)?),
                    _ => None,
                };
                let users = alert_users(&a.all_fields);
                let ips = alert_ips(&a.all_fields);
                let (src_kind, src_name) = match rule_src.get(&a.rule_id.to_ascii_lowercase()) {
                    Some((k, n)) => (k.as_str(), Some(n.as_str())),
                    None => ("hayabusa", None),
                };
                let pg = a.all_fields.get("ProcessGuid").and_then(|v| v.as_str()).map(|s| s.trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase());
                let (tactics, tags, other) = (serde_json::to_string(&a.mitre_tactics)?, serde_json::to_string(&a.mitre_tags)?, serde_json::to_string(&a.other_tags)?);
                let (details, all_fields) = (a.details.to_string(), a.all_fields.to_string());
                let (users_j, ips_j) = (serde_json::to_string(&users)?, serde_json::to_string(&ips)?);
                let (rid, lvl) = (a.record_id.map(|r| r as i64), crate::level_num(&a.level));
                let (fid_v, corr, raw_len, hash) = (fid.as_ref().map(|x| x.0), a.is_correlation() as i64, end as i64, hayabusa::raw_hash(line));
                let off = line_off as i64;
                let mut vals: Vec<&dyn rusqlite::ToSql> = vec![
                    &uid, &fid_v, &rid, &a.ts, &host, &a.computer, &a.channel, &a.provider, &a.event_id,
                    &a.rule_id, &a.rule_title, &a.level, &lvl, &a.rule_file, &a.status, &a.rule_author, &a.rule_created, &a.rule_modified,
                    &tactics, &tags, &other, &details, &a.evtx_file, &corr, &pg,
                    &users_j, &ips_j, &run_id, &off, &raw_len, &hash, &src_kind, &src_name,
                ];
                if fields_in_alerts {
                    vals.push(&all_fields);
                }
                if keep_raw_line {
                    vals.push(&line);
                }
                ins.execute(rusqlite::params_from_iter(vals))?;
                if !fields_in_alerts {
                    ins_fields.execute(params![tx.last_insert_rowid(), all_fields])?;
                }
                let aid = tx.last_insert_rowid();
                writer.add_document(case.index.alert_doc(aid, uid, &a, &host, fid.as_ref().map(|x| x.0), &users, &ips))?;
                total += 1;
                if total % 5000 == 0 {
                    p.lock().alerts = total;
                    step_update(p, "alerts", 0.45 * read_bytes as f64 / total_bytes as f64, Some(format!("{total} detections loaded")));
                }
            }
        }
        tx.commit()?;
    }
    // committing the search index takes longer than reading: advance on time while it runs
    let commit_expected = (total_bytes as f64 / 1e9 * 62.0).max(2.0);
    let ticking = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let tick = {
        let (p2, run) = (p.clone(), ticking.clone());
        std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            while run.load(Ordering::Relaxed) {
                let f = (t0.elapsed().as_secs_f64() / commit_expected).min(0.97);
                step_update(&p2, "alerts", 0.45 + 0.55 * f, Some("writing the detection search index".into()));
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        })
    };
    let mut writer = writer;
    let cr = writer.commit();
    ticking.store(false, Ordering::Relaxed);
    let _ = tick.join();
    cr?;
    p.lock().alerts = total;
    plog(p, format!("Loaded {total} Hayabusa detections ({unmapped} could not be mapped to an input file)"));
    Ok(())
}

/// Event uid for a Hayabusa row (file, EventRecordID, timestamp). Normally the record header number equals
/// EventRecordID; where it does not, erid_map holds the mapping and the timestamp picks the record.
pub fn resolve_uid(c: &rusqlite::Connection, file_id: i64, erid: u64, ts: i64) -> Result<i64> {
    let mut st = c.prepare_cached("SELECT ts, uid FROM erid_map WHERE file_id = ?1 AND erid = ?2")?;
    let cands: Vec<(i64, i64)> = st.query_map(params![file_id, erid as i64], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    if let Some((_, uid)) = cands.iter().find(|(t, _)| *t == ts) {
        return Ok(*uid);
    }
    Ok(util::make_uid(file_id, erid))
}

pub fn alert_users_pub(af: &serde_json::Value) -> Vec<String> {
    alert_users(af)
}
pub fn alert_ips_pub(af: &serde_json::Value) -> Vec<String> {
    alert_ips(af)
}

fn alert_users(af: &serde_json::Value) -> Vec<String> {
    let mut v = Vec::new();
    for (uk, dk) in [("TargetUserName", "TargetDomainName"), ("SubjectUserName", "SubjectDomainName"), ("User", ""), ("AccountName", "")] {
        if let Some(u) = af.get(uk).and_then(|x| x.as_str()) {
            if !util::is_empty_value(u) && !extract::is_system_account(u) && !u.trim().ends_with('$') {
                let d = if dk.is_empty() { "" } else { af.get(dk).and_then(|x| x.as_str()).unwrap_or("") };
                v.push(extract::user_ent(d, u).label);
            }
        }
    }
    v.sort();
    v.dedup();
    v
}
fn alert_ips(af: &serde_json::Value) -> Vec<String> {
    let mut v = Vec::new();
    for k in ["IpAddress", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "ClientAddress", "Address", "Param3"] {
        if let Some(ip) = af.get(k).and_then(|x| x.as_str()) {
            if util::is_useful_ip(ip) {
                v.push(util::clean_ip(ip));
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::check_inputs;

    #[test]
    fn evidence_folder_must_not_contain_the_case() {
        let base = std::env::temp_dir().join(format!("soc-check-inputs-{}", std::process::id()));
        let evidence = base.join("all evtx");
        let inside = evidence.join("new.case");
        let outside = base.join("Example.case");
        let live = outside.join("evidence").join("live");
        for d in [&inside, &live] {
            std::fs::create_dir_all(d).unwrap();
        }
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        // the case inside the evidence folder is refused, also when the path is typed with / and a trailing slash
        assert!(check_inputs(&inside, &[s(&evidence)]).is_err());
        assert!(check_inputs(&inside, &[s(&evidence).replace('\\', "/") + "/"]).is_err());
        // a case next to the evidence is fine, and so are inputs inside the case (live collection)
        assert!(check_inputs(&outside, &[s(&evidence)]).is_ok());
        assert!(check_inputs(&outside, &[s(&live)]).is_ok());
        // a sibling whose name only starts the same is not "inside"
        let similar = base.join("all evtx 2").join("x.case");
        std::fs::create_dir_all(&similar).unwrap();
        assert!(check_inputs(&similar, &[s(&evidence)]).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}
