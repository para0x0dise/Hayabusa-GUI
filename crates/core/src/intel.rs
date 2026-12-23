//! Optional threat intelligence for the public IP addresses of a case: VirusTotal (API v3) and/or AbuseIPDB
//! (API v2), with the analyst's own API keys. Nothing is sent anywhere unless the analyst starts a lookup;
//! only public addresses are sent (private, loopback, link-local, documentation ranges never), one address
//! per request, at the rate the analyst's plan allows.
//!
//! Verdicts are this tool's reading of the services' answers, labelled as such:
//! * malicious: VirusTotal >= 3 engines say malicious, or AbuseIPDB confidence >= 75 %, or the address is
//!   in a country on the analyst's high-risk list (default NL, RU, UA, CN, SG, TH, VN, IR - editable);
//! * suspicious: VirusTotal 1-2 malicious or >= 2 suspicious, or AbuseIPDB confidence 25-74 %;
//! * clean: checked and none of the above; unknown: not checked (yet).
//!
//! When a case has lookup results, two built-in baseline rules use them (see `first_seen`):
//! BA-015 first connection of an address / country to a device within N days, BA-016 the same for the case.

use crate::store::query_json;
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const DEFAULT_RISKY: &[&str] = &["NL", "RU", "UA", "CN", "SG", "TH", "VN", "IR"];
const DAY: i64 = 86_400_000_000;

/// Settings kept in the analyst's profile (never in a case or an export). Keys are encrypted
/// (Windows: DPAPI for the current account; Linux: a key file of the server's account) and stored as hex.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct IntelSettings {
    pub vt_key: String,
    pub abuse_key: String,
    /// requests per minute (VirusTotal public API: 4)
    pub vt_rpm: u32,
    /// requests per minute (AbuseIPDB free plan: 1,000 checks a day; 30/min keeps a scan short)
    pub abuse_rpm: u32,
    pub risky_countries: Vec<String>,
    /// "first time" window of BA-015 / BA-016, in days
    pub first_seen_days: u32,
    pub first_seen_enabled: bool,
}
impl Default for IntelSettings {
    fn default() -> Self {
        Self { vt_key: String::new(), abuse_key: String::new(), vt_rpm: 4, abuse_rpm: 30, risky_countries: DEFAULT_RISKY.iter().map(|s| s.to_string()).collect(), first_seen_days: 1, first_seen_enabled: true }
    }
}

fn settings_path(dir: &Path) -> PathBuf {
    dir.join("threat-intel.json")
}
pub fn load_settings(dir: &Path) -> IntelSettings {
    std::fs::read(settings_path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}
pub fn save_settings(dir: &Path, s: &IntelSettings) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(settings_path(dir), serde_json::to_vec_pretty(s)?)?;
    Ok(())
}
fn seal(key: &str) -> Result<String> {
    Ok(hex::encode(crate::winnet::protect(key.trim().as_bytes())?))
}
fn open_key(sealed: &str) -> Option<String> {
    if sealed.is_empty() {
        return None;
    }
    let b = hex::decode(sealed).ok()?;
    String::from_utf8(crate::winnet::unprotect(&b).ok()?).ok().filter(|k| !k.is_empty())
}

/// What the Threat intel page shows about the settings (never the keys themselves).
pub fn settings_view(dir: &Path) -> Value {
    let s = load_settings(dir);
    let tail = |k: &str| open_key(k).map(|k| format!("…{}", &k[k.len().saturating_sub(4)..]));
    json!({
        "has_vt": !s.vt_key.is_empty(), "vt_hint": tail(&s.vt_key),
        "has_abuse": !s.abuse_key.is_empty(), "abuse_hint": tail(&s.abuse_key),
        "vt_rpm": s.vt_rpm, "abuse_rpm": s.abuse_rpm, "risky_countries": s.risky_countries,
        "first_seen_days": s.first_seen_days, "first_seen_enabled": s.first_seen_enabled,
        "storage": crate::winnet::KEY_STORAGE,
    })
}

/// Update the settings from the page. A key is replaced only when a new one is given; `clear_vt` /
/// `clear_abuse` remove one.
pub fn update_settings(dir: &Path, p: &Value) -> Result<Value> {
    let mut s = load_settings(dir);
    if let Some(k) = p.get("vt_key").and_then(Value::as_str).filter(|k| !k.trim().is_empty()) {
        s.vt_key = seal(k)?;
    }
    if let Some(k) = p.get("abuse_key").and_then(Value::as_str).filter(|k| !k.trim().is_empty()) {
        s.abuse_key = seal(k)?;
    }
    if p.get("clear_vt").and_then(Value::as_bool) == Some(true) {
        s.vt_key.clear();
    }
    if p.get("clear_abuse").and_then(Value::as_bool) == Some(true) {
        s.abuse_key.clear();
    }
    if let Some(v) = p.get("vt_rpm").and_then(Value::as_u64) {
        s.vt_rpm = (v as u32).clamp(1, 1000);
    }
    if let Some(v) = p.get("abuse_rpm").and_then(Value::as_u64) {
        s.abuse_rpm = (v as u32).clamp(1, 1000);
    }
    if let Some(a) = p.get("risky_countries").and_then(Value::as_array) {
        let mut v: Vec<String> = a.iter().filter_map(Value::as_str).map(|c| c.trim().to_ascii_uppercase()).filter(|c| c.len() == 2 && c.chars().all(|x| x.is_ascii_alphabetic())).collect();
        v.sort();
        v.dedup();
        s.risky_countries = v;
    }
    if let Some(v) = p.get("first_seen_days").and_then(Value::as_u64) {
        s.first_seen_days = (v as u32).clamp(1, 365);
    }
    if let Some(v) = p.get("first_seen_enabled").and_then(Value::as_bool) {
        s.first_seen_enabled = v;
    }
    save_settings(dir, &s)?;
    Ok(settings_view(dir))
}

// ---------------------------------------------------------------- addresses

/// Whether an address is routable on the internet (and so worth a lookup). Private, loopback, link-local,
/// CGNAT, multicast, reserved, documentation (TEST-NET) and unique-local addresses are not.
pub fn is_public(ip: &str) -> bool {
    let Ok(a) = ip.trim().trim_start_matches("::ffff:").parse::<IpAddr>() else { return false };
    match a {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_unspecified()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 198 && (18..20).contains(&o[1]))
                || (!testnet_allowed() && is_documentation_v4(&o)))
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xfe00) == 0xfc00 || (s[0] == 0x2001 && s[1] == 0x0db8) || (s[0] & 0xe000) != 0x2000)
        }
    }
}
fn is_documentation_v4(o: &[u8; 4]) -> bool {
    (o[0] == 192 && o[1] == 0 && o[2] == 2) || (o[0] == 198 && o[1] == 51 && o[2] == 100) || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}
/// Test and demo cases use documentation addresses (RFC 5737) as stand-ins for internet addresses; the GUI
/// test sets SOC_TI_ALLOW_TESTNET=1 together with a local mock of the two services.
fn testnet_allowed() -> bool {
    std::env::var("SOC_TI_ALLOW_TESTNET").map(|v| v == "1").unwrap_or(false)
}

/// Every IP address of the case with how it was seen: connections in / out, successful logons from it,
/// case hosts it touched, first / last time. Addresses that belong to a case host are resolved to that host
/// when the connections are built, so they are not here.
pub fn collect(c: &Connection) -> Result<Vec<Value>> {
    let mut m: BTreeMap<String, Value> = BTreeMap::new();
    let mut st = c.prepare(
        "SELECT ip, SUM(n_in), SUM(n_out), SUM(ok_in), COUNT(DISTINCT host), MIN(ts), MAX(ts), GROUP_CONCAT(DISTINCT host) FROM (
           SELECT src AS ip, dst AS host, 1 AS n_in, 0 AS n_out, CASE WHEN outcome='ok' THEN 1 ELSE 0 END AS ok_in, ts FROM conns WHERE src_kind='ip' AND dst_kind='host'
           UNION ALL
           SELECT dst, src, 0, 1, 0, ts FROM conns WHERE dst_kind='ip' AND src_kind='host'
         ) GROUP BY ip",
    )?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?, r.get::<_, Option<String>>(7)?))
    })?;
    for r in rows {
        let (ip, n_in, n_out, ok_in, hosts, first, last, host_list) = r?;
        m.insert(ip.clone(), json!({"ip": ip, "in": n_in, "out": n_out, "ok_in": ok_in, "hosts": hosts, "host_list": host_list, "first_ts": first, "last_ts": last, "mentions": 0}));
    }
    // addresses mentioned in events without a connection record (DNS answers, firewall logs, ...)
    let mut st = c.prepare("SELECT key, count, first_ts, last_ts FROM entities WHERE kind='ip'")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<i64>>(3)?)))?;
    for r in rows {
        let (ip, n, first, last) = r?;
        let e = m.entry(ip.clone()).or_insert_with(|| json!({"ip": ip, "in": 0, "out": 0, "ok_in": 0, "hosts": 0, "host_list": null, "first_ts": first, "last_ts": last, "mentions": 0}));
        e["mentions"] = json!(n.unwrap_or(0));
    }
    let mut v: Vec<Value> = m.into_values().map(|mut x| {
        let ip = x["ip"].as_str().unwrap_or("").to_string();
        x["public"] = json!(is_public(&ip));
        x
    }).collect();
    // most relevant first: logons from it, then inbound, then everything else
    v.sort_by_key(|x| std::cmp::Reverse((x["ok_in"].as_i64().unwrap_or(0), x["in"].as_i64().unwrap_or(0), x["hosts"].as_i64().unwrap_or(0), x["out"].as_i64().unwrap_or(0) + x["mentions"].as_i64().unwrap_or(0))));
    Ok(v)
}

// ---------------------------------------------------------------- results

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ti_ip (
  ip TEXT PRIMARY KEY, country TEXT, verdict TEXT, reason TEXT, risky_country INTEGER DEFAULT 0,
  vt_malicious INTEGER, vt_suspicious INTEGER, vt_harmless INTEGER, vt_undetected INTEGER, vt_reputation INTEGER,
  vt_owner TEXT, vt_asn INTEGER, vt_network TEXT, vt_checked TEXT, vt_error TEXT,
  abuse_score INTEGER, abuse_reports INTEGER, abuse_isp TEXT, abuse_usage TEXT, abuse_domain TEXT, abuse_tor INTEGER,
  abuse_last_reported TEXT, abuse_checked TEXT, abuse_error TEXT
);
";

/// This tool's verdict for one address from the stored answers and the high-risk country list.
fn verdict(row: &HashMap<String, Value>, risky: &HashSet<String>) -> (String, String, bool) {
    let n = |k: &str| row.get(k).and_then(Value::as_i64);
    let s = |k: &str| row.get(k).and_then(Value::as_str).map(String::from);
    let country = s("country").unwrap_or_default();
    let risky_c = !country.is_empty() && risky.contains(&country.to_ascii_uppercase());
    let mut reasons = Vec::new();
    let mut level = 0; // 0 unknown, 1 clean, 2 suspicious, 3 malicious
    if s("vt_checked").is_some() && s("vt_error").is_none() {
        let m = n("vt_malicious").unwrap_or(0);
        let su = n("vt_suspicious").unwrap_or(0);
        level = level.max(1);
        if m >= 3 {
            level = 3;
        } else if m >= 1 || su >= 2 {
            level = level.max(2);
        }
        if m + su > 0 {
            reasons.push(format!("VirusTotal: {m} engine(s) malicious, {su} suspicious"));
        }
    }
    if s("abuse_checked").is_some() && s("abuse_error").is_none() {
        let sc = n("abuse_score").unwrap_or(0);
        level = level.max(1);
        if sc >= 75 {
            level = 3;
        } else if sc >= 25 {
            level = level.max(2);
        }
        if sc > 0 {
            reasons.push(format!("AbuseIPDB: {sc}% abuse confidence, {} report(s)", n("abuse_reports").unwrap_or(0)));
        }
    }
    if risky_c {
        level = 3;
        reasons.push(format!("country {country} is on the high-risk list"));
    }
    let v = ["unknown", "clean", "suspicious", "malicious"][level as usize];
    (v.to_string(), reasons.join("; "), risky_c)
}

/// Recompute every verdict (after a lookup or when the high-risk list changes; no request is sent).
pub fn recompute(c: &Connection, risky: &HashSet<String>) -> Result<usize> {
    let rows = query_json(c, "SELECT * FROM ti_ip", &[])?;
    let tx = c.unchecked_transaction()?;
    let mut n = 0;
    {
        let mut up = tx.prepare("UPDATE ti_ip SET verdict = ?2, reason = ?3, risky_country = ?4 WHERE ip = ?1")?;
        for r in rows {
            let m: HashMap<String, Value> = r.as_object().map(|o| o.clone().into_iter().collect()).unwrap_or_default();
            let (v, why, rc) = verdict(&m, risky);
            up.execute(params![m.get("ip").and_then(Value::as_str).unwrap_or(""), v, why, rc as i64])?;
            n += 1;
        }
    }
    tx.commit()?;
    Ok(n)
}

// ---------------------------------------------------------------- providers

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    VirusTotal,
    AbuseIpdb,
}
impl Provider {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "virustotal" | "vt" => Some(Self::VirusTotal),
            "abuseipdb" | "abuse" => Some(Self::AbuseIpdb),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::VirusTotal => "VirusTotal",
            Self::AbuseIpdb => "AbuseIPDB",
        }
    }
    fn base(self) -> String {
        // SOC_TI_VT_URL / SOC_TI_ABUSE_URL: a local mock for the GUI test (never set in normal use)
        match self {
            Self::VirusTotal => std::env::var("SOC_TI_VT_URL").unwrap_or_else(|_| "https://www.virustotal.com".into()),
            Self::AbuseIpdb => std::env::var("SOC_TI_ABUSE_URL").unwrap_or_else(|_| "https://api.abuseipdb.com".into()),
        }
    }
}

/// Outcome of one lookup.
pub enum Lookup {
    Found(Value),
    NotFound,
    /// the key was refused (stop this provider)
    BadKey(String),
    /// rate or daily quota reached; wait this many seconds (None: stop for today)
    Limited(Option<u64>, String),
    Failed(String),
}

pub fn lookup(p: Provider, key: &str, ip: &str) -> Lookup {
    let (url, headers): (String, Vec<(&str, &str)>) = match p {
        Provider::VirusTotal => (format!("{}/api/v3/ip_addresses/{}", p.base(), ip), vec![("x-apikey", key), ("accept", "application/json")]),
        Provider::AbuseIpdb => (format!("{}/api/v2/check?ipAddress={}&maxAgeInDays=90", p.base(), ip), vec![("Key", key), ("Accept", "application/json")]),
    };
    let r = match crate::winnet::get(&url, &headers, 20_000) {
        Ok(r) => r,
        Err(e) => return Lookup::Failed(format!("{e:#}")),
    };
    let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    let msg = body["error"]["message"].as_str().or_else(|| body["errors"][0]["detail"].as_str()).unwrap_or("").to_string();
    match r.status {
        200 => Lookup::Found(body),
        404 => Lookup::NotFound,
        401 | 403 => Lookup::BadKey(if msg.is_empty() { format!("HTTP {}", r.status) } else { msg }),
        429 => Lookup::Limited(r.retry_after.or(Some(60)).filter(|s| *s <= 300), if msg.is_empty() { "rate limit".into() } else { msg }),
        s => Lookup::Failed(format!("HTTP {s}{}", if msg.is_empty() { String::new() } else { format!(": {msg}") })),
    }
}

fn store_result(c: &Connection, p: Provider, ip: &str, r: &Lookup) -> Result<()> {
    let now = crate::util::now_iso();
    c.execute("INSERT OR IGNORE INTO ti_ip(ip) VALUES (?1)", [ip])?;
    match (p, r) {
        (Provider::VirusTotal, Lookup::Found(b)) => {
            let a = &b["data"]["attributes"];
            let st = &a["last_analysis_stats"];
            c.execute(
                "UPDATE ti_ip SET vt_malicious=?2, vt_suspicious=?3, vt_harmless=?4, vt_undetected=?5, vt_reputation=?6, vt_owner=?7, vt_asn=?8, vt_network=?9, vt_checked=?10, vt_error=NULL,
                   country = COALESCE(NULLIF(?11, ''), country) WHERE ip=?1",
                params![ip, st["malicious"].as_i64(), st["suspicious"].as_i64(), st["harmless"].as_i64(), st["undetected"].as_i64(), a["reputation"].as_i64(), a["as_owner"].as_str(), a["asn"].as_i64(), a["network"].as_str(), now, a["country"].as_str().unwrap_or("")],
            )?;
        }
        (Provider::AbuseIpdb, Lookup::Found(b)) => {
            let d = &b["data"];
            c.execute(
                "UPDATE ti_ip SET abuse_score=?2, abuse_reports=?3, abuse_isp=?4, abuse_usage=?5, abuse_domain=?6, abuse_tor=?7, abuse_last_reported=?8, abuse_checked=?9, abuse_error=NULL,
                   country = COALESCE(country, NULLIF(?10, '')) WHERE ip=?1",
                params![ip, d["abuseConfidenceScore"].as_i64(), d["totalReports"].as_i64(), d["isp"].as_str(), d["usageType"].as_str(), d["domain"].as_str(), d["isTor"].as_bool().map(|b| b as i64), d["lastReportedAt"].as_str(), now, d["countryCode"].as_str().unwrap_or("")],
            )?;
        }
        (Provider::VirusTotal, Lookup::NotFound) => {
            c.execute("UPDATE ti_ip SET vt_checked=?2, vt_error='not known to VirusTotal' WHERE ip=?1", params![ip, now])?;
        }
        (Provider::AbuseIpdb, Lookup::NotFound) => {
            c.execute("UPDATE ti_ip SET abuse_checked=?2, abuse_error='not known to AbuseIPDB' WHERE ip=?1", params![ip, now])?;
        }
        (Provider::VirusTotal, Lookup::Failed(e)) => {
            c.execute("UPDATE ti_ip SET vt_error=?2 WHERE ip=?1", params![ip, e])?;
        }
        (Provider::AbuseIpdb, Lookup::Failed(e)) => {
            c.execute("UPDATE ti_ip SET abuse_error=?2 WHERE ip=?1", params![ip, e])?;
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------- the lookup run

#[derive(Clone, Debug, Default, Serialize)]
pub struct ProviderProgress {
    pub provider: String,
    pub total: usize,
    pub done: usize,
    pub found: usize,
    pub errors: usize,
    pub state: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct IntelProgress {
    pub running: bool,
    pub case_dir: String,
    pub providers: Vec<String>,
    pub total: usize,
    pub done: usize,
    pub per: Vec<ProviderProgress>,
    pub message: String,
    pub started: String,
    pub finished: String,
    /// BA-015 / BA-016 findings written after the run
    pub first_seen: Option<Value>,
}

pub type IntelHandle = Arc<Mutex<IntelProgress>>;

/// Start looking up the public addresses of a case in the background. `rescan`: also addresses already
/// checked by that provider. `only`: just these addresses.
pub fn start(handle: IntelHandle, stop: Arc<AtomicBool>, settings_dir: PathBuf, case_dir: PathBuf, providers: Vec<Provider>, rescan: bool, only: Vec<String>) -> Result<()> {
    let s = load_settings(&settings_dir);
    let mut work: Vec<(Provider, String)> = Vec::new();
    for p in &providers {
        let k = match p {
            Provider::VirusTotal => open_key(&s.vt_key),
            Provider::AbuseIpdb => open_key(&s.abuse_key),
        };
        match k {
            Some(k) => work.push((*p, k)),
            None => bail!("no_key: enter the {} API key first", p.name()),
        }
    }
    if work.is_empty() {
        bail!("choose VirusTotal and/or AbuseIPDB");
    }
    {
        let g = handle.lock();
        if g.running {
            bail!("busy: a threat-intelligence lookup is already running");
        }
    }
    let conn = crate::store::open(&case_dir.join("case.sqlite"))?;
    let all = collect(&conn)?;
    let wanted: HashSet<String> = only.into_iter().collect();
    let ips: Vec<String> = all.iter().filter(|x| x["public"].as_bool() == Some(true)).filter_map(|x| x["ip"].as_str().map(String::from)).filter(|ip| wanted.is_empty() || wanted.contains(ip)).collect();
    let mut per = Vec::new();
    let mut jobs = Vec::new();
    for (p, key) in work {
        let col = match p {
            Provider::VirusTotal => "vt_checked",
            Provider::AbuseIpdb => "abuse_checked",
        };
        let done: HashSet<String> = if rescan {
            HashSet::new()
        } else {
            conn.prepare(&format!("SELECT ip FROM ti_ip WHERE {col} IS NOT NULL AND ({} IS NULL OR {} LIKE 'not known%')", col.replace("checked", "error"), col.replace("checked", "error")))?.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?
        };
        let todo: Vec<String> = ips.iter().filter(|ip| !done.contains(*ip)).cloned().collect();
        per.push(ProviderProgress { provider: p.name().into(), total: todo.len(), state: "waiting".into(), ..Default::default() });
        jobs.push((p, key, todo));
    }
    drop(conn);
    {
        let mut g = handle.lock();
        *g = IntelProgress {
            running: true,
            case_dir: case_dir.to_string_lossy().into(),
            providers: jobs.iter().map(|j| j.0.name().to_string()).collect(),
            total: per.iter().map(|p| p.total).sum(),
            per,
            started: crate::util::now_iso(),
            message: format!("{} public address(es) of {} in the case", ips.len(), all.len()),
            ..Default::default()
        };
    }
    stop.store(false, Ordering::SeqCst);
    let risky: HashSet<String> = s.risky_countries.iter().cloned().collect();
    let first_seen_cfg = (s.first_seen_enabled, s.first_seen_days);
    std::thread::Builder::new().name("threat-intel".into()).spawn(move || {
        let mut threads = Vec::new();
        for (i, (p, key, todo)) in jobs.into_iter().enumerate() {
            let handle = handle.clone();
            let stop = stop.clone();
            let case_dir = case_dir.clone();
            let rpm = match p {
                Provider::VirusTotal => s.vt_rpm,
                Provider::AbuseIpdb => s.abuse_rpm,
            }
            .max(1);
            threads.push(std::thread::spawn(move || run_provider(i, p, &key, todo, rpm, &case_dir, &handle, &stop)));
        }
        for t in threads {
            let _ = t.join();
        }
        // verdicts, then the rules that use them
        let mut fs = None;
        if let Ok(c) = crate::store::open(&case_dir.join("case.sqlite")) {
            let _ = recompute(&c, &risky);
            let _ = set_case_rules(&c, first_seen_cfg.0, first_seen_cfg.1, &risky);
            if first_seen_cfg.0 {
                fs = first_seen(&c, first_seen_cfg.1 as i64, &risky).ok();
            }
        }
        let mut g = handle.lock();
        g.running = false;
        g.finished = crate::util::now_iso();
        g.first_seen = fs;
        let stopped = stop.load(Ordering::SeqCst);
        g.message = format!("{} {} of {} lookups done", if stopped { "Stopped:" } else { "Finished:" }, g.done, g.total);
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_provider(i: usize, p: Provider, key: &str, todo: Vec<String>, rpm: u32, case_dir: &Path, handle: &IntelHandle, stop: &AtomicBool) {
    let set = |f: &dyn Fn(&mut ProviderProgress)| {
        let mut g = handle.lock();
        if let Some(x) = g.per.get_mut(i) {
            f(x);
        }
        g.done = g.per.iter().map(|x| x.done).sum();
    };
    let conn = match crate::store::open(&case_dir.join("case.sqlite")) {
        Ok(c) => c,
        Err(e) => {
            set(&|x| { x.state = "failed".into(); x.message = format!("{e:#}"); });
            return;
        }
    };
    set(&|x| x.state = "running".into());
    let gap = std::time::Duration::from_millis((60_000 / rpm as u64).max(50));
    let mut last = std::time::Instant::now() - gap;
    let mut idx = 0;
    let mut retries = 0;
    while idx < todo.len() {
        if stop.load(Ordering::SeqCst) {
            set(&|x| { x.state = "stopped".into(); x.message = "stopped by the analyst".into(); });
            return;
        }
        // keep to the plan's rate (checking for Stop while waiting)
        while last.elapsed() < gap {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100).min(gap.saturating_sub(last.elapsed())).max(std::time::Duration::from_millis(1)));
        }
        if stop.load(Ordering::SeqCst) {
            continue;
        }
        last = std::time::Instant::now();
        let ip = &todo[idx];
        let r = lookup(p, key, ip);
        match &r {
            Lookup::BadKey(m) => {
                let m = m.clone();
                set(&|x| { x.state = "failed".into(); x.message = format!("{} refused the API key: {m}", p.name()); });
                return;
            }
            Lookup::Limited(wait, m) => {
                retries += 1;
                match wait {
                    Some(w) if retries <= 3 => {
                        let m = m.clone();
                        let w = *w;
                        set(&|x| x.message = format!("{}: {m}; waiting {w} s", p.name()));
                        let until = std::time::Instant::now() + std::time::Duration::from_secs(w);
                        while std::time::Instant::now() < until && !stop.load(Ordering::SeqCst) {
                            std::thread::sleep(std::time::Duration::from_millis(200));
                        }
                        continue; // same address again
                    }
                    _ => {
                        let m = m.clone();
                        set(&|x| { x.state = "quota".into(); x.message = format!("{} quota reached ({m}); the rest can be checked later with Continue", p.name()); });
                        return;
                    }
                }
            }
            _ => {}
        }
        retries = 0;
        let _ = store_result(&conn, p, ip, &r);
        let (found, err) = (matches!(r, Lookup::Found(_)), matches!(r, Lookup::Failed(_)));
        set(&|x| {
            x.done += 1;
            if found {
                x.found += 1;
            }
            if err {
                x.errors += 1;
            }
            x.message = format!("checked {ip}");
        });
        idx += 1;
    }
    set(&|x| { x.state = "done".into(); x.message = format!("{} address(es) checked", x.done); });
}

/// The settings the first-seen rules ran with, kept in the case (so an analysis of more evidence later
/// re-runs them the same way, and the alert explains its window).
pub fn set_case_rules(c: &Connection, enabled: bool, days: u32, risky: &HashSet<String>) -> Result<()> {
    let mut r: Vec<&String> = risky.iter().collect();
    r.sort();
    c.execute("INSERT INTO meta(key, value) VALUES ('first_seen', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [json!({"enabled": enabled, "days": days, "risky": r}).to_string()])?;
    Ok(())
}
/// (enabled, days, risky countries) stored in the case, when lookups were done for it.
pub fn case_rules(c: &Connection) -> Option<(bool, i64, HashSet<String>)> {
    let s: String = c.query_row("SELECT value FROM meta WHERE key = 'first_seen'", [], |r| r.get(0)).optional().ok()??;
    let v: Value = serde_json::from_str(&s).ok()?;
    Some((v["enabled"].as_bool().unwrap_or(false), v["days"].as_i64().unwrap_or(1).max(1), v["risky"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()))
}

// ---------------------------------------------------------------- BA-015 / BA-016

struct Hit {
    rule: &'static str,
    level: i64,
    host: String,
    ts: i64,
    entity: String,
    description: String,
    details: Value,
    uid: i64,
}

/// First-seen rules, over the connections of the case and the lookup results:
/// * BA-015 (per device): an internet address, or a country, connects to a device for the first time in
///   `days` days (none from it to that device in the `days` days before);
/// * BA-016 (whole case): the same, for the case as a whole (the first device it reached is named).
///
/// Inbound connections and logons from the address always count; outbound connections count when the
/// address is malicious or in a high-risk country (a device reaching out to it). A device (or the case)
/// needs `days` days of logs before the connection, otherwise there is nothing to compare with and no
/// finding is made. Severity: high for a high-risk country or a malicious address, medium for a new
/// country or a suspicious address, low for a new address otherwise.
pub fn first_seen(c: &Connection, days: i64, risky: &HashSet<String>) -> Result<Value> {
    let days = days.max(1);
    let win = days * DAY;
    c.execute("DELETE FROM anomalies WHERE rule_id IN ('BA-015','BA-016')", [])?;
    // lookup results per address
    let mut ti: HashMap<String, (String, String)> = HashMap::new(); // ip -> (country, verdict)
    for r in c.prepare("SELECT ip, COALESCE(country,''), COALESCE(verdict,'unknown') FROM ti_ip")?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))? {
        let (ip, cc, v) = r?;
        ti.insert(ip, (cc.to_ascii_uppercase(), v));
    }
    // first log of each device and of the case (placeholder 1601/1970 times ignored)
    let mut first_log: HashMap<String, i64> = HashMap::new();
    for r in c.prepare("SELECT host, MIN(first_ts) FROM files WHERE host IS NOT NULL AND first_ts > 315532800000000 GROUP BY host")?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)))? {
        let (h, t) = r?;
        if let Some(t) = t {
            first_log.insert(h.to_ascii_uppercase(), t);
        }
    }
    let case_first = first_log.values().min().copied();
    // public connections, both directions, in time order
    struct Conn {
        ts: i64,
        ip: String,
        host: String,
        inbound: bool,
        proto: String,
        outcome: String,
        user: Option<String>,
        uid: i64,
    }
    let mut conns: Vec<Conn> = Vec::new();
    let mut st = c.prepare(
        "SELECT ts, src, dst, 1, proto, outcome, user, COALESCE(uid,0) FROM conns WHERE src_kind='ip' AND dst_kind='host'
         UNION ALL
         SELECT ts, dst, src, 0, proto, outcome, user, COALESCE(uid,0) FROM conns WHERE dst_kind='ip' AND src_kind='host'
         ORDER BY 1",
    )?;
    let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, Option<String>>(6)?, r.get::<_, i64>(7)?)))?;
    for r in rows {
        let (ts, ip, host, inbound, proto, outcome, user, uid) = r?;
        if ts < 315_532_800_000_000 || !is_public(&ip) {
            continue;
        }
        conns.push(Conn { ts, ip, host: host.to_ascii_uppercase(), inbound: inbound == 1, proto, outcome, user, uid });
    }
    let flagged = |ip: &str| -> bool {
        ti.get(ip).map(|(cc, v)| v == "malicious" || (!cc.is_empty() && risky.contains(cc))).unwrap_or(false)
    };
    let mut hits: Vec<Hit> = Vec::new();
    // last time seen: per (device, ip), per (device, country), per ip, per country
    let mut dev_ip: HashMap<(String, String), i64> = HashMap::new();
    let mut dev_cc: HashMap<(String, String), i64> = HashMap::new();
    let mut case_ip: HashMap<String, i64> = HashMap::new();
    let mut case_cc: HashMap<String, i64> = HashMap::new();
    let fmt_gap = |prev: Option<i64>, ts: i64| match prev {
        None => format!("never before in the logs (at least {days} day(s) of logs before it)"),
        Some(p) => format!("last seen {} before", crate::util::human_duration(ts - p)),
    };
    for x in &conns {
        if !x.inbound && !flagged(&x.ip) {
            continue;
        }
        let (cc, verdict) = ti.get(&x.ip).cloned().unwrap_or_default();
        let risky_c = !cc.is_empty() && risky.contains(&cc);
        let dir = if x.inbound { format!("from {} to {}", x.ip, x.host) } else { format!("from {} to {}", x.host, x.ip) };
        let what = format!("{} {}{}", x.proto, if x.outcome == "ok" { "succeeded" } else if x.outcome == "fail" { "failed" } else { "seen" }, x.user.as_ref().map(|u| format!(" (account {u})")).unwrap_or_default());
        let cc_txt = if cc.is_empty() { "country unknown".to_string() } else if risky_c { format!("{cc}, on the high-risk list") } else { cc.clone() };
        let level_for = |new_country: bool| -> i64 {
            if risky_c || verdict == "malicious" {
                4
            } else if new_country || verdict == "suspicious" {
                3
            } else {
                2
            }
        };
        // ---- per device
        if let Some(fl) = first_log.get(&x.host) {
            if x.ts >= fl + win {
                let pi = dev_ip.get(&(x.host.clone(), x.ip.clone())).copied();
                let new_ip = pi.map(|p| x.ts - p > win).unwrap_or(true);
                let pc = if cc.is_empty() { None } else { dev_cc.get(&(x.host.clone(), cc.clone())).copied() };
                let new_cc = !cc.is_empty() && pc.map(|p| x.ts - p > win).unwrap_or(true);
                if new_ip || new_cc {
                    let mut parts = Vec::new();
                    if new_cc {
                        parts.push(format!("country {cc_txt}: {}", fmt_gap(pc, x.ts)));
                    }
                    if new_ip {
                        parts.push(format!("address {}: {}", x.ip, fmt_gap(pi, x.ts)));
                    }
                    hits.push(Hit {
                        rule: "BA-015",
                        level: level_for(new_cc),
                        host: x.host.clone(),
                        ts: x.ts,
                        entity: format!("{} ({})", x.ip, if cc.is_empty() { "?" } else { &cc }),
                        description: format!("First connection in {days} day(s) {dir} ({what}). New for this device: {}. Threat intel: {verdict}.", parts.join("; ")),
                        details: json!({"ip": x.ip, "country": cc, "high_risk_country": risky_c, "verdict": verdict, "direction": if x.inbound {"inbound"} else {"outbound"}, "protocol": x.proto, "outcome": x.outcome, "user": x.user, "window_days": days, "new_address": new_ip, "new_country": new_cc}),
                        uid: x.uid,
                    });
                }
            }
        }
        // ---- whole case
        if let Some(cf) = case_first {
            if x.ts >= cf + win {
                let pi = case_ip.get(&x.ip).copied();
                let new_ip = pi.map(|p| x.ts - p > win).unwrap_or(true);
                let pc = if cc.is_empty() { None } else { case_cc.get(&cc).copied() };
                let new_cc = !cc.is_empty() && pc.map(|p| x.ts - p > win).unwrap_or(true);
                if new_ip || new_cc {
                    let mut parts = Vec::new();
                    if new_cc {
                        parts.push(format!("country {cc_txt}: {}", fmt_gap(pc, x.ts)));
                    }
                    if new_ip {
                        parts.push(format!("address {}: {}", x.ip, fmt_gap(pi, x.ts)));
                    }
                    hits.push(Hit {
                        rule: "BA-016",
                        level: level_for(new_cc),
                        host: x.host.clone(),
                        ts: x.ts,
                        entity: format!("{} ({})", x.ip, if cc.is_empty() { "?" } else { &cc }),
                        description: format!("First time in {days} day(s) that the case saw {}: {dir} ({what}). New for the whole case: {}. Threat intel: {verdict}.", if new_cc { format!("country {cc}") } else { format!("address {}", x.ip) }, parts.join("; ")),
                        details: json!({"ip": x.ip, "country": cc, "high_risk_country": risky_c, "verdict": verdict, "direction": if x.inbound {"inbound"} else {"outbound"}, "protocol": x.proto, "outcome": x.outcome, "user": x.user, "window_days": days, "new_address": new_ip, "new_country": new_cc, "first_device": x.host}),
                        uid: x.uid,
                    });
                }
            }
        }
        dev_ip.insert((x.host.clone(), x.ip.clone()), x.ts);
        case_ip.insert(x.ip.clone(), x.ts);
        if !cc.is_empty() {
            dev_cc.insert((x.host.clone(), cc.clone()), x.ts);
            case_cc.insert(cc.clone(), x.ts);
        }
    }
    let tx = c.unchecked_transaction()?;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    {
        let mut ins = tx.prepare("INSERT INTO anomalies(rule_id, rule_title, category, level_num, host, ts, first_ts, last_ts, entity, observed, baseline, score, description, details, uids) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,0,0,0,?10,?11,?12)")?;
        for h in hits.iter().take(20_000) {
            let info = crate::anomaly::rule(h.rule);
            ins.execute(params![h.rule, info.title, info.category, h.level, h.host, h.ts, h.ts, h.ts, h.entity, h.description, h.details.to_string(), serde_json::to_string(&vec![h.uid])?])?;
            *counts.entry(h.rule).or_default() += 1;
        }
    }
    tx.commit()?;
    Ok(json!({"days": days, "counts": counts, "connections": conns.len()}))
}

/// One address with its lookup results and how it appears in the case.
pub fn get(c: &Connection, ip: &str) -> Result<Value> {
    let stats = collect(c)?.into_iter().find(|x| x["ip"].as_str() == Some(ip)).unwrap_or_else(|| json!({"ip": ip, "public": is_public(ip)}));
    let ti = query_json(c, "SELECT * FROM ti_ip WHERE ip = ?1", &[&ip])?.into_iter().next();
    let findings = query_json(c, "SELECT id, rule_id, level_num, host, ts, description FROM anomalies WHERE rule_id IN ('BA-015','BA-016') AND entity LIKE ?1 ORDER BY ts LIMIT 200", &[&format!("{ip} (%")])?;
    Ok(json!({"ip": ip, "stats": stats, "ti": ti, "findings": findings}))
}

/// Every address of the case with its lookup results (the Threat intel table).
pub fn list(c: &Connection) -> Result<Value> {
    let mut ti: HashMap<String, Value> = HashMap::new();
    for r in query_json(c, "SELECT * FROM ti_ip", &[])? {
        if let Some(ip) = r["ip"].as_str() {
            ti.insert(ip.to_string(), r.clone());
        }
    }
    let rows: Vec<Value> = collect(c)?
        .into_iter()
        .map(|mut x| {
            let ip = x["ip"].as_str().unwrap_or("").to_string();
            x["ti"] = ti.remove(&ip).unwrap_or(Value::Null);
            x
        })
        .collect();
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for r in &rows {
        let v = if r["public"].as_bool() != Some(true) { "private" } else { r["ti"]["verdict"].as_str().unwrap_or("unknown") };
        *by.entry(v.to_string()).or_default() += 1;
    }
    let fs = query_json(c, "SELECT rule_id, COUNT(*) AS n, MAX(level_num) AS level FROM anomalies WHERE rule_id IN ('BA-015','BA-016') GROUP BY rule_id", &[])?;
    Ok(json!({"rows": rows, "by_verdict": by, "first_seen": fs, "case_rules": case_rules(c).map(|(e, d, r)| json!({"enabled": e, "days": d, "risky": r.into_iter().collect::<Vec<_>>()}))}))
}

/// Test a key with one request that sends no case data (VirusTotal: a well-known public resolver;
/// AbuseIPDB: the loopback address, which it answers without a lookup).
pub fn test_key(p: Provider, key: &str) -> Result<Value> {
    let ip = match p {
        Provider::VirusTotal => "8.8.8.8",
        Provider::AbuseIpdb => "127.0.0.1",
    };
    match lookup(p, key, ip) {
        Lookup::Found(_) | Lookup::NotFound => Ok(json!({"ok": true, "message": format!("{} accepted the key", p.name())})),
        Lookup::BadKey(m) => Ok(json!({"ok": false, "message": format!("{} refused the key: {m}", p.name())})),
        Lookup::Limited(_, m) => Ok(json!({"ok": true, "message": format!("{} accepted the key, but the rate limit is reached right now ({m})", p.name())})),
        Lookup::Failed(m) => Err(anyhow!("{} could not be reached: {m}", p.name())),
    }
}
/// The stored key of a provider (for the key test from the page).
pub fn stored_key(dir: &Path, p: Provider) -> Option<String> {
    let s = load_settings(dir);
    match p {
        Provider::VirusTotal => open_key(&s.vt_key),
        Provider::AbuseIpdb => open_key(&s.abuse_key),
    }
}

/// Run the first-seen rules now with the current settings (no request is sent).
pub fn rerun_rules(settings_dir: &Path, case_dir: &Path) -> Result<Value> {
    let s = load_settings(settings_dir);
    let risky: HashSet<String> = s.risky_countries.iter().cloned().collect();
    let c = crate::store::open(&case_dir.join("case.sqlite"))?;
    let has: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM ti_ip)", [], |r| r.get(0)).context("no lookup results")?;
    recompute(&c, &risky)?;
    set_case_rules(&c, s.first_seen_enabled, s.first_seen_days, &risky)?;
    let out = if s.first_seen_enabled && has {
        first_seen(&c, s.first_seen_days as i64, &risky)?
    } else {
        c.execute("DELETE FROM anomalies WHERE rule_id IN ('BA-015','BA-016')", [])?;
        json!({"days": s.first_seen_days, "counts": {}, "note": if has { "first-seen rules are switched off" } else { "no lookup results in this case yet" }})
    };
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_addresses() {
        for ip in ["8.8.8.8", "185.220.101.1", "2a00:1450:4001:80b::200e", "::ffff:8.8.4.4"] {
            assert!(is_public(ip), "{ip}");
        }
        for ip in ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "240.0.0.1", "198.18.0.1", "::1", "fe80::1", "fd00::1", "2001:db8::1", "ff02::1", "not an ip", ""] {
            assert!(!is_public(ip), "{ip}");
        }
        // documentation ranges are not internet addresses (unless a test allows them)
        if !testnet_allowed() {
            assert!(!is_public("192.0.2.7") && !is_public("198.51.100.1") && !is_public("203.0.113.9"));
        }
    }

    fn row(kv: &[(&str, Value)]) -> HashMap<String, Value> {
        kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
    }
    #[test]
    fn verdicts() {
        let risky: HashSet<String> = DEFAULT_RISKY.iter().map(|s| s.to_string()).collect();
        let (v, _, _) = verdict(&row(&[("vt_checked", json!("x")), ("vt_malicious", json!(5))]), &risky);
        assert_eq!(v, "malicious");
        let (v, _, _) = verdict(&row(&[("vt_checked", json!("x")), ("vt_malicious", json!(1))]), &risky);
        assert_eq!(v, "suspicious");
        let (v, _, _) = verdict(&row(&[("abuse_checked", json!("x")), ("abuse_score", json!(80))]), &risky);
        assert_eq!(v, "malicious");
        let (v, _, _) = verdict(&row(&[("abuse_checked", json!("x")), ("abuse_score", json!(30))]), &risky);
        assert_eq!(v, "suspicious");
        let (v, _, _) = verdict(&row(&[("vt_checked", json!("x")), ("vt_malicious", json!(0)), ("country", json!("DE"))]), &risky);
        assert_eq!(v, "clean");
        let (v, why, rc) = verdict(&row(&[("vt_checked", json!("x")), ("vt_malicious", json!(0)), ("country", json!("RU"))]), &risky);
        assert!(v == "malicious" && rc && why.contains("high-risk"));
        let (v, _, _) = verdict(&row(&[]), &risky);
        assert_eq!(v, "unknown");
    }

    #[test]
    fn first_seen_rules() {
        let dir = std::env::temp_dir().join(format!("soc-intel-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = crate::store::open(&dir.join("case.sqlite")).unwrap();
        let t0 = 1_700_000_000_000_000i64; // device logs start here
        c.execute("INSERT INTO files(path, norm_path, sha256, size, host, first_ts, last_ts) VALUES ('a','a','x',1,'DEV1',?1,?2)", params![t0, t0 + 10 * DAY]).unwrap();
        c.execute("INSERT INTO files(path, norm_path, sha256, size, host, first_ts, last_ts) VALUES ('b','b','y',1,'DEV2',?1,?2)", params![t0, t0 + 10 * DAY]).unwrap();
        let ins = |ts: i64, ip: &str, dst: &str, uid: i64| {
            c.execute("INSERT INTO conns(ts, src, src_kind, dst, dst_kind, proto, outcome, uid) VALUES (?1, ?2, 'ip', ?3, 'host', 'RDP', 'ok', ?4)", params![ts, ip, dst, uid]).unwrap();
        };
        // 8.8.8.8 (US) every few hours from the start: never new after the first day
        for k in 0..60 {
            ins(t0 + k * 4 * 3_600_000_000, "8.8.8.8", "DEV1", 1000 + k);
        }
        // in the first day: no history yet -> no finding
        ins(t0 + 3_600_000_000, "1.2.3.4", "DEV1", 1);
        // day 3: a Russian address, first time ever -> BA-015 (DEV1) and BA-016, high
        ins(t0 + 3 * DAY, "5.6.7.8", "DEV1", 2);
        // day 3 + 1 h: same address to DEV2 -> BA-015 for DEV2, not BA-016 (case saw it an hour ago)
        ins(t0 + 3 * DAY + 3_600_000_000, "5.6.7.8", "DEV2", 3);
        // day 3 + 2 h: same address to DEV1 again -> nothing (seen 2 h ago)
        ins(t0 + 3 * DAY + 7_200_000_000, "5.6.7.8", "DEV1", 4);
        // day 6: the 1.2.3.4 address again, 5 days after its last connection -> new again (window 1 day)
        ins(t0 + 6 * DAY, "1.2.3.4", "DEV1", 5);
        c.execute_batch(SCHEMA).unwrap();
        c.execute("INSERT INTO ti_ip(ip, country, verdict) VALUES ('8.8.8.8','US','clean'), ('5.6.7.8','RU','malicious'), ('1.2.3.4','DE','clean')", []).unwrap();
        let risky: HashSet<String> = DEFAULT_RISKY.iter().map(|s| s.to_string()).collect();
        let out = first_seen(&c, 1, &risky).unwrap();
        let got: Vec<(String, String, i64, String)> = c
            .prepare("SELECT rule_id, host, level_num, entity FROM anomalies ORDER BY ts, rule_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .map(|x| x.unwrap())
            .collect();
        let want = vec![
            ("BA-015".to_string(), "DEV1".to_string(), 4, "5.6.7.8 (RU)".to_string()),
            ("BA-016".to_string(), "DEV1".to_string(), 4, "5.6.7.8 (RU)".to_string()),
            ("BA-015".to_string(), "DEV2".to_string(), 4, "5.6.7.8 (RU)".to_string()),
            // 1.2.3.4 on day 6: the address is new again for DEV1 and the case; the country DE too (DE was only seen on day 0)
            ("BA-015".to_string(), "DEV1".to_string(), 3, "1.2.3.4 (DE)".to_string()),
            ("BA-016".to_string(), "DEV1".to_string(), 3, "1.2.3.4 (DE)".to_string()),
        ];
        assert_eq!(got, want, "{out}");
        // a 7-day window: 1.2.3.4 on day 6 was seen 6 days before -> not new; but neither device has 7 days
        // of logs before day 3, so nothing at all
        first_seen(&c, 7, &risky).unwrap();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
