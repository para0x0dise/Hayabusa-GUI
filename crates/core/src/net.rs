//! Connections between endpoints and the data behind the network-topology, device and edge views.
//!
//! `build_conns` folds every event that shows one endpoint reaching another (logons, RDP, SMB share
//! access, NTLM, Kerberos, Sysmon 3, Security 5156, explicit credentials) into one `conns` table with a
//! protocol label, outcome and the event uid, so every drawn line can be opened down to its events.
//! This is field mapping only; whether a connection is suspicious is left to Hayabusa (alert level on the
//! event) and to the clearly-labelled baseline rules in `anomaly`.

use crate::store::query_json;
use anyhow::Result;
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// RFC 1918 / CGNAT / ULA / link-local: addresses that are not on the internet.
pub fn is_internal_ip(ip: &str) -> bool {
    match ip.trim().trim_start_matches("::ffff:").parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            let o = a.octets();
            a.is_private() || a.is_loopback() || a.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        Ok(std::net::IpAddr::V6(a)) => (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80 || a.is_loopback(),
        Err(_) => false,
    }
}
pub fn subnet24(ip: &str) -> String {
    let p: Vec<&str> = ip.split('.').collect();
    if p.len() == 4 {
        format!("{}.{}.{}.0/24", p[0], p[1], p[2])
    } else {
        "IPv6".into()
    }
}

fn logon_proto(lt: &str) -> &'static str {
    match lt.trim() {
        "10" => "RDP",
        "3" => "Network logon",
        "2" => "Interactive",
        "7" => "Unlock",
        "8" => "Cleartext network",
        "9" => "RunAs (new credentials)",
        "11" => "Cached interactive",
        "4" => "Batch",
        "5" => "Service",
        "12" => "Cached remote interactive",
        "13" => "Cached unlock",
        _ => "Logon",
    }
}
fn port_proto(port: u32, proto: &str) -> String {
    match port {
        445 | 139 => "SMB".into(),
        3389 => "RDP".into(),
        5985 | 5986 => "WinRM".into(),
        135 => "RPC".into(),
        22 => "SSH".into(),
        53 => "DNS".into(),
        80 | 8080 => "HTTP".into(),
        443 | 8443 => "HTTPS".into(),
        88 => "Kerberos".into(),
        389 | 636 | 3268 | 3269 => "LDAP".into(),
        1433 => "MSSQL".into(),
        3306 => "MySQL".into(),
        21 => "FTP".into(),
        25 | 587 => "SMTP".into(),
        0 => proto.to_ascii_uppercase(),
        p => format!("{}/{p}", if proto.is_empty() { "TCP".into() } else { proto.to_ascii_uppercase() }),
    }
}
const KNOWN_PORTS: &[u32] = &[445, 139, 3389, 5985, 5986, 135, 22, 53, 80, 8080, 443, 8443, 88, 389, 636, 3268, 3269, 1433, 3306, 21, 25, 587];
fn service_port(a: &str, b: &str) -> u32 {
    let a: u32 = a.trim().parse().unwrap_or(0);
    let b: u32 = b.trim().parse().unwrap_or(0);
    if KNOWN_PORTS.contains(&a) {
        return a;
    }
    if KNOWN_PORTS.contains(&b) {
        return b;
    }
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

/// Rebuild `conns` from edges + net_conns. Returns the number of rows.
pub fn build_conns(c: &Connection) -> Result<usize> {
    c.execute("DELETE FROM conns", [])?;
    // An evidence folder named after an address can hold logs written under several host names (a renamed
    // or re-imaged machine). The address belongs to the host with most records in that folder.
    let folder_ips: Vec<String> = c.prepare("SELECT DISTINCT ip FROM host_ips WHERE source = 'evidence folder name'")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for ip in folder_ips {
        let (win, unix) = (format!("%\\{ip}\\%"), format!("%/{ip}/%"));
        let dom: Option<String> = c.query_row("SELECT host FROM files WHERE (path LIKE ?1 OR path LIKE ?2) AND host IS NOT NULL AND host <> 'UNKNOWN' GROUP BY host ORDER BY SUM(records) DESC LIMIT 1", params![win, unix], |r| r.get(0)).ok();
        if let Some(d) = dom {
            c.execute("DELETE FROM host_ips WHERE source = 'evidence folder name' AND ip = ?1 AND host <> ?2", params![ip, d])?;
        }
    }
    let hosts: HashSet<String> = c.prepare("SELECT key FROM entities WHERE kind='host'")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    // IP -> host, only where the address belongs to exactly one host of the case
    let mut ip_hosts: HashMap<String, HashSet<String>> = HashMap::new();
    for r in c.prepare("SELECT ip, host FROM host_ips")?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (ip, h) = r?;
        ip_hosts.entry(ip).or_default().insert(h);
    }
    let ip_host: HashMap<String, String> = ip_hosts.into_iter().filter(|(_, v)| v.len() == 1).map(|(k, v)| (k, v.into_iter().next().unwrap())).collect();
    let mut net: HashMap<i64, (String, String, String)> = HashMap::new();
    for r in c.prepare("SELECT uid, COALESCE(src_port,''), COALESCE(dst_port,''), COALESCE(protocol,'') FROM net_conns")?.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))? {
        let (u, a, b, p) = r?;
        net.insert(u, (a, b, p));
    }
    let mut st = c.prepare(
        "SELECT e.kind, se.kind, se.key, de.kind, de.key, e.ts, e.uid, COALESCE(e.host,''), e.event_id, e.user, e.ip, COALESCE(e.logon_type,'')
         FROM edges e JOIN entities se ON se.id = e.src JOIN entities de ON de.id = e.dst
         WHERE e.kind IN ('logon','failed logon','rdp','share access','ntlm','kerberos','network connection','explicit credentials')
           AND se.kind IN ('host','ip') AND de.kind IN ('host','ip')",
    )?;
    let tx = c.unchecked_transaction()?;
    let mut n = 0usize;
    {
        let mut ins = tx.prepare("INSERT INTO conns(ts, src, src_kind, src_ip, dst, dst_kind, observed_on, proto, port, outcome, user, logon_type, event_id, uid) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?, r.get::<_, Option<i64>>(8)?, r.get::<_, Option<String>>(9)?, r.get::<_, Option<String>>(10)?, r.get::<_, String>(11)?,
            ))
        })?;
        for row in rows {
            let (kind, sk, skey, dk, dkey, ts, uid, host, eid, user, _ip, lt) = row?;
            let resolve = |k: &str, key: &str| -> (String, String, Option<String>) {
                if k == "ip" {
                    match ip_host.get(key) {
                        Some(h) => (h.clone(), "host".into(), Some(key.to_string())),
                        None => (key.to_string(), "ip".into(), Some(key.to_string())),
                    }
                } else {
                    (key.to_string(), "host".into(), None)
                }
            };
            let (src, src_kind, src_ip) = resolve(&sk, &skey);
            let (dst, dst_kind, _) = resolve(&dk, &dkey);
            if src == dst {
                continue;
            }
            // a host entity that is not one of the case's endpoints (e.g. a WorkstationName) stays a host node
            let _ = hosts.contains(&src);
            let (proto, port) = match kind.as_str() {
                "logon" | "failed logon" => (logon_proto(&lt).to_string(), None),
                "rdp" => ("RDP".to_string(), None),
                "share access" => ("SMB".to_string(), Some("445".to_string())),
                "ntlm" => ("NTLM".to_string(), None),
                "kerberos" => ("Kerberos".to_string(), Some("88".to_string())),
                "explicit credentials" => ("Explicit credentials".to_string(), None),
                _ => match net.get(&uid) {
                    Some((a, b, p)) => {
                        let sp = service_port(a, b);
                        (port_proto(sp, p), Some(sp.to_string()))
                    }
                    None => ("Network".to_string(), None),
                },
            };
            let outcome = if kind == "failed logon" { "fail" } else { "ok" };
            ins.execute(params![ts, src, src_kind, src_ip, dst, dst_kind, host, proto, port, outcome, user, if lt.is_empty() { None } else { Some(lt) }, eid, uid])?;
            n += 1;
        }
    }
    tx.execute("UPDATE conns SET level = COALESCE((SELECT MAX(a.level_num) FROM alerts a WHERE a.uid = conns.uid), 0)", [])?;
    tx.commit()?;
    Ok(n)
}

#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct TopologyRequest {
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    /// protocols to include (empty = all)
    pub protos: Vec<String>,
    /// "all" | "ok" | "fail"
    pub outcome: String,
    pub min_level: i64,
    /// how many internet addresses are drawn individually; the rest become one grouped node
    pub top_external: usize,
    /// centre host for the radial view (only its own connections)
    pub focus: Option<String>,
}
impl Default for TopologyRequest {
    fn default() -> Self {
        Self { from_ts: None, to_ts: None, protos: vec![], outcome: "all".into(), min_level: 0, top_external: 12, focus: None }
    }
}

/// Internet addresses not drawn on their own are folded into two groups, so successful logons never
/// disappear into the brute-force noise.
pub const OTHER_EXTERNAL: &str = "@internet-other";
pub const OK_EXTERNAL: &str = "@internet-ok";
pub fn is_group(id: &str) -> bool {
    id == OTHER_EXTERNAL || id == OK_EXTERNAL
}

fn where_clause(r: &TopologyRequest, args: &mut Vec<Box<dyn rusqlite::ToSql>>) -> String {
    let mut w = String::from("ts BETWEEN ?1 AND ?2");
    args.push(Box::new(r.from_ts.unwrap_or(i64::MIN)));
    args.push(Box::new(r.to_ts.unwrap_or(i64::MAX)));
    if r.outcome == "ok" || r.outcome == "fail" {
        w.push_str(&format!(" AND outcome = '{}'", r.outcome));
    }
    if r.min_level > 0 {
        w.push_str(&format!(" AND level >= {}", r.min_level));
    }
    if !r.protos.is_empty() {
        let ph: Vec<String> = r.protos.iter().map(|p| {
            args.push(Box::new(p.clone()));
            format!("?{}", args.len())
        }).collect();
        w.push_str(&format!(" AND proto IN ({})", ph.join(",")));
    }
    if let Some(f) = &r.focus {
        args.push(Box::new(f.clone()));
        let i = args.len();
        w.push_str(&format!(" AND (src = ?{i} OR dst = ?{i})"));
    }
    w
}

/// Aggregated endpoint graph for every topology view (zones, attack flow, radial, matrix).
pub fn topology(c: &Connection, r: &TopologyRequest) -> Result<Value> {
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    let w = where_clause(r, &mut args);
    let sql = format!(
        "SELECT src, src_kind, dst, dst_kind, proto, COUNT(*) n, SUM(outcome='ok') ok, SUM(outcome='fail') fail, MIN(ts) f, MAX(ts) l, MAX(level) lv,
                COUNT(DISTINCT user) users
         FROM conns WHERE {w} GROUP BY src, dst, proto"
    );
    let mut st = c.prepare(&sql)?;
    let pr: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    struct Row {
        src: String,
        sk: String,
        dst: String,
        dk: String,
        proto: String,
        n: i64,
        ok: i64,
        fail: i64,
        f: i64,
        l: i64,
        lv: i64,
    }
    let rows: Vec<Row> = st
        .query_map(pr.as_slice(), |x| {
            Ok(Row { src: x.get(0)?, sk: x.get(1)?, dst: x.get(2)?, dk: x.get(3)?, proto: x.get(4)?, n: x.get(5)?, ok: x.get(6)?, fail: x.get(7)?, f: x.get(8)?, l: x.get(9)?, lv: x.get(10)? })
        })?
        .collect::<Result<_, _>>()?;
    let case_hosts: HashSet<String> = c.prepare("SELECT DISTINCT host FROM files WHERE host IS NOT NULL AND host <> 'UNKNOWN'")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    // rank internet addresses: any successful contact first, then severity, then volume
    #[derive(Default)]
    struct Agg {
        n: i64,
        ok: i64,
        fail: i64,
        lv: i64,
        f: i64,
        l: i64,
        out_n: i64,
        in_n: i64,
    }
    let mut ext: HashMap<String, Agg> = HashMap::new();
    for row in &rows {
        for (k, kind) in [(&row.src, &row.sk), (&row.dst, &row.dk)] {
            if kind == "ip" && !is_internal_ip(k) {
                let a = ext.entry(k.clone()).or_insert(Agg { f: i64::MAX, l: i64::MIN, ..Default::default() });
                a.n += row.n;
                a.ok += row.ok;
                a.fail += row.fail;
                a.lv = a.lv.max(row.lv);
                a.f = a.f.min(row.f);
                a.l = a.l.max(row.l);
            }
        }
    }
    let mut ranked: Vec<(&String, &Agg)> = ext.iter().collect();
    ranked.sort_by(|a, b| ((b.1.ok > 0) as i64, b.1.lv, b.1.n).cmp(&((a.1.ok > 0) as i64, a.1.lv, a.1.n)));
    let keep: HashSet<String> = ranked.iter().take(r.top_external).map(|(k, _)| (*k).clone()).collect();
    let grouped: Vec<String> = ranked.iter().filter(|(k, _)| !keep.contains(*k)).map(|(k, _)| (*k).clone()).collect();
    let grouped_ok = ranked.iter().filter(|(k, a)| !keep.contains(*k) && a.ok > 0).count();
    let grouped_fail = grouped.len() - grouped_ok;
    let node_of = |k: &str, kind: &str| -> String {
        if kind == "ip" && !is_internal_ip(k) && !keep.contains(k) {
            if ext.get(k).map(|a| a.ok > 0).unwrap_or(false) { OK_EXTERNAL.to_string() } else { OTHER_EXTERNAL.to_string() }
        } else {
            k.to_string()
        }
    };
    // nodes
    let mut nodes: BTreeMap<String, Agg> = BTreeMap::new();
    let mut kinds: HashMap<String, String> = HashMap::new();
    // edges keyed by (src node, dst node)
    struct E {
        n: i64,
        ok: i64,
        fail: i64,
        f: i64,
        l: i64,
        lv: i64,
        protos: BTreeMap<String, (i64, i64, i64)>,
        members: HashSet<String>,
    }
    let mut edges: BTreeMap<(String, String), E> = BTreeMap::new();
    for row in &rows {
        let s = node_of(&row.src, &row.sk);
        let d = node_of(&row.dst, &row.dk);
        for (node, kind, raw) in [(&s, &row.sk, &row.src), (&d, &row.dk, &row.dst)] {
            let k = if is_group(node) { "external_group".to_string() } else if kind == "host" { "host".into() } else if is_internal_ip(raw) { "internal_ip".into() } else { "external_ip".into() };
            kinds.entry(node.clone()).or_insert(k);
        }
        for (node, is_src) in [(&s, true), (&d, false)] {
            let a = nodes.entry(node.clone()).or_insert(Agg { f: i64::MAX, l: i64::MIN, ..Default::default() });
            a.n += row.n;
            a.ok += row.ok;
            a.fail += row.fail;
            a.lv = a.lv.max(row.lv);
            a.f = a.f.min(row.f);
            a.l = a.l.max(row.l);
            if is_src {
                a.out_n += row.n;
            } else {
                a.in_n += row.n;
            }
        }
        let e = edges.entry((s.clone(), d.clone())).or_insert(E { n: 0, ok: 0, fail: 0, f: i64::MAX, l: i64::MIN, lv: 0, protos: BTreeMap::new(), members: HashSet::new() });
        e.n += row.n;
        e.ok += row.ok;
        e.fail += row.fail;
        e.f = e.f.min(row.f);
        e.l = e.l.max(row.l);
        e.lv = e.lv.max(row.lv);
        let p = e.protos.entry(row.proto.clone()).or_insert((0, 0, 0));
        p.0 += row.n;
        p.1 += row.ok;
        p.2 += row.fail;
        if is_group(&s) {
            e.members.insert(row.src.clone());
        }
    }
    // attack-flow stage: internet sources 0; hosts first reached from outside 1; then hop distance over
    // host->host edges in order of first contact.
    let mut stage: HashMap<String, i64> = HashMap::new();
    for (k, kind) in &kinds {
        if kind == "external_ip" || kind == "external_group" {
            stage.insert(k.clone(), 0);
        }
    }
    let mut ordered: Vec<(&(String, String), &E)> = edges.iter().collect();
    ordered.sort_by_key(|(_, e)| e.f);
    for _ in 0..6 {
        for ((s, d), _) in &ordered {
            if let Some(ss) = stage.get(s).copied() {
                let cand = ss + 1;
                let cur = stage.get(d).copied();
                if cur.map(|c| cand < c).unwrap_or(true) && !matches!(kinds.get(d).map(|x| x.as_str()), Some("external_ip") | Some("external_group")) {
                    stage.insert(d.clone(), cand);
                }
            }
        }
    }
    // nodes never reached from the internet: sources start at stage 1
    for (k, _) in &kinds {
        if !stage.contains_key(k) {
            let has_in = edges.keys().any(|(_, d)| d == k);
            stage.insert(k.clone(), if has_in { 2 } else { 1 });
        }
    }
    let alert_counts: HashMap<String, (i64, i64)> = c
        .prepare("SELECT host, COUNT(*), MAX(level_num) FROM alerts WHERE level_num >= 3 GROUP BY host")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))))?
        .collect::<Result<_, _>>()?;
    let host_ips = host_ip_map(c)?;
    let node_json: Vec<Value> = nodes
        .iter()
        .map(|(k, a)| {
            let kind = kinds.get(k).cloned().unwrap_or_default();
            let label = if k == OK_EXTERNAL {
                format!("Internet · {grouped_ok} more sources with successful logons")
            } else if k == OTHER_EXTERNAL {
                format!("Internet · {grouped_fail} failed-only sources")
            } else {
                k.clone()
            };
            let zone = match kind.as_str() {
                "host" => if case_hosts.contains(k) { "Case endpoints".to_string() } else { "Other named hosts".to_string() },
                "internal_ip" => format!("Internal {}", subnet24(k)),
                _ => "Internet".to_string(),
            };
            let (alerts, alert_level) = alert_counts.get(k).copied().unwrap_or((0, 0));
            json!({
                "id": k, "label": label, "kind": kind, "zone": zone, "count": a.n, "in": a.in_n, "out": a.out_n, "ok": a.ok, "fail": a.fail,
                "level": a.lv, "first_ts": a.f, "last_ts": a.l, "stage": stage.get(k).copied().unwrap_or(1), "case_host": case_hosts.contains(k),
                "alerts": alerts, "alert_level": alert_level, "ips": host_ips.get(k).cloned().unwrap_or_default(),
                "members": if k == OK_EXTERNAL { grouped_ok } else if k == OTHER_EXTERNAL { grouped_fail } else { 0 },
            })
        })
        .collect();
    let edge_json: Vec<Value> = edges
        .iter()
        .map(|((s, d), e)| {
            let mut protos: Vec<Value> = e.protos.iter().map(|(p, (n, ok, fail))| json!({"proto": p, "count": n, "ok": ok, "fail": fail})).collect();
            protos.sort_by_key(|p| -p["count"].as_i64().unwrap_or(0));
            json!({
                "id": format!("{s}->{d}"), "source": s, "target": d, "count": e.n, "ok": e.ok, "fail": e.fail, "first_ts": e.f, "last_ts": e.l, "level": e.lv,
                "protos": protos, "members": e.members.len(),
            })
        })
        .collect();
    let protos: Vec<Value> = query_json(c, "SELECT proto, COUNT(*) AS n FROM conns GROUP BY proto ORDER BY n DESC", &[])?;
    let span: Vec<Value> = query_json(c, "SELECT MIN(ts) AS lo, MAX(ts) AS hi, COUNT(*) AS n FROM conns", &[])?;
    let hours = hourly_activity(c, r)?;
    let kept_sorted: Vec<String> = {
        let mut k: Vec<String> = keep.iter().cloned().collect();
        k.sort();
        k
    };
    Ok(json!({
        "nodes": node_json, "edges": edge_json, "protocols": protos, "span": span.into_iter().next(), "hours": hours,
        "external_total": ext.len(), "external_shown": keep.len(), "external_grouped": grouped.len(), "kept_external": kept_sorted,
    }))
}

const HOUR_US: i64 = 3_600_000_000;

/// Connections per UTC hour over the whole case, with the request's filters but without its time window:
/// the activity strip the analyst picks a window on. Only hours with connections, as
/// `[hour start (µs), connections, successful, failed]`.
pub fn hourly_activity(c: &Connection, r: &TopologyRequest) -> Result<Vec<Value>> {
    let all_time = TopologyRequest { from_ts: None, to_ts: None, ..r.clone() };
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    let w = where_clause(&all_time, &mut args);
    let pr: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let mut st = c.prepare(&format!(
        "SELECT ts / {HOUR_US} AS h, COUNT(*), SUM(outcome = 'ok'), SUM(outcome = 'fail') FROM conns WHERE {w} GROUP BY h ORDER BY h"
    ))?;
    let v = st
        .query_map(pr.as_slice(), |x| Ok(json!([x.get::<_, i64>(0)? * HOUR_US, x.get::<_, i64>(1)?, x.get::<_, i64>(2)?, x.get::<_, i64>(3)?])))?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

pub fn host_ip_map(c: &Connection) -> Result<HashMap<String, Vec<String>>> {
    let mut m: HashMap<String, Vec<String>> = HashMap::new();
    for r in c.prepare("SELECT host, ip FROM host_ips ORDER BY host, ip")?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (h, ip) = r?;
        m.entry(h).or_default().push(ip);
    }
    Ok(m)
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct EdgeRequest {
    pub src: String,
    pub dst: String,
    pub proto: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    /// for the grouped internet node: addresses drawn individually (everything else is in the group)
    pub kept_external: Vec<String>,
}

fn edge_filter(r: &EdgeRequest, args: &mut Vec<Box<dyn rusqlite::ToSql>>) -> String {
    args.push(Box::new(r.from_ts.unwrap_or(i64::MIN)));
    args.push(Box::new(r.to_ts.unwrap_or(i64::MAX)));
    let mut w = String::from("ts BETWEEN ?1 AND ?2");
    let side = |name: &str, v: &str, args: &mut Vec<Box<dyn rusqlite::ToSql>>| -> String {
        if is_group(v) {
            // every internet address that is not drawn on its own
            let mut parts = vec![format!("{name}_kind = 'ip'")];
            for k in &r.kept_external {
                args.push(Box::new(k.clone()));
                parts.push(format!("{name} <> ?{}", args.len()));
            }
            let mut internal: Vec<String> = ["10.%", "192.168.%", "127.%", "169.254.%", "fe80%", "fc%", "fd%"].iter().map(|p| format!("{name} LIKE '{p}'")).collect();
            internal.extend((16..32).map(|o| format!("{name} LIKE '172.{o}.%'")));
            internal.extend((64..128).map(|o| format!("{name} LIKE '100.{o}.%'")));
            parts.push(format!("NOT ({})", internal.join(" OR ")));
            let has_ok = format!("{name} IN (SELECT src FROM conns WHERE src_kind = 'ip' AND outcome = 'ok' AND ts BETWEEN ?1 AND ?2)");
            parts.push(if v == OK_EXTERNAL { has_ok } else { format!("NOT {has_ok}") });
            format!("({})", parts.join(" AND "))
        } else {
            args.push(Box::new(v.to_string()));
            format!("{name} = ?{}", args.len())
        }
    };
    if !r.src.is_empty() {
        w.push_str(&format!(" AND {}", side("src", &r.src, args)));
    }
    if !r.dst.is_empty() {
        w.push_str(&format!(" AND {}", side("dst", &r.dst, args)));
    }
    if let Some(p) = &r.proto {
        args.push(Box::new(p.clone()));
        w.push_str(&format!(" AND proto = ?{}", args.len()));
    }
    w
}

/// "When and what is this connection": per-protocol counts, daily histogram, users, first/last events.
pub fn edge_detail(c: &Connection, r: &EdgeRequest) -> Result<Value> {
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    let w = edge_filter(r, &mut args);
    let pr: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let q = |sql: &str| query_json(c, &sql.replace("{w}", &w), pr.as_slice());
    Ok(json!({
        "protos": q("SELECT proto, COUNT(*) AS n, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, MIN(ts) AS first_ts, MAX(ts) AS last_ts, MAX(level) AS level FROM conns WHERE {w} GROUP BY proto ORDER BY n DESC")?,
        "days": q("SELECT (ts / 86400000000) * 86400000000 AS day, COUNT(*) AS n, SUM(outcome='fail') AS fail FROM conns WHERE {w} GROUP BY day ORDER BY day")?,
        "users": q("SELECT COALESCE(user,'(none)') AS user, COUNT(*) AS n, SUM(outcome='ok') AS ok FROM conns WHERE {w} GROUP BY user ORDER BY n DESC LIMIT 15")?,
        "sources": q("SELECT src, COUNT(*) AS n FROM conns WHERE {w} GROUP BY src ORDER BY n DESC LIMIT 15")?,
        "first": q("SELECT ts, src, dst, proto, outcome, user, event_id, uid, level, logon_type FROM conns WHERE {w} ORDER BY ts LIMIT 25")?,
        "last": q("SELECT ts, src, dst, proto, outcome, user, event_id, uid, level, logon_type FROM conns WHERE {w} ORDER BY ts DESC LIMIT 10")?,
        "total": q("SELECT COUNT(*) AS n, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM conns WHERE {w}")?.into_iter().next(),
    }))
}

pub fn edge_uids(c: &Connection, r: &EdgeRequest) -> Result<Vec<i64>> {
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    let w = edge_filter(r, &mut args);
    let pr: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let mut st = c.prepare(&format!("SELECT uid FROM conns WHERE {w} ORDER BY ts LIMIT 5000"))?;
    let v = st.query_map(pr.as_slice(), |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(v)
}

/// Every endpoint of the case with its alert / anomaly / connection summary (Devices page).
pub fn devices(c: &Connection) -> Result<Value> {
    let hosts = query_json(
        c,
        "SELECT host, COUNT(*) AS files, SUM(records) AS events, MIN(first_ts) AS first_ts, MAX(last_ts) AS last_ts,
                GROUP_CONCAT(DISTINCT channel) AS channels
         FROM files WHERE host IS NOT NULL AND host <> 'UNKNOWN' GROUP BY host ORDER BY host",
        &[],
    )?;
    let lv = |sql: &str| -> Result<HashMap<String, Vec<i64>>> {
        let mut m: HashMap<String, Vec<i64>> = HashMap::new();
        for r in c.prepare(sql)?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))? {
            let (h, l, n) = r?;
            let v = m.entry(h).or_insert_with(|| vec![0; 6]);
            v[l.clamp(0, 5) as usize] += n;
        }
        Ok(m)
    };
    let hb = lv("SELECT host, level_num, COUNT(*) FROM alerts WHERE source IN ('hayabusa','soc-tool') GROUP BY host, level_num")?;
    let cu = lv("SELECT host, level_num, COUNT(*) FROM alerts WHERE source NOT IN ('hayabusa','soc-tool') GROUP BY host, level_num")?;
    let an = lv("SELECT host, level_num, COUNT(*) FROM anomalies WHERE host IS NOT NULL GROUP BY host, level_num")?;
    let cin: HashMap<String, (i64, i64, i64)> = c.prepare("SELECT dst, COUNT(*), SUM(outcome='fail'), COUNT(DISTINCT src) FROM conns GROUP BY dst")?.query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))?.collect::<Result<_, _>>()?;
    let cout: HashMap<String, (i64, i64)> = c.prepare("SELECT src, COUNT(*), COUNT(DISTINCT dst) FROM conns GROUP BY src")?.query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?))))?.collect::<Result<_, _>>()?;
    let ips = host_ip_map(c)?;
    let peers = query_json(c, "SELECT src, dst, COUNT(*) AS n, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, MAX(level) AS level, GROUP_CONCAT(DISTINCT proto) AS protos, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM conns WHERE src_kind='host' AND dst_kind='host' GROUP BY src, dst", &[])?;
    let ext = query_json(c, "SELECT dst, COUNT(*) AS n, COUNT(DISTINCT src) AS sources, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail FROM conns WHERE src_kind='ip' GROUP BY dst", &[])?;
    let out: Vec<Value> = hosts
        .into_iter()
        .map(|mut h| {
            let k = h["host"].as_str().unwrap_or("").to_string();
            let z = vec![0i64; 6];
            let hbv = hb.get(&k).cloned().unwrap_or_else(|| z.clone());
            let cuv = cu.get(&k).cloned().unwrap_or_else(|| z.clone());
            let anv = an.get(&k).cloned().unwrap_or_else(|| z.clone());
            let top = |v: &Vec<i64>, min: usize| (min..6).rev().find(|i| v[*i] > 0).unwrap_or(0) as i64;
            // risk: highest Hayabusa medium+ detection, custom-rule hit or anomaly
            let risk = top(&hbv, 3).max(top(&cuv, 2)).max(top(&anv, 2));
            let (ci, cf, cs) = cin.get(&k).copied().unwrap_or((0, 0, 0));
            let (co, cd) = cout.get(&k).copied().unwrap_or((0, 0));
            h["hayabusa"] = json!(hbv);
            h["custom"] = json!(cuv);
            h["anomalies"] = json!(anv);
            h["risk"] = json!(risk);
            h["conn_in"] = json!(ci);
            h["conn_in_fail"] = json!(cf);
            h["conn_in_sources"] = json!(cs);
            h["conn_out"] = json!(co);
            h["conn_out_peers"] = json!(cd);
            h["ips"] = json!(ips.get(&k).cloned().unwrap_or_default());
            h
        })
        .collect();
    Ok(json!({"devices": out, "peers": peers, "external": ext}))
}

/// One endpoint: activity per day, top rules per source, peers, anomalies.
pub fn device_detail(c: &Connection, host: &str) -> Result<Value> {
    let h = host.to_ascii_uppercase();
    let p: [&dyn rusqlite::ToSql; 1] = [&h];
    Ok(json!({
        "host": h,
        "files": query_json(c, "SELECT path, channel, records, first_ts, last_ts, sha256 FROM files WHERE host = ?1 ORDER BY records DESC", &p)?,
        "alert_days": query_json(c, "SELECT (ts / 86400000000) * 86400000000 AS day, MAX(level_num) AS level, COUNT(*) AS n, SUM(source NOT IN ('hayabusa','soc-tool')) AS custom FROM alerts WHERE host = ?1 AND level_num >= 2 GROUP BY day ORDER BY day", &p)?,
        "conn_days": query_json(c, "SELECT (ts / 86400000000) * 86400000000 AS day, SUM(dst = ?1) AS inbound, SUM(src = ?1) AS outbound, SUM(outcome='fail' AND dst = ?1) AS fail FROM conns WHERE dst = ?1 OR src = ?1 GROUP BY day ORDER BY day", &p)?,
        // aggregate on the covering index first, then one row lookup per rule for its title
        "top_rules": query_json(c, "SELECT g.*, (SELECT a.rule_title FROM alerts a WHERE a.host = ?1 AND a.rule_id = g.rule_id LIMIT 1) AS rule_title, (SELECT a.source_name FROM alerts a WHERE a.host = ?1 AND a.rule_id = g.rule_id LIMIT 1) AS source_name FROM (SELECT rule_id, source, MAX(level_num) AS level, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM alerts WHERE host = ?1 GROUP BY rule_id, source ORDER BY level DESC, n DESC LIMIT 40) g", &p)?,
        "peers_in": query_json(c, "SELECT src, src_kind, GROUP_CONCAT(DISTINCT proto) AS protos, COUNT(*) AS n, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, MAX(level) AS level, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM conns WHERE dst = ?1 GROUP BY src ORDER BY (SUM(outcome='ok')>0) DESC, n DESC LIMIT 60", &p)?,
        "peers_out": query_json(c, "SELECT dst, dst_kind, GROUP_CONCAT(DISTINCT proto) AS protos, COUNT(*) AS n, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, MAX(level) AS level, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM conns WHERE src = ?1 GROUP BY dst ORDER BY n DESC LIMIT 60", &p)?,
        "anomalies": query_json(c, "SELECT * FROM anomalies WHERE host = ?1 ORDER BY level_num DESC, ts LIMIT 300", &p)?,
        "users": query_json(c, "SELECT user, COUNT(*) AS n, SUM(kind='logon_success') AS ok, SUM(kind='logon_failed') AS fail, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM key_events WHERE host = ?1 AND kind IN ('logon_success','logon_failed') AND user IS NOT NULL GROUP BY user ORDER BY ok DESC, n DESC LIMIT 30", &p)?,
        "ips": host_ip_map(c)?.get(&h).cloned().unwrap_or_default(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ports_and_zones() {
        assert_eq!(port_proto(service_port("49712", "445"), "tcp"), "SMB");
        assert_eq!(port_proto(service_port("3389", "50000"), "tcp"), "RDP");
        assert!(is_internal_ip("172.31.5.4"));
        assert!(is_internal_ip("100.70.1.1"));
        assert!(!is_internal_ip("18.130.100.204"));
        assert_eq!(subnet24("10.1.2.3"), "10.1.2.0/24");
    }
}
