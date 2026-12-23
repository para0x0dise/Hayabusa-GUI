use anyhow::{Context, Result};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

/// SHA-256 of a file, read through a read-only handle.
pub fn sha256_file(path: &Path) -> Result<String> {
    let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut r = BufReader::with_capacity(1 << 20, f);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Every child process this tool starts goes through here: CREATE_NO_WINDOW, so no console window
/// ever flashes up (1.exe is a GUI-subsystem program, so a console child would get a new window).
pub fn no_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub fn sha256_bytes(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Event unique id: file id in the high bits, EVTX record id in the low 40 bits.
pub fn make_uid(file_id: i64, record_id: u64) -> i64 {
    ((file_id as u64) << 40 | (record_id & 0xFF_FFFF_FFFF)) as i64
}
pub fn uid_parts(uid: i64) -> (i64, u64) {
    let u = uid as u64;
    ((u >> 40) as i64, u & 0xFF_FFFF_FFFF)
}

pub fn ts_from_micros(us: i64) -> DateTime<Utc> {
    Utc.timestamp_micros(us).single().unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap())
}
pub fn iso_utc(us: i64) -> String {
    ts_from_micros(us).to_rfc3339_opts(SecondsFormat::Micros, true)
}
/// Human UTC timestamp used in narratives: 2019-04-30 19:27:02 UTC
pub fn human_utc(us: i64) -> String {
    ts_from_micros(us).format("%Y-%m-%d %H:%M:%S UTC").to_string()
}
pub fn parse_iso_micros(s: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc).timestamp_micros())
}

/// Hostname key used for linking: upper-case, first DNS label. Display keeps the full name.
pub fn host_key(computer: &str) -> String {
    let c = computer.trim().trim_end_matches('$');
    let first = c.split('.').next().unwrap_or(c);
    first.to_ascii_uppercase()
}

/// Normalise a path for comparisons (Hayabusa prints EvtxFile exactly as it found it). File names are
/// case-sensitive here: `Security.evtx` and `security.evtx` are two different evidence files.
#[cfg(not(windows))]
pub fn norm_path(p: &Path) -> String {
    p.components().filter(|c| !matches!(c, std::path::Component::CurDir)).collect::<PathBuf>().to_string_lossy().into_owned()
}
/// Normalise a Windows path for comparisons (Hayabusa prints EvtxFile exactly as it found it).
#[cfg(windows)]
pub fn norm_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
    let (prefix, rest) = if let Some(r) = s.strip_prefix(r"\\") { (r"\\", r.to_string()) } else { ("", s.clone()) };
    let mut collapsed = String::with_capacity(rest.len());
    let mut prev = '\0';
    for c in rest.chars() {
        if !(c == '\\' && prev == '\\') {
            collapsed.push(c);
        }
        prev = c;
    }
    format!("{prefix}{}", collapsed.trim_start_matches(r".\")).to_ascii_lowercase()
}

/// A duration in words: "3 h 20 min", "5 days".
pub fn human_duration(us: i64) -> String {
    let s = us.max(0) / 1_000_000;
    if s >= 2 * 86_400 {
        format!("{} days", s / 86_400)
    } else if s >= 3_600 {
        format!("{} h {} min", s / 3_600, (s % 3_600) / 60)
    } else if s >= 60 {
        format!("{} min", s / 60)
    } else {
        format!("{s} s")
    }
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn ensure_dir(p: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(p).with_context(|| format!("create dir {}", p.display()))?;
    Ok(p.to_path_buf())
}

/// Values in Windows events that mean "nothing".
pub fn is_empty_value(v: &str) -> bool {
    let t = v.trim();
    t.is_empty() || t == "-" || t == "n/a" || t == "NULL" || t == "%%1793"
}

/// Loopback / unspecified addresses are not useful graph nodes.
/// Addresses that identify a remote endpoint. Loopback, unspecified, link-local, multicast and the
/// limited broadcast address are not endpoints (e.g. IPv6 loopback written as 0:0:0:0:0:0:0:1).
pub fn is_useful_ip(ip: &str) -> bool {
    let t = ip.trim().trim_start_matches("::ffff:");
    if is_empty_value(t) {
        return false;
    }
    match t.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => !(a.is_loopback() || a.is_unspecified() || a.is_link_local() || a.is_multicast() || a.is_broadcast()),
        Ok(std::net::IpAddr::V6(a)) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_useful_ip(&v4.to_string());
            }
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (a.segments()[0] & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

/// x.x.x.255 seen as a UDP destination is almost always a subnet broadcast, not an endpoint.
pub fn is_probable_broadcast(ip: &str) -> bool {
    clean_ip(ip).ends_with(".255")
}
pub fn clean_ip(ip: &str) -> String {
    ip.trim().trim_start_matches("::ffff:").to_string()
}

/// Escape for HTML text nodes and attributes.
pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uid_roundtrip() {
        let u = make_uid(7, 123_456_789);
        assert_eq!(uid_parts(u), (7, 123_456_789));
    }
    #[cfg(not(windows))]
    #[test]
    fn unix_paths_keep_their_case() {
        assert_eq!(norm_path(Path::new("/evidence//PC1/./Security.evtx")), "/evidence/PC1/Security.evtx");
        assert_eq!(norm_path(Path::new("./a/b.evtx")), "a/b.evtx");
        assert_ne!(norm_path(Path::new("/e/A.evtx")), norm_path(Path::new("/e/a.evtx")));
    }
    #[test]
    fn hostkey() {
        assert_eq!(host_key("pc1.corp.local"), "PC1");
        assert_eq!(host_key("DC01$"), "DC01");
    }
    #[test]
    fn ips() {
        assert!(is_useful_ip("10.0.0.5"));
        assert!(is_useful_ip("::ffff:10.0.0.5"));
        assert!(!is_useful_ip("-"));
        assert!(!is_useful_ip("127.0.0.1"));
        assert!(!is_useful_ip("0:0:0:0:0:0:0:1"));
        assert!(!is_useful_ip("255.255.255.255"));
        assert!(!is_useful_ip("224.0.0.252"));
        assert!(!is_useful_ip("fe80::1"));
        assert!(is_useful_ip("2001:db8::5"));
        assert_eq!(clean_ip("::ffff:10.0.0.5"), "10.0.0.5");
    }
}

/// At most `n` characters, with an ellipsis when cut.
pub fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}
