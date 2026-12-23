//! soc-core: everything behind 1.exe except the window.
//!
//! Hayabusa is the only detection engine. This crate runs it, reads its output, parses EVTX records
//! (parsing only, with the same parser revision Hayabusa uses) so analysts can see the raw events,
//! and links and displays what Hayabusa found. No module here decides whether an event is malicious.

pub mod anomaly;
pub mod api;
pub mod case;
pub mod discover;
pub mod events;
pub mod drive;
pub mod export;
pub mod extract;
pub mod graph;
pub mod hayabusa;
pub mod import;
pub mod ingest;
pub mod inv;
pub mod intel;
pub mod ioc;
pub mod kql;
pub mod links;
pub mod live;
pub mod narrative;
pub mod pivot;
pub mod net;
pub mod rules;
pub mod search;
pub mod sigma;
pub mod store;
pub mod uistate;
pub mod upload;
pub mod util;
pub mod winnet;

pub const TOOL_NAME: &str = "Hayabusa GUI";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Pinned Hayabusa release. The binary's SHA-256 is checked before every run.
pub const HAYABUSA_VERSION: &str = "4.4.0";
#[cfg(not(target_os = "linux"))]
mod pinned {
    pub const EXE_NAME: &str = "hayabusa-4.4.0-win-x64.exe";
    pub const ZIP_SHA256: &str = "ec2670062531723856e278b058473512884e8c5b8d2d1ad60e48c0c868fbf339";
    pub const EXE_SHA256: &str = "b73e41ca75f1f79348550242cd02a9d37207240cd72b1256549ee704969bf403";
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod pinned {
    pub const EXE_NAME: &str = "hayabusa-4.4.0-lin-x64-gnu";
    pub const ZIP_SHA256: &str = "1007c43c9d03473c796c395d4d43d71c3fb34d160d5fbe99134df556934464f1";
    pub const EXE_SHA256: &str = "496b4d5d1ba023130c24ad5891551ec6774919b64a91308c4437c437578b9672";
}
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod pinned {
    pub const EXE_NAME: &str = "hayabusa-4.4.0-lin-aarch64-gnu";
    pub const ZIP_SHA256: &str = "c7c4970ed14f73e101c7782350693c53b57fac3d30bbeae46a2af3ae5fa2c98a";
    pub const EXE_SHA256: &str = "1e09ba1b0cbeb23c3b901a597b57675d2e9a6469722384e4efdcbef2d267c5ff";
}
pub const HAYABUSA_EXE_NAME: &str = pinned::EXE_NAME;
pub const HAYABUSA_ZIP_SHA256: &str = pinned::ZIP_SHA256;
pub const HAYABUSA_EXE_SHA256: &str = pinned::EXE_SHA256;
/// hayabusa-rules commit shipped inside the pinned release zip.
pub const HAYABUSA_RULES_COMMIT: &str = "58f8f145c65ed0bc0dcf888efde4ca9ca87ba846";
/// Hayabusa output profile added by this tool to Hayabusa's config/profiles.yaml.
pub const HAYABUSA_PROFILE: &str = "soc-tool";

/// Severity scale shared by every view. Numbers sort; names come from Hayabusa (`-b`).
pub fn level_num(level: &str) -> i64 {
    match level.to_ascii_lowercase().as_str() {
        "critical" | "crit" => 5,
        "high" => 4,
        "medium" | "med" => 3,
        "low" => 2,
        "informational" | "info" => 1,
        _ => 0,
    }
}

/// Hayabusa writes ATT&CK tactics as abbreviations even with `-b` (config/mitre_tactics.txt of 4.4.0).
/// Note: Hayabusa maps attack.defense-evasion to "Stealth" (ATT&CK's newer tactic split).
pub const TACTICS: [(&str, &str); 15] = [
    ("Recon", "Reconnaissance"),
    ("ResDev", "Resource Development"),
    ("InitAccess", "Initial Access"),
    ("Exec", "Execution"),
    ("Persis", "Persistence"),
    ("PrivEsc", "Privilege Escalation"),
    ("Stealth", "Stealth (incl. Defense Evasion)"),
    ("DefImpair", "Defense Impairment"),
    ("CredAccess", "Credential Access"),
    ("Disc", "Discovery"),
    ("LatMov", "Lateral Movement"),
    ("Collect", "Collection"),
    ("C2", "Command and Control"),
    ("Exfil", "Exfiltration"),
    ("Impact", "Impact"),
];
pub fn tactic_name(abbrev: &str) -> &str {
    TACTICS.iter().find(|(a, _)| *a == abbrev).map(|x| x.1).unwrap_or(abbrev)
}

pub fn level_name(n: i64) -> &'static str {
    match n {
        5 => "critical",
        4 => "high",
        3 => "medium",
        2 => "low",
        1 => "informational",
        _ => "unknown",
    }
}
