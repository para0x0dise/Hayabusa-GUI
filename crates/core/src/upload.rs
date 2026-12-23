//! Evidence sent by the browser to a server installation. Every upload is a batch with a folder of its own under
//! HAYABUSA_GUI_UPLOADS (not set: uploads are off, as in the Windows program, which reads files where they are). A batch
//! accepts files until it is finished; after that nothing here writes to it or deletes it.
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Every .evtx file starts with this.
pub const EVTX_MAGIC: &[u8; 8] = b"ElfFile\0";
/// Kept free on the drive of the uploads: the case database usually lives there too, and a full drive stops it.
const RESERVE: u64 = 512 << 20;

pub struct Uploads {
    root: Option<PathBuf>,
    /// unfinished batches: id (also the folder name) → folder
    open: Mutex<HashMap<String, PathBuf>>,
}

/// The relative path of an uploaded file, or an error for anything that could leave the batch folder.
pub fn check_rel(rel: &str) -> Result<PathBuf> {
    let parts: Vec<&str> = rel.split('/').collect();
    let bad = |c: &&str| c.is_empty() || *c == "." || *c == ".." || c.len() > 240 || c.chars().any(|x| x.is_control() || x == '\\' || x == ':' && cfg!(windows));
    if parts.len() > 32 || rel.len() > 3000 || parts.iter().any(bad) {
        bail!("bad_name: this file name or folder cannot be stored");
    }
    if !Path::new(parts[parts.len() - 1]).extension().map(|x| x.eq_ignore_ascii_case("evtx")).unwrap_or(false) {
        bail!("not_evtx: only .evtx files can be uploaded");
    }
    Ok(parts.iter().collect())
}

impl Uploads {
    pub fn new(root: Option<PathBuf>) -> Self {
        Self { root, open: Mutex::new(HashMap::new()) }
    }
    pub fn from_env() -> Self {
        Self::new(std::env::var_os("HAYABUSA_GUI_UPLOADS").filter(|v| !v.is_empty()).map(PathBuf::from))
    }
    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }
    /// Refuses `bytes` more when the drive would be (nearly) full afterwards.
    pub fn check_space(&self, bytes: u64) -> Result<()> {
        let Some(d) = self.root.as_deref().and_then(crate::drive::info) else { return Ok(()) };
        if bytes.saturating_add(RESERVE) > d.free_bytes {
            bail!("no_space: the server has {} MB free; this upload needs {} MB, and {} MB stay reserved for the cases", d.free_bytes >> 20, bytes.div_ceil(1 << 20), RESERVE >> 20);
        }
        Ok(())
    }
    /// A new batch folder, named after the time and what the user chose.
    pub fn begin(&self, label: &str, bytes: u64) -> Result<Value> {
        let root = self.root.as_deref().ok_or_else(|| anyhow!("uploads_off: this installation reads evidence from its own folders"))?;
        std::fs::create_dir_all(root).with_context(|| format!("cannot create the upload folder {}", root.display()))?;
        self.check_space(bytes)?;
        let label: String = label.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '-' }).take(40).collect();
        let label = label.trim_matches('-');
        let base = format!("{}{}{label}", chrono::Utc::now().format("%Y%m%d-%H%M%S"), if label.is_empty() { "" } else { "-" });
        for n in 1..100 {
            let id = if n == 1 { base.clone() } else { format!("{base}-{n}") };
            let dir = root.join(&id);
            match std::fs::create_dir(&dir) {
                Ok(()) => {
                    self.open.lock().insert(id.clone(), dir.clone());
                    return Ok(json!({"id": id, "dir": dir.to_string_lossy()}));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).with_context(|| format!("cannot create {}", dir.display())),
            }
        }
        bail!("cannot create a new folder in {}", root.display())
    }
    fn dir(&self, id: &str) -> Result<PathBuf> {
        self.open.lock().get(id).cloned().ok_or_else(|| anyhow!("no_upload: this upload is finished or was cancelled; start it again"))
    }
    /// Where a file of the batch goes: (final path, temporary path). Creates its folders.
    pub fn target(&self, id: &str, rel: &str) -> Result<(PathBuf, PathBuf)> {
        let to = self.dir(id)?.join(check_rel(rel)?);
        if to.exists() {
            bail!("exists: this file was already uploaded");
        }
        if let Some(d) = to.parent() {
            std::fs::create_dir_all(d).context("cannot create a folder for this file")?;
        }
        let mut part = to.clone().into_os_string();
        part.push(".part");
        Ok((to, part.into()))
    }
    /// The complete file gets its real name, unless the batch ended or the name was taken meanwhile.
    pub fn commit(&self, id: &str, part: &Path, to: &Path) -> Result<()> {
        let open = self.open.lock();
        if !open.contains_key(id) {
            bail!("no_upload: this upload is finished or was cancelled; start it again");
        }
        if to.exists() {
            bail!("exists: this file was already uploaded");
        }
        std::fs::rename(part, to).context("cannot store the file")
    }
    /// Closes the batch; the folder can now be analysed.
    pub fn finish(&self, id: &str) -> Result<Value> {
        let dir = self.dir(id)?;
        let files = crate::ingest::find_evtx(&dir);
        if files.is_empty() {
            self.discard(id)?;
            bail!("empty: no .evtx file was uploaded");
        }
        self.open.lock().remove(id);
        let bytes: u64 = files.iter().filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum();
        Ok(json!({"dir": dir.to_string_lossy(), "files": files.len(), "bytes": bytes}))
    }
    /// Cancelled: deletes what this batch stored. A finished batch is evidence and is never deleted here.
    pub fn discard(&self, id: &str) -> Result<Value> {
        let mut open = self.open.lock();
        let dir = open.remove(id).ok_or_else(|| anyhow!("no_upload: this upload is already finished"))?;
        std::fs::remove_dir_all(&dir).context("cannot delete the cancelled upload")?;
        Ok(json!({"ok": true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_inside_the_batch() {
        for ok in ["a.evtx", "HOST1/Security.EVTX", "Größe/日本 (1).evtx", "..x/a..evtx"] {
            assert!(check_rel(ok).is_ok(), "{ok}");
        }
        for bad in ["", "../a.evtx", "a/../../b.evtx", "/etc/a.evtx", "a//b.evtx", "./a.evtx", "a\\..\\b.evtx", "a\0.evtx", "a\n.evtx", "a.txt", "evtx", ".evtx", "a.evtx/", "a.evtx.sh"] {
            assert!(check_rel(bad).is_err(), "{bad:?}");
        }
        assert!(check_rel(&format!("{}.evtx", "x".repeat(300))).is_err());
        assert!(check_rel(&format!("{}a.evtx", "d/".repeat(40))).is_err());
    }

    #[test]
    fn batch_life() {
        let root = std::env::temp_dir().join(format!("hg-upload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let u = Uploads::new(Some(root.clone()));
        let b = u.begin("../Acme logs", 10).unwrap();
        let (id, dir) = (b["id"].as_str().unwrap(), PathBuf::from(b["dir"].as_str().unwrap()));
        assert!(dir.parent() == Some(root.as_path()) && id.ends_with("-Acme-logs"), "{id}");
        let same = u.begin("../Acme logs", 10).unwrap();
        assert_ne!(same["id"], b["id"]);
        // only complete files count, and none is overwritten
        let (to, part) = u.target(id, "HOST1/a.evtx").unwrap();
        std::fs::write(&part, b"x").unwrap();
        assert!(!to.exists());
        u.commit(id, &part, &to).unwrap();
        assert!(u.target(id, "HOST1/a.evtx").is_err());
        let f = u.finish(id).unwrap();
        assert_eq!((f["files"].as_u64(), f["bytes"].as_u64()), (Some(1), Some(1)));
        // a finished batch is evidence: no more files, no deletion
        assert!(u.target(id, "b.evtx").is_err() && u.discard(id).is_err() && to.exists());
        // an empty or cancelled one leaves nothing behind
        assert!(u.finish(same["id"].as_str().unwrap()).is_err());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        assert!(u.begin("x", u64::MAX).unwrap_err().to_string().starts_with("no_space"));
        assert!(Uploads::new(None).begin("x", 1).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
