//! Storage facts for choosing where a case lives: what kind of drive a folder is on (NVMe, SATA SSD, hard
//! disk, USB, network), its model and free space, and the computer's memory. Read from the system directly
//! (Windows: volume and storage-property queries; Linux: /proc and /sys): no child process, no administrator rights.

use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize, Clone, Debug, Default)]
pub struct DriveInfo {
    /// volume root, e.g. `D:\`
    pub root: String,
    /// nvme | ssd | hdd | usb | removable | network | unknown
    pub kind: String,
    /// for people: "NVMe SSD", "SATA SSD", "hard disk", …
    pub label: String,
    pub model: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
    /// NVMe or SSD: random reads and writes are fast
    pub fast: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Memory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// The nearest existing folder at or above `p` (a case location is often typed before it exists).
fn existing_ancestor(p: &Path) -> Option<PathBuf> {
    p.ancestors().find(|a| !a.as_os_str().is_empty() && a.exists()).map(|a| a.to_path_buf())
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BusTypeNvme, BusTypeSata, BusTypeUsb, CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumePathNameW,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn volume_root(p: &Path) -> Option<String> {
        let existing = existing_ancestor(p)?;
        let w = wide(&existing.to_string_lossy());
        let mut buf = [0u16; 1024];
        let ok = unsafe { GetVolumePathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            return None;
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
        Some(String::from_utf16_lossy(&buf[..n]))
    }

    /// (bus type, product id, incurs seek penalty) of the physical device behind a drive letter.
    fn device_props(letter: char) -> Option<(i32, String, Option<bool>)> {
        let path = wide(&format!(r"\\.\{letter}:"));
        // access 0: device metadata only, works without administrator rights
        let h = unsafe { CreateFileW(path.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return None;
        }
        let query = |id| STORAGE_PROPERTY_QUERY { PropertyId: id, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
        // device descriptor: bus type and product id (u64 buffer keeps the struct aligned)
        let mut buf = vec![0u64; 128];
        let mut got = 0u32;
        let q = query(StorageDeviceProperty);
        let ok = unsafe {
            DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q as *const _ as *const _, std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32, buf.as_mut_ptr() as *mut _, (buf.len() * 8) as u32, &mut got, std::ptr::null_mut())
        };
        let (bus, model) = if ok != 0 && got as usize >= std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
            let d = unsafe { &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, (got as usize).min(buf.len() * 8)) };
            let off = d.ProductIdOffset as usize;
            let model = if off > 0 && off < bytes.len() {
                let end = bytes[off..].iter().position(|&b| b == 0).map(|e| off + e).unwrap_or(bytes.len());
                String::from_utf8_lossy(&bytes[off..end]).trim().to_string()
            } else {
                String::new()
            };
            (d.BusType, model)
        } else {
            (0, String::new())
        };
        let mut sp = DEVICE_SEEK_PENALTY_DESCRIPTOR { Version: 0, Size: 0, IncursSeekPenalty: false };
        let q = query(StorageDeviceSeekPenaltyProperty);
        let ok = unsafe {
            DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q as *const _ as *const _, std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32, &mut sp as *mut _ as *mut _, std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32, &mut got, std::ptr::null_mut())
        };
        unsafe { CloseHandle(h) };
        Some((bus, model, if ok != 0 { Some(sp.IncursSeekPenalty) } else { None }))
    }

    pub fn info(p: &Path) -> Option<DriveInfo> {
        let root = volume_root(p)?;
        let wroot = wide(&root);
        let (mut free, mut total) = (0u64, 0u64);
        unsafe { GetDiskFreeSpaceExW(wroot.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) };
        let dtype = unsafe { GetDriveTypeW(wroot.as_ptr()) };
        let letter = root.chars().next().filter(|c| c.is_ascii_alphabetic() && root.get(1..3) == Some(":\\"));
        let (kind, label, model) = match dtype {
            DRIVE_REMOTE => ("network", "network drive".to_string(), String::new()),
            DRIVE_REMOVABLE => ("removable", "removable drive".to_string(), String::new()),
            DRIVE_FIXED => match letter.and_then(device_props) {
                Some((bus, model, _)) if bus == BusTypeNvme => ("nvme", "NVMe SSD".to_string(), model),
                Some((bus, model, _)) if bus == BusTypeUsb => ("usb", "USB drive".to_string(), model),
                Some((bus, model, Some(false))) => ("ssd", if bus == BusTypeSata { "SATA SSD".to_string() } else { "SSD".to_string() }, model),
                Some((_, model, Some(true))) => ("hdd", "hard disk".to_string(), model),
                Some((_, model, None)) => ("unknown", "local drive".to_string(), model),
                None => ("unknown", "local drive".to_string(), String::new()),
            },
            _ => ("unknown", "drive".to_string(), String::new()),
        };
        Some(DriveInfo { root, kind: kind.into(), label, model, free_bytes: free, total_bytes: total, fast: kind == "nvme" || kind == "ssd" })
    }

    pub fn all() -> Vec<DriveInfo> {
        let mask = unsafe { GetLogicalDrives() };
        (0..26u8)
            .filter(|i| mask & (1 << i) != 0)
            .filter_map(|i| {
                let root = format!("{}:\\", (b'A' + i) as char);
                let t = unsafe { GetDriveTypeW(wide(&root).as_ptr()) };
                if t == DRIVE_FIXED || t == DRIVE_REMOTE || t == DRIVE_REMOVABLE { info(Path::new(&root)) } else { None }
            })
            .collect()
    }

    pub fn memory() -> Memory {
        let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 {
            return Memory::default();
        }
        Memory { total_bytes: m.ullTotalPhys, available_bytes: m.ullAvailPhys }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    struct Mount {
        dev: String,
        point: PathBuf,
        fstype: String,
    }

    /// One line of /proc/self/mountinfo: `36 35 98:0 /root /mnt opts … - ext4 /dev/sda1 opts`
    fn parse_mount(line: &str) -> Option<Mount> {
        let (left, right) = line.split_once(" - ")?;
        let f: Vec<&str> = left.split(' ').collect();
        let point = f.get(4)?.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\");
        Some(Mount { dev: f.get(2)?.to_string(), point: point.into(), fstype: right.split(' ').next()?.to_string() })
    }
    /// The mount a folder is on: the deepest mount point above it (of two on the same folder, the later one).
    fn mount_of(p: &Path, table: &str) -> Option<Mount> {
        table.lines().filter_map(parse_mount).filter(|m| p.starts_with(&m.point)).max_by_key(|m| m.point.components().count())
    }

    fn read(p: PathBuf) -> String {
        std::fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default()
    }
    /// (kind, label, model) of the disk behind a block device (major:minor).
    fn device(dev: &str) -> (&'static str, &'static str, String) {
        let unknown = ("unknown", "local drive", String::new());
        let Ok(mut d) = std::fs::canonicalize(format!("/sys/dev/block/{dev}")) else { return unknown };
        // LVM / encryption: look at the disk below (Ubuntu Server installs on LVM by default)
        for _ in 0..4 {
            let Some(below) = std::fs::read_dir(d.join("slaves")).ok().and_then(|mut r| r.next()).and_then(|e| e.ok()) else { break };
            let Ok(x) = std::fs::canonicalize(below.path()) else { break };
            d = x;
        }
        if d.join("partition").exists() {
            d.pop();
        }
        let name = d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let model = read(d.join("device/model"));
        let lower = format!("{} {}", read(d.join("device/vendor")), model).to_ascii_lowercase();
        // a virtual disk reports whatever its host chose, not what the real disk is
        if name.starts_with("vd") || name.starts_with("xvd") || ["qemu", "virtual", "vbox", "vmware", "msft"].iter().any(|v| lower.contains(v)) {
            return ("unknown", "virtual disk", model);
        }
        if d.to_string_lossy().contains("/usb") {
            return ("usb", "USB drive", model);
        }
        match (name.starts_with("nvme"), read(d.join("queue/rotational")).as_str()) {
            (true, _) => ("nvme", "NVMe SSD", model),
            (_, "0") => ("ssd", "SSD", model),
            (_, "1") => ("hdd", "hard disk", model),
            _ => unknown,
        }
    }

    pub fn info(p: &Path) -> Option<DriveInfo> {
        let existing = std::fs::canonicalize(existing_ancestor(p)?).ok()?;
        let m = mount_of(&existing, &std::fs::read_to_string("/proc/self/mountinfo").ok()?)?;
        let c = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(existing.as_os_str())).ok()?;
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        let (free, total) = if unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0 { (s.f_bavail as u64 * s.f_frsize as u64, s.f_blocks as u64 * s.f_frsize as u64) } else { (0, 0) };
        let network = matches!(m.fstype.as_str(), "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "9p" | "virtiofs" | "ceph" | "glusterfs" | "fakeowner") || m.fstype.starts_with("fuse.");
        let (kind, label, model) = if network { ("network", "network or shared folder", String::new()) } else { device(&m.dev) };
        Some(DriveInfo { root: m.point.to_string_lossy().into_owned(), kind: kind.into(), label: label.into(), model, free_bytes: free, total_bytes: total, fast: kind == "nvme" || kind == "ssd" })
    }

    pub fn memory() -> Memory {
        let t = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let kb = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1024;
        let mut m = Memory { total_bytes: kb("MemTotal:"), available_bytes: kb("MemAvailable:") };
        // a container may be allowed less than the computer has
        let cg = |f: &str| std::fs::read_to_string(format!("/sys/fs/cgroup/{f}")).ok().and_then(|v| v.trim().parse::<u64>().ok());
        if let Some(max) = cg("memory.max") {
            m.total_bytes = m.total_bytes.min(max);
            m.available_bytes = m.available_bytes.min(max.saturating_sub(cg("memory.current").unwrap_or(0)));
        }
        m
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn deepest_mount_wins() {
            let t = "22 1 253:0 / / rw - ext4 /dev/mapper/ubuntu-root rw\n30 22 8:17 / /cases rw shared:1 - xfs /dev/sdb1 rw\n31 22 0:50 / /mnt/my\\040share rw - cifs //srv/x rw\n";
            let of = |p: &str| mount_of(Path::new(p), t).map(|m| (m.point.to_string_lossy().into_owned(), m.fstype, m.dev)).unwrap();
            assert_eq!(of("/cases/a.case"), ("/cases".into(), "xfs".into(), "8:17".into()));
            assert_eq!(of("/cases2").0, "/");
            assert_eq!(of("/mnt/my share/x").1, "cifs");
        }
        #[test]
        fn this_computer() {
            assert!(info(Path::new("/does/not/exist/yet")).unwrap().total_bytes > 0);
            let m = memory();
            assert!(m.total_bytes > 0 && m.available_bytes <= m.total_bytes);
        }
    }
}

/// The drive a folder is on (the nearest existing parent is used for a folder not created yet).
pub fn info(p: &Path) -> Option<DriveInfo> {
    #[cfg(windows)]
    {
        win::info(p)
    }
    #[cfg(target_os = "linux")]
    {
        linux::info(p)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = p;
        None
    }
}

/// Every local, removable and network drive with its kind and free space (Windows; Linux has no drive letters to offer).
pub fn all() -> Vec<DriveInfo> {
    #[cfg(windows)]
    {
        win::all()
    }
    #[cfg(not(windows))]
    {
        vec![]
    }
}

pub fn memory() -> Memory {
    #[cfg(windows)]
    {
        win::memory()
    }
    #[cfg(target_os = "linux")]
    {
        linux::memory()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Memory::default()
    }
}
