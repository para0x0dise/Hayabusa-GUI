// Hayabusa GUI launcher (Hayabusa-GUI.exe). Double-click: the local web server starts on 127.0.0.1 and the
// default browser opens the UI, already signed in. Starting it again while it runs opens another signed-in tab
// of the same instance. The notification-area icon reopens the UI or quits; "Quit" in the UI does the same.
//
//   Hayabusa-GUI.exe [--port N] [--no-browser] [--url-file FILE] [--case DIR] [--idle-exit-min N] [--no-tray]
//   environment: HAYABUSA_GUI_HOME (settings and data folder), HAYABUSA_GUI_PORT, HAYABUSA_GUI_BROWSER (a browser
//   executable to use instead of the default one; HAYABUSA_GUI_BROWSER_ARGS: extra arguments), SOC_HAYABUSA_DIR.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod tray;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use soc_core::api::{dispatch, AppState};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

static HAYABUSA_BUNDLE: &[u8] = include_bytes!(env!("SOC_HAYABUSA_BUNDLE_PATH"));
const HAYABUSA_BUNDLE_SHA256: &str = env!("SOC_HAYABUSA_BUNDLE_SHA256");
include!(concat!(env!("OUT_DIR"), "/assets.rs"));

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn message_box(text: &str, error: bool) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND};
    unsafe {
        MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide("Hayabusa GUI").as_ptr(), MB_OK | MB_SETFOREGROUND | if error { MB_ICONERROR } else { MB_ICONINFORMATION });
    }
}

struct Args {
    port: Option<u16>,
    no_browser: bool,
    url_file: Option<PathBuf>,
    case: Option<String>,
    idle_exit_min: u64,
    no_tray: bool,
    takeover: bool,
}

fn parse_args() -> Args {
    let a: Vec<String> = std::env::args().collect();
    let val = |n: &str| a.iter().position(|x| x == n).and_then(|i| a.get(i + 1).cloned());
    let port = val("--port").and_then(|p| p.parse().ok()).or_else(|| std::env::var("HAYABUSA_GUI_PORT").ok().and_then(|p| p.parse().ok()));
    Args {
        port,
        no_browser: a.iter().any(|x| x == "--no-browser"),
        url_file: val("--url-file").map(PathBuf::from),
        case: val("--case"),
        idle_exit_min: val("--idle-exit-min").and_then(|m| m.parse().ok()).unwrap_or(30),
        no_tray: a.iter().any(|x| x == "--no-tray"),
        takeover: a.iter().any(|x| x == "--takeover"),
    }
}

/// Open the UI: the default browser (or HAYABUSA_GUI_BROWSER).
pub fn open_browser(url: &str) {
    if let Ok(b) = std::env::var("HAYABUSA_GUI_BROWSER") {
        if !b.trim().is_empty() {
            let mut cmd = std::process::Command::new(b.trim());
            if let Ok(extra) = std::env::var("HAYABUSA_GUI_BROWSER_ARGS") {
                cmd.args(extra.split_whitespace());
            }
            if cmd.arg(url).spawn().is_ok() {
                return;
            }
        }
    }
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    unsafe {
        ShellExecuteW(std::ptr::null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL);
    }
}

// ------------------------------------------------------------------ single instance

/// The instance lock: a named mutex per data folder (development and test homes are separate instances).
struct InstanceLock(windows_sys::Win32::Foundation::HANDLE);
unsafe impl Send for InstanceLock {}
impl Drop for InstanceLock {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

fn mutex_name(data: &Path) -> String {
    let h = hex::encode(Sha256::digest(data.to_string_lossy().to_lowercase().as_bytes()));
    format!("Local\\HayabusaGUI-{}", &h[..16])
}

/// Ok(Some(lock)): this is the first instance. Ok(None): another instance holds it.
fn try_lock(data: &Path) -> Result<Option<InstanceLock>> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, wide(&mutex_name(data)).as_ptr());
        if h.is_null() {
            bail!("cannot create the instance lock");
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(h);
            return Ok(None);
        }
        Ok(Some(InstanceLock(h)))
    }
}

fn instance_file(data: &Path) -> PathBuf {
    data.join("instance.json")
}

/// A tiny HTTP POST to the running instance's control endpoint (no HTTP client library needed).
fn control_call(port: u16, secret: &str, what: &str) -> Result<serde_json::Value> {
    let mut s = std::net::TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(s, "POST /__control/{what} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-HG-Control: {secret}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    let mut buf = String::new();
    s.read_to_string(&mut buf)?;
    let body = buf.split("\r\n\r\n").nth(1).unwrap_or("");
    // chunked or plain: the JSON object is the part between the first { and the last }
    let (a, b) = (body.find('{'), body.rfind('}'));
    match (a, b) {
        (Some(a), Some(b)) if b > a => Ok(serde_json::from_str(&body[a..=b])?),
        _ => bail!("no answer from the running instance"),
    }
}

/// Another instance runs: ask it for a signed-in URL and open the browser there.
fn hand_over(data: &Path, args: &Args) -> Result<()> {
    let t0 = std::time::Instant::now();
    loop {
        if let Ok(b) = std::fs::read(instance_file(data)) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
                let port = v["port"].as_u64().unwrap_or(0) as u16;
                let secret = v["control"].as_str().unwrap_or("");
                if port > 0 {
                    if let Ok(r) = control_call(port, secret, "open") {
                        if let Some(url) = r["url"].as_str() {
                            if let Some(f) = &args.url_file {
                                let _ = std::fs::write(f, format!("{url}\n{port}\n"));
                            }
                            if args.no_browser {
                                println!("{url}");
                            } else {
                                open_browser(url);
                            }
                            return Ok(());
                        }
                    }
                }
            }
        }
        // the other instance may still be starting
        if t0.elapsed() > Duration::from_secs(20) {
            bail!("Hayabusa GUI is already running but does not answer. Wait a moment and start it again, or end Hayabusa-GUI.exe in Task Manager.");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

// ------------------------------------------------------------------ Hayabusa

/// Extract the embedded Hayabusa bundle once per bundle hash; extracted again if anything was altered.
fn ensure_hayabusa(data: &Path) -> Result<PathBuf> {
    let actual = hex::encode(Sha256::digest(HAYABUSA_BUNDLE));
    if actual != HAYABUSA_BUNDLE_SHA256 {
        bail!("embedded Hayabusa bundle is corrupt (hash mismatch)");
    }
    let dir = data.join(format!("hayabusa-{}-{}", soc_core::HAYABUSA_VERSION, &actual[..12]));
    let marker = dir.join(".extracted-ok");
    if marker.exists() && soc_core::hayabusa::HayabusaDist::open(&dir).is_ok() {
        return Ok(dir);
    }
    if dir.exists() {
        std::fs::remove_dir_all(&dir).ok();
    }
    std::fs::create_dir_all(&dir)?;
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(HAYABUSA_BUNDLE))?;
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        let Some(rel) = f.enclosed_name() else { continue };
        let out = dir.join(rel);
        if f.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(p) = out.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut buf = Vec::with_capacity(f.size() as usize);
        f.read_to_end(&mut buf)?;
        std::fs::write(&out, &buf).with_context(|| format!("write {}", out.display()))?;
    }
    soc_core::hayabusa::HayabusaDist::open(&dir).context("verify extracted Hayabusa")?;
    std::fs::write(marker, actual)?;
    Ok(dir)
}

// ------------------------------------------------------------------ elevation

/// Restart elevated: the elevated copy takes over the instance; this one opens the browser for it and ends.
fn relaunch_elevated(sv: Arc<soc_server::Server>, data: PathBuf, lock: Arc<parking_lot::Mutex<Option<InstanceLock>>>) -> std::result::Result<(), String> {
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (verb, file, params) = (wide("runas"), wide(&exe.to_string_lossy()), wide("--takeover --no-browser"));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err("the administrator prompt was cancelled".into());
    }
    let old_pid = std::process::id();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        sv.stop();
        let _ = std::fs::remove_file(instance_file(&data));
        // let the elevated copy take the lock
        *lock.lock() = None;
        let t0 = std::time::Instant::now();
        while t0.elapsed() < Duration::from_secs(90) {
            if let Ok(b) = std::fs::read(instance_file(&data)) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
                    if v["pid"].as_u64() != Some(old_pid as u64) {
                        if let Ok(r) = control_call(v["port"].as_u64().unwrap_or(0) as u16, v["control"].as_str().unwrap_or(""), "open") {
                            if let Some(url) = r["url"].as_str() {
                                // opened from this (not elevated) process: the browser does not run as administrator
                                open_browser(url);
                                break;
                            }
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        tray::request_exit();
    });
    Ok(())
}

// ------------------------------------------------------------------ main

fn run() -> Result<()> {
    let args = parse_args();
    let settings = soc_server::settings_dir();
    let data = soc_server::data_dir();
    std::fs::create_dir_all(&settings)?;
    std::fs::create_dir_all(&data)?;
    soc_server::init_logging(&data.join("logs"));

    // one instance per data folder; a second start opens a tab of the first
    let lock = if args.takeover {
        let t0 = std::time::Instant::now();
        loop {
            if let Some(l) = try_lock(&data)? {
                break l;
            }
            if t0.elapsed() > Duration::from_secs(60) {
                bail!("the previous Hayabusa GUI did not end in time");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    } else {
        match try_lock(&data)? {
            Some(l) => l,
            None => return hand_over(&data, &args),
        }
    };
    let lock = Arc::new(parking_lot::Mutex::new(Some(lock)));

    let dist = match std::env::var("SOC_HAYABUSA_DIR") {
        // a Hayabusa folder given from outside is checked like the embedded one: a missing or empty folder must show
        // "Hayabusa unavailable" now, not fail later in the middle of an analysis
        Ok(d) => soc_core::hayabusa::HayabusaDist::open(Path::new(&d)).map(|_| PathBuf::from(&d)).with_context(|| format!("SOC_HAYABUSA_DIR {d}")),
        Err(_) => ensure_hayabusa(&data),
    };
    let st = Arc::new(match dist {
        Ok(d) => AppState::new(Some(d), settings.clone(), "web"),
        Err(e) => {
            let st = AppState::new(None, settings.clone(), "web");
            *st.dist_error.write() = Some(format!("{e:#}"));
            st
        }
    });
    if let Some(dir) = &args.case {
        if Path::new(dir).join("case.json").exists() {
            let _ = dispatch(&st, "case.open", &serde_json::json!({"dir": dir}));
        }
    }
    // the fixed port of the settings, if the analyst chose one ("launcher.json": {"port": 47321})
    let port = args.port.or_else(|| std::fs::read(settings.join("launcher.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).and_then(|v| v["port"].as_u64()).map(|p| p as u16)).unwrap_or(0);
    let control = soc_server::random_hex(32);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(4).build()?;
    let listener = rt.block_on(soc_server::bind(port))?;
    let opts = soc_server::Options {
        port,
        assets: soc_server::Assets::Embedded(ASSETS),
        idle_exit: if args.idle_exit_min > 0 { Some(Duration::from_secs(args.idle_exit_min * 60)) } else { None },
        control_secret: control.clone(),
        public_url: None,
        signin_command: None,
    };
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Arc<soc_server::Server>>();
    let st2 = st.clone();
    let server_thread = std::thread::Builder::new().name("web".into()).spawn(move || {
        let r = rt.block_on(soc_server::serve(st2, opts, listener, move |sv| {
            let _ = ready_tx.send(sv);
        }));
        if let Err(e) = r {
            log::error!(target: "hayabusa_gui", "server stopped with an error: {e:#}");
        }
        tray::request_exit();
    })?;
    let sv = ready_rx.recv_timeout(Duration::from_secs(30)).context("the web server did not start")?;
    let inst = serde_json::json!({"pid": std::process::id(), "port": sv.port, "control": control, "started": soc_core::util::now_iso()});
    soc_core::uistate::write_atomic(&instance_file(&data), inst.to_string().as_bytes())?;
    {
        let (sv2, data2, lock2) = (sv.clone(), data.clone(), lock.clone());
        *st.elevate.lock() = Some(Box::new(move || relaunch_elevated(sv2.clone(), data2.clone(), lock2.clone())));
    }
    let url = sv.launch_url("/");
    if let Some(f) = &args.url_file {
        let _ = std::fs::write(f, format!("{url}\n{}\n", sv.port));
    }
    if args.no_browser {
        println!("{url}");
    } else {
        open_browser(&url);
    }
    // the notification-area icon runs the message loop on this thread until the server stops
    if args.no_tray {
        let _ = server_thread.join();
    } else {
        let sv_open = sv.clone();
        let sv_quit = sv.clone();
        tray::run(
            sv.port,
            Box::new(move || open_browser(&sv_open.launch_url("/"))),
            Box::new(move || sv_quit.stop()),
        );
        sv.stop();
        let _ = server_thread.join();
    }
    // a takeover (elevation) replaced this instance: its file is not ours to remove
    if let Ok(b) = std::fs::read(instance_file(&data)) {
        if serde_json::from_slice::<serde_json::Value>(&b).ok().and_then(|v| v["pid"].as_u64()) == Some(std::process::id() as u64) {
            let _ = std::fs::remove_file(instance_file(&data));
        }
    }
    *st.case.write() = None;
    drop(lock);
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        log::error!(target: "hayabusa_gui", "{e:#}");
        message_box(&format!("Hayabusa GUI could not start:\n\n{e:#}"), true);
        std::process::exit(1);
    }
}
