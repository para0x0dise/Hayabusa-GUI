//! soc-server: the Hayabusa GUI web server without the launcher (development, tests, scripts), and a
//! headless command line over the same core:
//!   soc-server serve  [--port 0] [--hayabusa DIR] [--static DIR] [--case DIR] [--url-file FILE] [--idle-exit-min N]
//!                     [--bind IP] [--public-url URL] [--instance-file FILE] [--signin-command TEXT]   (server installations)
//!   soc-server signin | ping [--instance-file FILE]     (a new sign-in link of / a check on the server that runs)
//!   soc-server ingest --case DIR [--name N] --input PATH [--input PATH ...] [--ioc FILE] [--rules DIR] [--host-from folder]
//!   soc-server import --case DIR [--name N] --file PATH [--file PATH ...]      (Hayabusa CSV / JSON results)
//!   soc-server ioc-gen --input FILE --out DIR
//!   soc-server call --case DIR --method M [--params JSON]
//! `serve` prints a one-time sign-in URL (and writes it to --url-file): open it in a browser.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use soc_core::api::{dispatch, AppState};
use soc_server::{settings_dir, Assets, Options};
use std::path::PathBuf;
use std::sync::Arc;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}
fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.iter().enumerate().filter(|(_, a)| *a == name).filter_map(|(i, _)| args.get(i + 1).cloned()).collect()
}

fn default_hayabusa_dir() -> PathBuf {
    if let Ok(d) = std::env::var("SOC_HAYABUSA_DIR") {
        return PathBuf::from(d);
    }
    let exe = std::env::current_exe().unwrap_or_default();
    for anc in exe.ancestors() {
        let c = anc.join("vendor").join("hayabusa");
        if c.is_dir() {
            return c;
        }
    }
    PathBuf::from("vendor/hayabusa")
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");
    let hb = arg(&args, "--hayabusa").map(PathBuf::from).unwrap_or_else(default_hayabusa_dir);
    match cmd {
        "serve" => serve(&args, hb).await,
        "signin" => {
            println!("{}", ask_server(&args, "open")?["url"].as_str().ok_or_else(|| anyhow!("no answer"))?);
            Ok(())
        }
        "ping" => ask_server(&args, "ping").map(|_| ()),
        "ingest" => tokio::task::spawn_blocking(move || ingest_cli(&args, hb)).await?,
        "import" => tokio::task::spawn_blocking(move || import_cli(&args, hb)).await?,
        "ioc-gen" => {
            let input = arg(&args, "--input").ok_or_else(|| anyhow!("--input required"))?;
            let out = arg(&args, "--out").ok_or_else(|| anyhow!("--out required"))?;
            std::fs::create_dir_all(&out)?;
            let n = soc_core::ioc::generate_from_file(std::path::Path::new(&input), std::path::Path::new(&out))?;
            println!("generated {n} rule file(s) in {out}");
            Ok(())
        }
        "call" => {
            let st = Arc::new(AppState::new(Some(hb), settings_dir(), "cli"));
            let case = arg(&args, "--case").ok_or_else(|| anyhow!("--case required"))?;
            dispatch(&st, "case.open", &json!({"dir": case}))?;
            let m = arg(&args, "--method").ok_or_else(|| anyhow!("--method required"))?;
            let p: Value = arg(&args, "--params").map(|s| serde_json::from_str(&s)).transpose()?.unwrap_or(Value::Null);
            // a method on the detections index waits for it to be built
            let out = tokio::task::spawn_blocking(move || loop {
                match dispatch(&st, &m, &p) {
                    Err(e) if e.to_string().starts_with("indexing:") => std::thread::sleep(std::time::Duration::from_millis(500)),
                    other => break other,
                }
            })
            .await??;
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        other => Err(anyhow!("unknown command {other}")),
    }
}

/// An option from the command line, or from the environment (container installations).
fn opt(args: &[String], name: &str, env: &str) -> Option<String> {
    arg(args, name).or_else(|| std::env::var(env).ok()).filter(|v| !v.trim().is_empty())
}

/// Ask the running server (its port and control secret are in the instance file it wrote).
fn ask_server(args: &[String], what: &str) -> Result<Value> {
    use std::io::{Read, Write};
    let f = opt(args, "--instance-file", "HAYABUSA_GUI_INSTANCE_FILE").ok_or_else(|| anyhow!("--instance-file required"))?;
    let inst: Value = serde_json::from_slice(&std::fs::read(&f).map_err(|e| anyhow!("Hayabusa GUI is not running ({f}: {e})"))?)?;
    let (port, secret) = (inst["port"].as_u64().unwrap_or(0) as u16, inst["control"].as_str().unwrap_or(""));
    let limit = std::time::Duration::from_secs(5);
    let mut s = std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), limit)?;
    s.set_read_timeout(Some(limit))?;
    write!(s, "POST /__control/{what} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-HG-Control: {secret}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    let mut t = String::new();
    s.read_to_string(&mut t)?;
    let (head, body) = t.split_once("\r\n\r\n").ok_or_else(|| anyhow!("unexpected answer"))?;
    if head.split(' ').nth(1) != Some("200") {
        return Err(anyhow!("refused: {}", head.lines().next().unwrap_or("")));
    }
    Ok(serde_json::from_str(body)?)
}

/// The instance file holds the control secret: only this account may read it.
fn write_instance(path: &str, port: u16, secret: &str) -> Result<()> {
    let _ = std::fs::remove_file(path);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let v = json!({"pid": std::process::id(), "port": port, "control": secret});
    std::io::Write::write_all(&mut o.open(path).map_err(|e| anyhow!("write {path}: {e}"))?, v.to_string().as_bytes())?;
    Ok(())
}

/// Ctrl+C or, under Docker and systemd, SIGTERM.
async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn open_or_create(st: &Arc<AppState>, case: &str, name: &str) -> Result<()> {
    if std::path::Path::new(case).join("case.json").exists() {
        dispatch(st, "case.open", &json!({"dir": case}))?;
    } else {
        dispatch(st, "case.create", &json!({"dir": case, "name": name}))?;
    }
    Ok(())
}

fn wait_progress(st: &Arc<AppState>) -> Result<()> {
    let mut last = String::new();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pr = st.progress.lock().clone();
        let steps: Vec<String> = pr.steps.iter().filter(|s| s.state == "running").map(|s| format!("{} {:.0}%", s.id, s.frac * 100.0)).collect();
        let line = format!(
            "{:>6.1}s {:>5.1}% eta {:>6} [{}] {} | events {} alerts {}",
            pr.elapsed_s, pr.pct, pr.eta_s.map(|e| format!("{e:.0}s")).unwrap_or_else(|| "-".into()), steps.join(", "), pr.message.chars().take(70).collect::<String>(), pr.events, pr.alerts
        );
        if line != last {
            eprintln!("{line}");
            last = line;
        }
        if !pr.running {
            if let Some(e) = pr.error {
                return Err(anyhow!(e));
            }
            return Ok(());
        }
    }
}

fn ingest_cli(args: &[String], hb: PathBuf) -> Result<()> {
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "cli"));
    let case = arg(args, "--case").ok_or_else(|| anyhow!("--case required"))?;
    open_or_create(&st, &case, &arg(args, "--name").unwrap_or_else(|| "case".into()))?;
    let req = json!({"inputs": args_all(args, "--input"), "ioc_files": args_all(args, "--ioc"), "custom_rule_dirs": args_all(args, "--rules"), "rule_packs": args_all(args, "--pack"), "host_from": arg(args, "--host-from").unwrap_or_default()});
    dispatch(&st, "ingest.start", &req)?;
    wait_progress(&st)?;
    let pr = st.progress.lock().clone();
    for s in &pr.steps {
        eprintln!("step {:<10} {:>8.1}s  expected {:>8.1}s  {}", s.id, s.secs, s.weight, s.detail);
    }
    let ov = dispatch(&st, "case.overview", &Value::Null)?;
    println!("{}", serde_json::to_string_pretty(&ov["counts"])?);
    Ok(())
}

fn import_cli(args: &[String], hb: PathBuf) -> Result<()> {
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "cli"));
    let case = arg(args, "--case").ok_or_else(|| anyhow!("--case required"))?;
    let name = arg(args, "--name").unwrap_or_else(|| "Imported Hayabusa results".into());
    dispatch(&st, "case.import", &json!({"dir": case, "name": name, "files": args_all(args, "--file")}))?;
    wait_progress(&st)?;
    let rep = dispatch(&st, "case.import_report", &Value::Null)?;
    println!("{}", serde_json::to_string_pretty(&rep)?);
    // build the detections index before exiting, so the case opens ready
    loop {
        let s = dispatch(&st, "discover.status", &Value::Null)?;
        if s["ready"].as_bool() == Some(true) {
            eprintln!("detections index ready");
            break;
        }
        if s["state"]["error"].is_string() && s["state"]["running"] == false {
            return Err(anyhow!("index: {}", s["state"]["error"]));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    Ok(())
}

async fn serve(args: &[String], hb: PathBuf) -> Result<()> {
    let port: u16 = arg(args, "--port").and_then(|p| p.parse().ok()).unwrap_or(0);
    soc_server::init_logging(&soc_server::data_dir().join("logs"));
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "browser"));
    if let Some(c) = arg(args, "--case") {
        dispatch(&st, "case.open", &json!({"dir": c}))?;
    }
    let assets = match arg(args, "--static") {
        Some(d) => Assets::Dir(PathBuf::from(d)),
        None => Assets::None,
    };
    let idle_exit = arg(args, "--idle-exit-min").and_then(|m| m.parse::<u64>().ok()).filter(|m| *m > 0).map(|m| std::time::Duration::from_secs(m * 60));
    let listener = match opt(args, "--bind", "HAYABUSA_GUI_BIND") {
        Some(ip) => soc_server::bind_to(ip.trim().parse().map_err(|_| anyhow!("--bind needs an IP address, not {ip}"))?, port).await?,
        None => soc_server::bind(port).await?,
    };
    let url_file = arg(args, "--url-file");
    let control_secret = soc_server::random_hex(32);
    if let Some(f) = opt(args, "--instance-file", "HAYABUSA_GUI_INSTANCE_FILE") {
        write_instance(&f, listener.local_addr()?.port(), &control_secret)?;
    }
    let opts = Options {
        port,
        assets,
        idle_exit,
        control_secret,
        public_url: opt(args, "--public-url", "HAYABUSA_GUI_PUBLIC_URL"),
        signin_command: opt(args, "--signin-command", "HAYABUSA_GUI_SIGNIN_COMMAND"),
    };
    soc_server::serve(st, opts, listener, move |sv| {
        // stop cleanly: the case is closed, SQLite folds its journal back
        let stop = sv.clone();
        tokio::spawn(async move {
            stop_requested().await;
            stop.stop();
        });
        let url = sv.launch_url("/");
        // only the port on stderr: the sign-in URL goes to stdout / the file for the test harness
        eprintln!("soc-server listening on port {}", sv.port);
        println!("{url}");
        if let Some(f) = url_file {
            let _ = std::fs::write(f, format!("{url}\n{}\n", sv.port));
        }
        // more sign-in URLs for tests on request: one per line written to stdin
        let sv2 = sv.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            while std::io::stdin().read_line(&mut line).map(|n| n > 0).unwrap_or(false) {
                println!("{}", sv2.launch_url(line.trim()));
                line.clear();
            }
        });
    })
    .await
}
