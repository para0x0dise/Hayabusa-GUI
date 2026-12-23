//! Web server of Hayabusa GUI: the whole UI runs in the analyst's browser and talks to this server.
//!
//! Security model (the data is often a client's evidence):
//! * listens on 127.0.0.1 only, never on another interface, unless a server installation asks for it
//!   (`soc-server serve --bind`, used inside the container, whose port is published on the host's 127.0.0.1);
//! * a random session token per start. The launcher opens the browser with a one-time launch code
//!   (`/auth?code=`), exchanged for an HttpOnly, SameSite=Strict cookie and then useless; the page itself
//!   receives the token in index.html and sends it in a header (`X-HG-Token`) with every API call. Other local
//!   programs and other web sites have neither, and a cross-site page cannot add the header without a CORS
//!   preflight, which this server never allows;
//! * the Host header must be 127.0.0.1:<port>, localhost:<port> or the host of `--public-url` (DNS rebinding);
//! * strict Content-Security-Policy, no third-party content: everything the UI needs is served from here;
//! * downloads use single-use links that also require the session cookie; launch codes, tokens and query
//!   parameters are never logged.

use anyhow::{anyhow, Result};
use axum::body::Body;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use parking_lot::Mutex;
use serde_json::{json, Value};
use soc_core::api::{dispatch, AppState};
use soc_core::upload::EVTX_MAGIC;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::IntoFuture;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub enum Assets {
    /// a folder (development: frontend/dist)
    Dir(PathBuf),
    /// files compiled into the launcher: (path without leading slash, bytes)
    Embedded(&'static [(&'static str, &'static [u8])]),
    None,
}

pub struct Options {
    /// 0 = any free port
    pub port: u16,
    pub assets: Assets,
    /// end the program when no browser window has been connected for this long (and nothing runs)
    pub idle_exit: Option<Duration>,
    /// secret of the single-instance hand-over (a second start asks this server to open the browser)
    pub control_secret: String,
    /// the address browsers use when it is not http://127.0.0.1:<port> (a published container port, an HTTPS proxy)
    pub public_url: Option<String>,
    /// server installation: the command that prints a new sign-in link (there is no launcher to start again)
    pub signin_command: Option<String>,
}

/// The addresses a browser may use to reach this server.
#[derive(Debug, PartialEq)]
struct Addresses {
    /// start of every sign-in link, without a trailing slash
    base: String,
    hosts: Vec<String>,
    origins: Vec<String>,
    /// the cookie may only travel over HTTPS
    secure: bool,
}
impl Addresses {
    fn new(port: u16, public_url: Option<&str>) -> Result<Self> {
        let mut hosts = vec![format!("127.0.0.1:{port}"), format!("localhost:{port}")];
        let mut origins: Vec<String> = hosts.iter().map(|h| format!("http://{h}")).collect();
        let Some(u) = public_url.map(str::trim).filter(|u| !u.is_empty()) else {
            return Ok(Self { base: format!("http://127.0.0.1:{port}"), hosts, origins, secure: false });
        };
        let u = u.trim_end_matches('/').to_ascii_lowercase();
        let (scheme, host) = u.split_once("://").filter(|(s, h)| matches!(*s, "http" | "https") && !h.is_empty() && !h.contains(['/', '?', '#', '@', ' ', ','])).ok_or_else(|| anyhow!("--public-url must look like https://host or http://host:port, without a path"))?;
        // browsers leave the default port out of Host and Origin
        let host = host.strip_suffix(if scheme == "https" { ":443" } else { ":80" }).unwrap_or(host);
        let mut names = vec![host.to_string()];
        // 127.0.0.1 and localhost are the same place (an SSH tunnel is opened with either)
        for (a, b) in [("127.0.0.1", "localhost"), ("localhost", "127.0.0.1")] {
            if host == a || host.starts_with(&format!("{a}:")) {
                names.push(host.replacen(a, b, 1));
            }
        }
        for n in names {
            let o = format!("{scheme}://{n}");
            if !hosts.contains(&n) {
                hosts.push(n);
            }
            if !origins.contains(&o) {
                origins.push(o);
            }
        }
        Ok(Self { base: format!("{scheme}://{host}"), hosts, origins, secure: scheme == "https" })
    }
}

/// Methods that only read. After any other successful call every window is told that data changed.
const READ_ONLY: &[&str] = &[
    "status", "progress", "case.overview", "skew.report", "alerts.list", "alert.get", "events.search", "events.histogram", "event.get", "graph", "graph.edge_events",
    "entity.get", "link.get", "timeline", "summary", "process.hosts", "process.tree", "process.detail", "annotations.list", "views.list", "ioc.preview", "fs.list",
    "rules.sources", "fs.storage", "pivot.search", "pivot.events", "pivot.suggest", "alert.raw", "rules.preview_dir", "rules.case_report", "net.topology",
    "net.edge_detail", "net.edge_events", "devices.list", "device.detail", "anomaly.dashboard", "anomaly.get", "alerts.feed", "alerts.group_items",
    "verify.event_links", "verify.parity", "search.fields", "search.field_stats", "search.explain", "search.histogram", "intel.status", "intel.list", "intel.get",
    "intel.settings_get", "discover.status", "discover.search", "discover.ids", "discover.field_stats", "discover.values", "discover.fields", "discover.validate",
    "discover.get", "discover.get_many", "discover.surrounding", "inv.list", "inv.timeline", "inv.export", "ui.get", "app.info", "case.import_report",
    // these store files, but change nothing in the case
    "upload.begin", "upload.finish", "upload.discard",
];
/// Methods that announce their own, more precise events.
const SELF_ANNOUNCING: &[&str] = &["inv.mark", "inv.mark_query", "inv.restore", "inv.manual_set", "inv.manual_delete", "inv.import", "ui.set", "ui.save_default", "app.quit"];

pub struct Server {
    pub port: u16,
    token: String,
    control_secret: String,
    codes: Mutex<HashMap<String, Instant>>,
    downloads: Mutex<HashMap<String, (PathBuf, String, Instant)>>,
    clients: AtomicUsize,
    last_client_change: Mutex<Instant>,
    shutdown: tokio::sync::watch::Sender<bool>,
    assets: Assets,
    addr: Addresses,
    signin_command: Option<String>,
    started: Instant,
    st: Arc<AppState>,
}

pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    getrandom::fill(&mut b).expect("system random number generator");
    hex::encode(b)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

fn secure(mut r: Response<Body>) -> Response<Body> {
    let h = r.headers_mut();
    h.insert("content-security-policy", HeaderValue::from_static(CSP));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    h.insert("permissions-policy", HeaderValue::from_static("camera=(), microphone=(), geolocation=()"));
    r
}

fn json_resp(code: StatusCode, v: Value) -> Response<Body> {
    let mut r = Response::new(Body::from(v.to_string()));
    *r.status_mut() = code;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    secure(r)
}

impl Server {
    fn cookie_name(&self) -> String {
        // cookies are per host, not per port: the port keeps other instances' and other apps' cookies apart
        format!("hg_session_{}", self.port)
    }
    /// A browser URL that signs the browser in once (the code expires after 2 minutes or its first use).
    pub fn launch_url(&self, next: &str) -> String {
        let code = random_hex(24);
        let mut c = self.codes.lock();
        c.retain(|_, t| t.elapsed() < Duration::from_secs(120));
        c.insert(code.clone(), Instant::now());
        let next = if next.starts_with('/') && !next.starts_with("//") { next } else { "/" };
        format!("{}/auth?code={code}&next={}", self.addr.base, percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC))
    }
    pub fn clients(&self) -> usize {
        self.clients.load(Ordering::SeqCst)
    }
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }
    /// Close the case (SQLite folds its journal back) and stop serving.
    pub fn stop(&self) {
        *self.st.case.write() = None;
        let _ = self.shutdown.send(true);
    }
    fn host_ok(&self, h: &HeaderMap) -> bool {
        let Some(host) = h.get(header::HOST).and_then(|v| v.to_str().ok()) else { return false };
        self.addr.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }
    fn origin_ok(&self, h: &HeaderMap) -> bool {
        match h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            None => true,
            Some(o) => self.addr.origins.iter().any(|x| x == o),
        }
    }
    fn cookie_ok(&self, h: &HeaderMap) -> bool {
        let name = self.cookie_name();
        h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).any(|kv| {
            let kv = kv.trim();
            kv.strip_prefix(&name).and_then(|r| r.strip_prefix('=')).map(|v| ct_eq(v.as_bytes(), self.token.as_bytes())).unwrap_or(false)
        })
    }
    /// The page of a browser that is not signed in: how to sign in depends on how the server was started.
    fn locked_page(&self) -> String {
        match &self.signin_command {
            None => LOCKED_PAGE.to_string(),
            Some(c) => {
                let (head, rest) = LOCKED_PAGE.split_once("<p><b>Start").unwrap_or((LOCKED_PAGE, ""));
                let tail = rest.split_once("</p>").map(|x| x.1).unwrap_or("");
                let head = head.replace("only tabs opened by Hayabusa GUI itself can use it", "only browsers opened with a sign-in link can use it");
                format!("{head}<p><b>Get a sign-in link</b> on the server, then open it in this browser (it works once, for two minutes):</p><p><code>{}</code></p>{tail}", soc_core::util::html_escape(c))
            }
        }
    }
    fn token_ok(&self, h: &HeaderMap) -> bool {
        h.get("x-hg-token").and_then(|v| v.to_str().ok()).map(|v| ct_eq(v.as_bytes(), self.token.as_bytes())).unwrap_or(false)
    }
    fn asset(&self, path: &str) -> Option<Vec<u8>> {
        let path = path.trim_start_matches('/');
        if path.contains("..") || path.contains('\\') || path.contains(':') {
            return None;
        }
        match &self.assets {
            Assets::Dir(d) => std::fs::read(d.join(path)).ok(),
            Assets::Embedded(list) => list.iter().find(|(p, _)| *p == path).map(|(_, b)| b.to_vec()),
            Assets::None => None,
        }
    }
    /// One-time download of a file the UI just produced.
    pub fn add_download(&self, path: PathBuf) -> String {
        let id = random_hex(24);
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "download".into());
        let mut d = self.downloads.lock();
        d.retain(|_, (_, _, t)| t.elapsed() < Duration::from_secs(600));
        d.insert(id.clone(), (path, name, Instant::now()));
        format!("/dl/{id}")
    }
}

const LOCKED_PAGE: &str = r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Hayabusa GUI</title>
<style>body{font:15px/1.5 "Segoe UI",system-ui,sans-serif;background:#0f141b;color:#e4e9f0;display:grid;place-items:center;height:100vh;margin:0}
main{max-width:560px;padding:28px;border:1px solid #3a4759;border-radius:10px;background:#1a2230}b{color:#4aa3ff}code{background:#202a3a;padding:1px 5px;border-radius:4px}</style></head>
<body><main><h1 style="margin-top:0;font-size:20px">Hayabusa GUI is running</h1>
<p>This browser tab is not signed in to it. For your case data's safety only tabs opened by Hayabusa GUI itself can use it.</p>
<p><b>Start Hayabusa GUI again</b> (double-click <code>Hayabusa-GUI.exe</code>, or use its icon in the notification area): it opens a signed-in tab in this browser.</p></main></body></html>"#;

async fn index(State(sv): State<Arc<Server>>, headers: HeaderMap) -> Response<Body> {
    if !sv.host_ok(&headers) {
        return json_resp(StatusCode::MISDIRECTED_REQUEST, json!({"error": "wrong host"}));
    }
    if !sv.cookie_ok(&headers) {
        let mut r = Response::new(Body::from(sv.locked_page()));
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return secure(r);
    }
    let Some(html) = sv.asset("index.html") else {
        return json_resp(StatusCode::NOT_FOUND, json!({"error": "the user interface files are missing (build the frontend)"}));
    };
    let html = String::from_utf8_lossy(&html).replacen("<head>", &format!("<head><meta name=\"hg-token\" content=\"{}\">", sv.token), 1);
    let mut r = Response::new(Body::from(html));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    secure(r)
}

async fn static_file(State(sv): State<Arc<Server>>, AxPath(path): AxPath<String>, headers: HeaderMap) -> Response<Body> {
    if !sv.host_ok(&headers) {
        return json_resp(StatusCode::MISDIRECTED_REQUEST, json!({"error": "wrong host"}));
    }
    let p = format!("assets/{path}");
    match sv.asset(&p) {
        Some(b) => {
            let mut r = Response::new(Body::from(b));
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(mime(&p)));
            // file names carry a content hash (Vite): cache them
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable"));
            secure(r)
        }
        None => json_resp(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
}

async fn root_file(State(sv): State<Arc<Server>>, AxPath(name): AxPath<String>, headers: HeaderMap) -> Response<Body> {
    // favicon and other files at the top of the UI folder (never index.html this way)
    if name == "index.html" {
        return index(State(sv), headers).await;
    }
    if !sv.host_ok(&headers) {
        return json_resp(StatusCode::MISDIRECTED_REQUEST, json!({"error": "wrong host"}));
    }
    match sv.asset(&name) {
        Some(b) if name.contains('.') => {
            let mut r = Response::new(Body::from(b));
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(mime(&name)));
            secure(r)
        }
        // a page path of the single-page app (/search, /timeline ...): the app itself
        _ => index(State(sv), headers).await,
    }
}

async fn auth(State(sv): State<Arc<Server>>, Query(q): Query<HashMap<String, String>>, headers: HeaderMap) -> Response<Body> {
    if !sv.host_ok(&headers) {
        return json_resp(StatusCode::MISDIRECTED_REQUEST, json!({"error": "wrong host"}));
    }
    let code = q.get("code").cloned().unwrap_or_default();
    let valid = {
        let mut c = sv.codes.lock();
        match c.remove(&code) {
            Some(t) => t.elapsed() < Duration::from_secs(120),
            None => false,
        }
    };
    if !valid {
        // an old code (reload, copied link): a tab that is already signed in just goes on
        if sv.cookie_ok(&headers) {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::SEE_OTHER;
            r.headers_mut().insert(header::LOCATION, HeaderValue::from_static("/"));
            return secure(r);
        }
        let mut r = Response::new(Body::from(sv.locked_page()));
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
        return secure(r);
    }
    let next = q.get("next").filter(|n| n.starts_with('/') && !n.starts_with("//")).cloned().unwrap_or_else(|| "/".into());
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::SEE_OTHER;
    r.headers_mut().insert(header::LOCATION, HeaderValue::from_str(&next).unwrap_or(HeaderValue::from_static("/")));
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&format!("{}={}; HttpOnly; SameSite=Strict; Path=/{}", sv.cookie_name(), sv.token, if sv.addr.secure { "; Secure" } else { "" })).unwrap());
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    secure(r)
}

fn unauthorized(why: &str) -> Response<Body> {
    json_resp(StatusCode::UNAUTHORIZED, json!({"error": format!("unauthorized: {why}"), "code": "unauthorized"}))
}

async fn api(State(sv): State<Arc<Server>>, AxPath(method): AxPath<String>, headers: HeaderMap, body: axum::body::Bytes) -> Response<Body> {
    if !sv.host_ok(&headers) {
        return json_resp(StatusCode::MISDIRECTED_REQUEST, json!({"error": "wrong host"}));
    }
    if !sv.origin_ok(&headers) {
        return unauthorized("requests from other web sites are not accepted");
    }
    if !sv.token_ok(&headers) {
        return unauthorized("missing or wrong session token (open Hayabusa GUI from its launcher)");
    }
    let params: Value = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, json!({"error": format!("invalid JSON: {e}"), "code": "invalid"})),
        }
    };
    let t0 = Instant::now();
    let st = sv.st.clone();
    let m = method.clone();
    let p = params.clone();
    let r = tokio::task::spawn_blocking(move || dispatch(&st, &m, &p)).await;
    let ms = t0.elapsed().as_millis();
    match r {
        Ok(Ok(mut v)) => {
            log::info!(target: "hayabusa_gui", "api {method} ok {ms} ms");
            // files the UI asked for: a single-use download link
            if matches!(method.as_str(), "discover.export" | "export") {
                if let Some(path) = v.get("path").and_then(Value::as_str).map(PathBuf::from) {
                    if path.is_file() {
                        v["download"] = json!(sv.add_download(path));
                    }
                }
            }
            if !READ_ONLY.contains(&method.as_str()) && !SELF_ANNOUNCING.contains(&method.as_str()) {
                sv.st.bus.publish(json!({"type": "changed", "method": method, "origin": params.get("_origin")}));
            }
            json_resp(StatusCode::OK, v)
        }
        Ok(Err(e)) => {
            let msg = format!("{e:#}");
            let code = msg.split(':').next().unwrap_or("error").trim().to_string();
            log::info!(target: "hayabusa_gui", "api {method} error {ms} ms");
            json_resp(StatusCode::BAD_REQUEST, json!({"error": msg, "code": if code.len() < 32 && !code.contains(' ') { code } else { "error".into() }}))
        }
        Err(e) => json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": format!("internal error: {e}"), "code": "internal"})),
    }
}

/// Counts a connected window while its event stream lives.
struct ClientGuard(Arc<Server>);
impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.0.clients.fetch_sub(1, Ordering::SeqCst);
        *self.0.last_client_change.lock() = Instant::now();
    }
}

async fn events(State(sv): State<Arc<Server>>, headers: HeaderMap) -> Response<Body> {
    if !sv.host_ok(&headers) {
        return json_resp(StatusCode::MISDIRECTED_REQUEST, json!({"error": "wrong host"}));
    }
    if !sv.origin_ok(&headers) || !sv.token_ok(&headers) {
        return unauthorized("missing or wrong session token");
    }
    sv.clients.fetch_add(1, Ordering::SeqCst);
    *sv.last_client_change.lock() = Instant::now();
    let guard = ClientGuard(sv.clone());
    let rx = sv.st.bus.subscribe();
    let (tx, trx) = tokio::sync::mpsc::unbounded_channel::<String>();
    // bridge: the bus is synchronous, the stream asynchronous
    std::thread::spawn(move || loop {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(s) => {
                if tx.send(s).is_err() {
                    break;
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                if tx.send(String::new()).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    });
    let hello = json!({"type": "hello", "seq": sv.st.bus.seq(), "clients": sv.clients()}).to_string();
    // The stream never ends by itself: it must end when the server stops (Quit, tray icon, idle exit), or the graceful
    // shutdown waits for it forever and the process keeps running while a tab is open.
    let stopping = sv.shutdown.subscribe();
    let stream = futures_util::stream::unfold((trx, guard, Some(hello), stopping), |(mut rx, g, first, mut stopping)| async move {
        if let Some(h) = first {
            return Some((Ok::<_, Infallible>(format!("data: {h}\n\n")), (rx, g, None, stopping)));
        }
        let s = tokio::select! {
            s = rx.recv() => s?,
            _ = stopping.wait_for(|stop| *stop) => return None,
        };
        // an empty message is a keep-alive comment
        let chunk = if s.is_empty() { ": ping\n\n".to_string() } else { format!("data: {s}\n\n") };
        Some((Ok(chunk), (rx, g, None, stopping)))
    });
    let mut r = Response::new(Body::from_stream(stream));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert("x-accel-buffering", HeaderValue::from_static("no"));
    secure(r)
}

async fn download(State(sv): State<Arc<Server>>, AxPath(id): AxPath<String>, headers: HeaderMap) -> Response<Body> {
    if !sv.host_ok(&headers) || !sv.cookie_ok(&headers) {
        return unauthorized("downloads need a signed-in tab");
    }
    let Some((path, name, t)) = sv.downloads.lock().remove(&id) else {
        return json_resp(StatusCode::NOT_FOUND, json!({"error": "this download link was already used or has expired; export again"}));
    };
    if t.elapsed() > Duration::from_secs(600) {
        return json_resp(StatusCode::GONE, json!({"error": "this download link has expired; export again"}));
    }
    match tokio::fs::File::open(&path).await {
        Ok(f) => {
            let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
            let stream = tokio_util_compat_stream(f);
            let mut r = Response::new(Body::from_stream(stream));
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(mime(&name)));
            r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
            r.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&format!("attachment; filename=\"{safe}\"")).unwrap_or(HeaderValue::from_static("attachment")));
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            secure(r)
        }
        Err(e) => json_resp(StatusCode::NOT_FOUND, json!({"error": format!("file not found: {e}")})),
    }
}

/// Deletes the temporary file of an upload that did not complete (cancelled, connection lost, server stopped).
struct PartGuard(PathBuf);
impl Drop for PartGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// One file of an upload batch (`upload.begin`): the request body is the file, written to disk as it arrives.
async fn upload(State(sv): State<Arc<Server>>, AxPath((id, rel)): AxPath<(String, String)>, headers: HeaderMap, body: Body) -> Response<Body> {
    if !sv.host_ok(&headers) {
        return json_resp(StatusCode::MISDIRECTED_REQUEST, json!({"error": "wrong host"}));
    }
    if !sv.origin_ok(&headers) || !sv.token_ok(&headers) {
        return unauthorized("missing or wrong session token");
    }
    let t0 = Instant::now();
    match store_upload(&sv, &id, &rel, &headers, body).await {
        Ok(n) => {
            log::info!(target: "hayabusa_gui", "upload ok {n} bytes {} ms", t0.elapsed().as_millis());
            json_resp(StatusCode::OK, json!({"bytes": n}))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let code = msg.split(':').next().filter(|c| c.len() < 32 && !c.contains(' ')).unwrap_or("error").to_string();
            log::info!(target: "hayabusa_gui", "upload error {} ms", t0.elapsed().as_millis());
            json_resp(StatusCode::BAD_REQUEST, json!({"error": msg, "code": code}))
        }
    }
}

async fn store_upload(sv: &Arc<Server>, id: &str, rel: &str, headers: &HeaderMap, body: Body) -> Result<u64> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let size: u64 = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).ok_or_else(|| anyhow!("the size of the file is missing"))?;
    let up = &sv.st.uploads;
    let (to, part) = up.target(id, rel)?;
    up.check_space(size)?;
    let file = tokio::fs::OpenOptions::new().write(true).create_new(true).open(&part).await.map_err(|e| anyhow!("cannot store the file: {e}"))?;
    let _guard = PartGuard(part.clone());
    let mut out = tokio::io::BufWriter::with_capacity(1 << 20, file);
    let mut chunks = body.into_data_stream();
    let (mut head, mut n) = (Vec::with_capacity(8), 0u64);
    while let Some(c) = chunks.next().await {
        let c = c.map_err(|_| anyhow!("interrupted: the connection ended before the file was complete"))?;
        if head.len() < 8 {
            head.extend(c.iter().take(8 - head.len()));
            if !EVTX_MAGIC.starts_with(&head) {
                return Err(anyhow!("not_evtx: this is not a Windows event log (.evtx) file"));
            }
        }
        n += c.len() as u64;
        out.write_all(&c).await.map_err(|e| anyhow!("cannot store the file: {e}"))?;
    }
    if head.len() < 8 {
        return Err(anyhow!("not_evtx: this is not a Windows event log (.evtx) file"));
    }
    if n != size {
        return Err(anyhow!("interrupted: {n} of {size} bytes arrived"));
    }
    out.flush().await.map_err(|e| anyhow!("cannot store the file: {e}"))?;
    drop(out);
    up.commit(id, &part, &to)?;
    Ok(n)
}

/// A file as a stream of chunks (no extra dependency for tokio-util).
fn tokio_util_compat_stream(f: tokio::fs::File) -> impl futures_util::Stream<Item = std::io::Result<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    futures_util::stream::unfold(f, |mut f| async move {
        let mut buf = vec![0u8; 256 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(buf), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    })
}

async fn control(State(sv): State<Arc<Server>>, AxPath(what): AxPath<String>, headers: HeaderMap) -> Response<Body> {
    let ok = headers.get("x-hg-control").and_then(|v| v.to_str().ok()).map(|v| ct_eq(v.as_bytes(), sv.control_secret.as_bytes())).unwrap_or(false);
    if !ok || !sv.host_ok(&headers) || headers.contains_key(header::ORIGIN) {
        return unauthorized("control");
    }
    match what.as_str() {
        "ping" => json_resp(StatusCode::OK, json!({"pid": std::process::id(), "port": sv.port, "clients": sv.clients(), "uptime_s": sv.uptime().as_secs()})),
        "open" => json_resp(StatusCode::OK, json!({"url": sv.launch_url("/")})),
        "quit" => {
            let sv2 = sv.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                sv2.stop();
            });
            json_resp(StatusCode::OK, json!({"ok": true}))
        }
        _ => json_resp(StatusCode::NOT_FOUND, json!({"error": "unknown"})),
    }
}

async fn fallback(State(sv): State<Arc<Server>>, req: Request<Body>) -> impl IntoResponse {
    // OPTIONS (CORS preflight) and everything unknown: refused, without CORS headers
    if req.method() == Method::OPTIONS {
        return json_resp(StatusCode::FORBIDDEN, json!({"error": "cross-origin requests are not accepted"}));
    }
    if req.method() == Method::GET {
        return index(State(sv), req.headers().clone()).await;
    }
    json_resp(StatusCode::NOT_FOUND, json!({"error": "not found"}))
}

/// Bind 127.0.0.1:<port> (0: any free port), falling back to a free port when a fixed one is taken.
pub async fn bind(port: u16) -> Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => Ok(l),
        Err(e) if port != 0 => {
            log::warn!(target: "hayabusa_gui", "port {port} is taken ({e}); using a free port");
            Ok(tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?)
        }
        Err(e) => Err(anyhow!("cannot listen on 127.0.0.1: {e}")),
    }
}

/// Bind a given address (a container's own network interface). The port is fixed here: whoever publishes it relies on
/// it, so a taken port is an error instead of a fallback to another one.
pub async fn bind_to(ip: std::net::IpAddr, port: u16) -> Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind((ip, port)).await.map_err(|e| anyhow!("cannot listen on {ip}:{port}: {e}"))
}

/// Serve until stopped ("Quit", the tray icon, idle exit). `ready` is called once listening.
pub async fn serve(st: Arc<AppState>, opts: Options, listener: tokio::net::TcpListener, ready: impl FnOnce(Arc<Server>) + Send + 'static) -> Result<()> {
    let port = listener.local_addr()?.port();
    let addr = Addresses::new(port, opts.public_url.as_deref())?;
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let sv = Arc::new(Server {
        port,
        token: random_hex(32),
        control_secret: opts.control_secret.clone(),
        codes: Mutex::new(HashMap::new()),
        downloads: Mutex::new(HashMap::new()),
        clients: AtomicUsize::new(0),
        last_client_change: Mutex::new(Instant::now()),
        shutdown: tx,
        assets: opts.assets,
        addr,
        signin_command: opts.signin_command.clone(),
        started: Instant::now(),
        st: st.clone(),
    });
    *st.server_info.write() = json!({"port": port, "url": format!("{}/", sv.addr.base), "signin_command": opts.signin_command, "started": soc_core::util::now_iso(), "pid": std::process::id()});
    {
        let sv2 = sv.clone();
        *st.quit.lock() = Some(Box::new(move || {
            let sv3 = sv2.clone();
            std::thread::spawn(move || {
                // let the answer reach the browser first
                std::thread::sleep(Duration::from_millis(300));
                sv3.stop();
            });
        }));
    }
    if let Some(idle) = opts.idle_exit {
        let sv2 = sv.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                let busy = sv2.st.progress.lock().running || sv2.st.case.read().as_ref().map(|c| c.discover_state.lock().running).unwrap_or(false) || sv2.st.intel.lock().running;
                if sv2.clients() == 0 && !busy && sv2.last_client_change.lock().elapsed() >= idle {
                    log::info!(target: "hayabusa_gui", "no browser window for {} min: exiting", idle.as_secs() / 60);
                    sv2.stop();
                    break;
                }
            }
        });
    }
    let app = Router::new()
        .route("/", get(index))
        .route("/auth", get(auth))
        .route("/assets/{*path}", get(static_file))
        .route("/api/_events", get(events))
        .route("/api/{method}", post(api).fallback(|| async { json_resp(StatusCode::METHOD_NOT_ALLOWED, json!({"error": "use POST"})) }))
        .route("/upload/{id}/{*path}", post(upload))
        .route("/dl/{id}", get(download))
        .route("/__control/{what}", post(control))
        .route("/{name}", get(root_file))
        .fallback(fallback)
        .layer(axum::extract::DefaultBodyLimit::max(64 << 20))
        .with_state(sv.clone());
    log::info!(target: "hayabusa_gui", "listening on port {port}");
    ready(sv.clone());
    let mut stopped = sv.shutdown.subscribe();
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .into_future();
    // Quit must always end the process: connections still busy 5 s after stopping (a download, a slow answer) are
    // closed by dropping the server.
    tokio::select! {
        r = server => r?,
        _ = async {
            let _ = stopped.wait_for(|stop| *stop).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        } => log::warn!(target: "hayabusa_gui", "connections still open 5 s after stopping: closed"),
    }
    Ok(())
}

/// Where settings and data live: HAYABUSA_GUI_HOME (portable / tests / container) or %APPDATA% / %LOCALAPPDATA%
/// (Linux: ~/.config and ~/.local/share).
pub fn settings_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HAYABUSA_GUI_HOME") {
        return PathBuf::from(h).join("settings");
    }
    user_dir("APPDATA", "XDG_CONFIG_HOME", ".config").join("soc-tool")
}
pub fn data_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HAYABUSA_GUI_HOME") {
        return PathBuf::from(h).join("data");
    }
    user_dir("LOCALAPPDATA", "XDG_DATA_HOME", ".local/share").join("soc-tool")
}
fn user_dir(windows: &str, xdg: &str, under_home: &str) -> PathBuf {
    let set = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) { set(windows) } else { set(xdg).or_else(|| set("HOME").map(|h| h.join(under_home))) }.unwrap_or_else(|| ".".into())
}

/// A minimal file logger (method names and timings only; never parameters, tokens or launch codes).
pub struct FileLogger {
    file: Mutex<Option<std::fs::File>>,
}
impl log::Log for FileLogger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Warn || m.target() == "hayabusa_gui"
    }
    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        if let Some(f) = self.file.lock().as_mut() {
            use std::io::Write;
            let _ = writeln!(f, "{} {:<5} {}", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"), r.level(), redact_paths(&r.args().to_string()));
        }
    }
    fn flush(&self) {}
}

/// Folder and file names can name a client (case folders, evidence): a warning that quotes a path (`D:\cases\X\...`,
/// `\\server\share\...`, `/cases/X/...`) is logged with `<path>` in its place.
pub fn redact_paths(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let drive = i + 2 < b.len() && b[i].is_ascii_alphabetic() && b[i + 1] == b':' && (b[i + 2] == b'\\' || b[i + 2] == b'/') && (i == 0 || !b[i - 1].is_ascii_alphanumeric());
        let unc = i + 1 < b.len() && b[i] == b'\\' && b[i + 1] == b'\\';
        // a Linux path: a slash that starts a word (not the one in "n/a" or "1/2")
        let unix = b[i] == b'/' && i + 1 < b.len() && !b[i + 1].is_ascii_whitespace() && (i == 0 || matches!(b[i - 1], b' ' | b'"' | b'\'' | b'(' | b'=' | b'\t' | b'\n'));
        if drive || unc || unix {
            out.push_str("<path>");
            // a path may contain spaces: it ends at a quote, a line break, ", ", ": ", " (" or " failed"
            while i < b.len() {
                let rest = &s[i..];
                if matches!(b[i], b'"' | b'\'' | b'\n' | b'\t') || rest.starts_with(", ") || rest.starts_with(": ") || rest.starts_with(" (") || rest.starts_with(" failed") {
                    break;
                }
                i += 1;
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn paths_are_redacted() {
        assert_eq!(super::redact_paths(r"journal compaction of D:\cases\Acme Corp.case\case.sqlite failed: busy"), "journal compaction of <path> failed: busy");
        assert_eq!(super::redact_paths(r"detections index: open D:\x y\discover\b1: Access is denied"), "detections index: open <path>: Access is denied");
        assert_eq!(super::redact_paths(r#"open "C:\x\y.evtx": denied"#), "open \"<path>\": denied");
        assert_eq!(super::redact_paths(r"\\srv\share\a b.txt: gone"), "<path>: gone");
        assert_eq!(super::redact_paths("api discover.search ok 12 ms"), "api discover.search ok 12 ms");
        assert_eq!(super::redact_paths("ratio 3:4 kept"), "ratio 3:4 kept");
        assert_eq!(super::redact_paths("journal compaction of /cases/Acme Corp.case/case.sqlite failed: busy"), "journal compaction of <path> failed: busy");
        assert_eq!(super::redact_paths(r#"open "/evidence/Acme/x.evtx": denied"#), "open \"<path>\": denied");
        assert_eq!(super::redact_paths("n/a, 1/2 done"), "n/a, 1/2 done");
    }
    #[test]
    fn allowed_addresses() {
        use super::Addresses;
        let has = |a: &Addresses, h: &str| a.hosts.iter().any(|x| x == h);
        let a = Addresses::new(8765, None).unwrap();
        assert_eq!((a.base.as_str(), a.secure, a.hosts.len(), a.origins.len()), ("http://127.0.0.1:8765", false, 2, 2));
        // another published port, reached through an SSH tunnel under either name
        let a = Addresses::new(8765, Some("http://localhost:9000/")).unwrap();
        assert_eq!(a.base, "http://localhost:9000");
        assert!(has(&a, "localhost:9000") && has(&a, "127.0.0.1:9000") && a.origins.contains(&"http://127.0.0.1:9000".to_string()));
        // behind an HTTPS proxy: the default port is not part of Host
        let a = Addresses::new(8765, Some("https://Logs.Example.org:443")).unwrap();
        assert_eq!(a.base, "https://logs.example.org");
        assert!(a.secure && has(&a, "logs.example.org") && !has(&a, "example.org"));
        assert!(!a.origins.contains(&"http://logs.example.org".to_string()));
        for bad in ["logs.example.org", "ftp://x", "https://", "https://x/path", "https://user@x"] {
            assert!(Addresses::new(1, Some(bad)).is_err(), "{bad}");
        }
    }
}
pub fn init_logging(dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(dir);
    let p = dir.join("hayabusa-gui.log");
    // one previous log is kept; logs over 5 MB start over
    if std::fs::metadata(&p).map(|m| m.len() > 5 << 20).unwrap_or(false) {
        let _ = std::fs::rename(&p, dir.join("hayabusa-gui.old.log"));
    }
    let f = std::fs::OpenOptions::new().create(true).append(true).open(&p).ok();
    let logger: &'static FileLogger = Box::leak(Box::new(FileLogger { file: Mutex::new(f) }));
    if log::set_logger(logger).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
}
