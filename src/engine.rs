//! Command-execution engine: a faithful port of scythe_server.py's
//! EnhancedCommandExecutor, ScytheCache, TelemetryCollector and ProcessManager.
//!
//! Every tool endpoint ultimately builds a shell command string and runs it
//! through [`execute_command`], which shells out, captures stdout/stderr/exit
//! code, enforces a timeout, caches successful results and records telemetry.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Default per-command timeout, in seconds (COMMAND_TIMEOUT = 300 upstream).
pub const COMMAND_TIMEOUT: u64 = 300;
/// Cache capacity (CACHE_SIZE = 1000 upstream).
pub const CACHE_SIZE: usize = 1000;
/// Cache entry time-to-live, in seconds (CACHE_TTL = 3600 upstream).
pub const CACHE_TTL: u64 = 3600;

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// The JSON result of running a command. Field names match the upstream
/// dictionary exactly, so existing clients and the MCP layer see the same shape.
#[derive(Debug, Clone, Serialize)]
pub struct CommandResult {
    pub stdout: String,
    pub stderr: String,
    pub return_code: i32,
    pub success: bool,
    pub timed_out: bool,
    pub partial_results: bool,
    pub execution_time: f64,
    pub timestamp: String,
}

impl CommandResult {
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or_else(|_| json!({}))
    }
}

// ─── Telemetry ──────────────────────────────────────────────────────────────

#[derive(Default)]
struct TelemetryInner {
    commands_executed: u64,
    successful_commands: u64,
    failed_commands: u64,
    total_execution_time: f64,
}

pub struct Telemetry {
    inner: Mutex<TelemetryInner>,
    start_time: f64,
}

impl Telemetry {
    fn new() -> Self {
        Self {
            inner: Mutex::new(TelemetryInner::default()),
            start_time: now_secs(),
        }
    }

    fn record(&self, success: bool, execution_time: f64) {
        let mut t = self.inner.lock().unwrap();
        t.commands_executed += 1;
        if success {
            t.successful_commands += 1;
        } else {
            t.failed_commands += 1;
        }
        t.total_execution_time += execution_time;
    }

    /// Telemetry stats plus live system metrics, matching `/api/telemetry`.
    pub fn stats(&self) -> Value {
        let t = self.inner.lock().unwrap();
        let uptime = now_secs() - self.start_time;
        let success_rate = if t.commands_executed > 0 {
            t.successful_commands as f64 / t.commands_executed as f64 * 100.0
        } else {
            0.0
        };
        let avg = if t.commands_executed > 0 {
            t.total_execution_time / t.commands_executed as f64
        } else {
            0.0
        };
        json!({
            "uptime_seconds": uptime,
            "commands_executed": t.commands_executed,
            "success_rate": format!("{:.1}%", success_rate),
            "average_execution_time": format!("{:.2}s", avg),
            "system_metrics": system_metrics(),
        })
    }
}

/// CPU / memory / disk / network snapshot, matching `get_system_metrics`.
/// sysinfo's collectors can fail; missing metrics report as 0.
pub fn system_metrics() -> Value {
    use sysinfo::{Disks, Networks, System};
    let (mut cpu, mut mem) = (0.0f32, 0.0f64);
    if let Ok(mut sys) = System::new() {
        sys.refresh_cpu_usage();
        std::thread::sleep(Duration::from_millis(200));
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        cpu = sys.global_cpu_usage();
        if sys.total_memory() > 0 {
            mem = sys.used_memory() as f64 / sys.total_memory() as f64 * 100.0;
        }
    }
    let disk_usage = Disks::new_with_refreshed_list()
        .ok()
        .and_then(|disks| {
            disks
                .iter()
                .find(|d| d.mount_point() == std::path::Path::new("/"))
                .map(|d| {
                    let total = d.total_space();
                    if total > 0 {
                        (total - d.available_space()) as f64 / total as f64 * 100.0
                    } else {
                        0.0
                    }
                })
        })
        .unwrap_or(0.0);
    let (mut rx, mut tx) = (0u64, 0u64);
    if let Ok(networks) = Networks::new_with_refreshed_list() {
        for data in networks.values() {
            rx += data.total_received();
            tx += data.total_transmitted();
        }
    }
    json!({
        "cpu_percent": cpu,
        "memory_percent": mem,
        "disk_usage": disk_usage,
        "network_io": { "bytes_recv": rx, "bytes_sent": tx },
    })
}

// ─── Cache ──────────────────────────────────────────────────────────────────

struct CacheEntry {
    timestamp: f64,
    result: CommandResult,
}

struct CacheInner {
    map: HashMap<String, CacheEntry>,
    order: Vec<String>, // LRU order, oldest first
    hits: u64,
    misses: u64,
    evictions: u64,
}

pub struct Cache {
    inner: Mutex<CacheInner>,
    max_size: usize,
    ttl: u64,
}

impl Cache {
    fn new() -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                map: HashMap::new(),
                order: Vec::new(),
                hits: 0,
                misses: 0,
                evictions: 0,
            }),
            max_size: CACHE_SIZE,
            ttl: CACHE_TTL,
        }
    }

    fn get(&self, command: &str) -> Option<CommandResult> {
        let mut c = self.inner.lock().unwrap();
        if let Some(entry) = c.map.get(command) {
            if now_secs() - entry.timestamp <= self.ttl as f64 {
                let result = entry.result.clone();
                c.hits += 1;
                c.order.retain(|k| k != command);
                c.order.push(command.to_string());
                return Some(result);
            }
            c.map.remove(command);
            c.order.retain(|k| k != command);
        }
        c.misses += 1;
        None
    }

    fn set(&self, command: &str, result: CommandResult) {
        let mut c = self.inner.lock().unwrap();
        while c.map.len() >= self.max_size && !c.order.is_empty() {
            let oldest = c.order.remove(0);
            c.map.remove(&oldest);
            c.evictions += 1;
        }
        c.map.insert(
            command.to_string(),
            CacheEntry {
                timestamp: now_secs(),
                result,
            },
        );
        c.order.retain(|k| k != command);
        c.order.push(command.to_string());
    }

    pub fn clear(&self) {
        let mut c = self.inner.lock().unwrap();
        c.map.clear();
        c.order.clear();
    }

    pub fn stats(&self) -> Value {
        let c = self.inner.lock().unwrap();
        let total = c.hits + c.misses;
        let hit_rate = if total > 0 {
            c.hits as f64 / total as f64 * 100.0
        } else {
            0.0
        };
        json!({
            "hits": c.hits,
            "misses": c.misses,
            "evictions": c.evictions,
            "size": c.map.len(),
            "max_size": self.max_size,
            "hit_rate": format!("{:.1}%", hit_rate),
        })
    }
}

// ─── Process registry ─────────────────────────────────────────────────────────

#[derive(Clone, Serialize)]
pub struct ProcInfo {
    pub pid: i32,
    pub command: String,
    pub start_time: f64,
    pub status: String,
}

pub struct ProcessRegistry {
    inner: Mutex<HashMap<i32, ProcInfo>>,
}

impl ProcessRegistry {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn register(&self, pid: i32, command: &str) {
        self.inner.lock().unwrap().insert(
            pid,
            ProcInfo {
                pid,
                command: command.to_string(),
                start_time: now_secs(),
                status: "running".into(),
            },
        );
    }

    fn cleanup(&self, pid: i32) {
        self.inner.lock().unwrap().remove(&pid);
    }

    pub fn list(&self) -> Vec<ProcInfo> {
        self.inner.lock().unwrap().values().cloned().collect()
    }

    pub fn get(&self, pid: i32) -> Option<ProcInfo> {
        self.inner.lock().unwrap().get(&pid).cloned()
    }

    pub fn set_status(&self, pid: i32, status: &str) {
        if let Some(p) = self.inner.lock().unwrap().get_mut(&pid) {
            p.status = status.to_string();
        }
    }
}

// ─── Global engine state ───────────────────────────────────────────────────

pub struct Engine {
    pub cache: Cache,
    pub telemetry: Telemetry,
    pub processes: ProcessRegistry,
    active_count: AtomicU64,
}

impl Engine {
    pub fn new() -> Self {
        Self {
            cache: Cache::new(),
            telemetry: Telemetry::new(),
            processes: ProcessRegistry::new(),
            active_count: AtomicU64::new(0),
        }
    }

    pub fn active_processes(&self) -> u64 {
        self.active_count.load(Ordering::Relaxed)
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

/// Run a shell command through the engine. Mirrors upstream `execute_command`:
/// consult the cache, run via the shell with a timeout, record telemetry, and
/// cache successful results. `success` is true on exit 0, or on timeout when
/// there is partial output.
pub async fn execute_command(engine: &Engine, command: &str, use_cache: bool) -> CommandResult {
    execute_command_timeout(engine, command, use_cache, COMMAND_TIMEOUT).await
}

pub async fn execute_command_timeout(
    engine: &Engine,
    command: &str,
    use_cache: bool,
    timeout: u64,
) -> CommandResult {
    if use_cache {
        if let Some(cached) = engine.cache.get(command) {
            return cached;
        }
    }

    let start = Instant::now();
    tracing::info!("🚀 EXECUTING: {command}");

    let mut child = match Command::new("sh")
        .arg("-c")
        .arg(command)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return CommandResult {
                stdout: String::new(),
                stderr: format!("failed to spawn command: {e}"),
                return_code: -1,
                success: false,
                timed_out: false,
                partial_results: false,
                execution_time: start.elapsed().as_secs_f64(),
                timestamp: chrono::Local::now().to_rfc3339(),
            };
        }
    };

    let pid = child.id().map(|p| p as i32).unwrap_or(-1);
    if pid >= 0 {
        engine.processes.register(pid, command);
    }
    engine.active_count.fetch_add(1, Ordering::Relaxed);

    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let mut obuf: Vec<u8> = Vec::new();
    let mut ebuf: Vec<u8> = Vec::new();

    // Read both pipes and reap the child under ONE timeout. `read` is
    // cancellation-safe and we append only completed chunks, so partial output
    // survives a timeout; reading in the same loop as `wait()` avoids the
    // pipe-buffer deadlock (a full stderr stalling the process while we block on
    // stdout). Crucially the timeout spans the whole loop, not just `wait()`: a
    // command whose shell exits while a backgrounded descendant keeps the pipe
    // open can't then hold the request past the deadline — the loop only ends on
    // its own when the process is gone AND both pipes have hit EOF.
    let collect = async {
        let mut out_open = out.is_some();
        let mut err_open = err.is_some();
        let mut exited = false;
        let mut code = -1;
        let mut ochunk = [0u8; 8192];
        let mut echunk = [0u8; 8192];
        loop {
            tokio::select! {
                r = async { out.as_mut().unwrap().read(&mut ochunk).await }, if out_open => {
                    match r {
                        Ok(0) | Err(_) => out_open = false,
                        Ok(n) => obuf.extend_from_slice(&ochunk[..n]),
                    }
                }
                r = async { err.as_mut().unwrap().read(&mut echunk).await }, if err_open => {
                    match r {
                        Ok(0) | Err(_) => err_open = false,
                        Ok(n) => ebuf.extend_from_slice(&echunk[..n]),
                    }
                }
                s = child.wait(), if !exited => {
                    exited = true;
                    code = s.map(|st| st.code().unwrap_or(-1)).unwrap_or(-1);
                }
            }
            if exited && !out_open && !err_open {
                break;
            }
        }
        code
    };

    // Bind the result before matching so the `collect` future (and its borrow of
    // `child`) is dropped here, freeing `child` for the kill below.
    let outcome = tokio::time::timeout(Duration::from_secs(timeout), collect).await;
    let mut timed_out = false;
    let mut return_code: i32;
    match outcome {
        Ok(code) => return_code = code,
        Err(_) => {
            // Timed out: kill the shell and keep whatever was already read.
            timed_out = true;
            return_code = -1;
            let _ = child.kill().await;
        }
    }

    let stdout_data = String::from_utf8_lossy(&obuf).into_owned();
    let stderr_data = String::from_utf8_lossy(&ebuf).into_owned();

    if pid >= 0 {
        engine.processes.cleanup(pid);
    }
    engine.active_count.fetch_sub(1, Ordering::Relaxed);

    let execution_time = start.elapsed().as_secs_f64();
    let has_output = !stdout_data.is_empty() || !stderr_data.is_empty();
    let success = if timed_out {
        has_output
    } else {
        return_code == 0
    };
    if timed_out {
        return_code = -1;
    }
    engine.telemetry.record(success, execution_time);

    let result = CommandResult {
        stdout: stdout_data,
        stderr: stderr_data,
        return_code,
        success,
        timed_out,
        partial_results: timed_out && has_output,
        execution_time,
        timestamp: chrono::Local::now().to_rfc3339(),
    };

    if use_cache && result.success {
        engine.cache.set(command, result.clone());
    }
    result
}
