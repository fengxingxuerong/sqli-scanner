// SQL 注入检测工具桌面壳（Tauri v2）
// 职责：启动本地 Node 检测引擎（sidecar，监听 127.0.0.1:4567）+ 加载前端窗口
// P0-7：应用退出时 kill sidecar，避免僵尸进程；初始化 dialog/fs 插件供前端使用

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// [打包修复] Tauri v2 把 emit 移入 `Emitter` trait，必须显式导入（v1 在 AppHandle 固有方法上）
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

// [D416] 托盘后台常驻：
//   · 关窗只隐藏到托盘（扫描继续跑），真正退出走托盘菜单「退出」或显式 SQLI_CLOSE_EXITS=1；
//   · 扫描进行中从托盘退出时弹确认框，避免误杀长扫描；
//   · 退出前通知引擎先落盘进行中的 sqlmap 快照，再结束 sidecar。
static EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);

struct ScanActive(AtomicBool);

// 子进程句柄（用于停止 sidecar）。
// generation 标识「这是第几次拉起的引擎」：旧引擎退出事件晚到时不能清掉新引擎的句柄/状态。
#[derive(Default)]
struct EngineChildState {
    child: Option<CommandChild>,
    generation: u64,
}

struct EngineChild(std::sync::Mutex<EngineChildState>);

static NEXT_ENGINE_GENERATION: AtomicU64 = AtomicU64::new(1);

/// [DESKTOP-ROBUST] 引擎实连信息：端口、一次性 token、启动错误与所属 generation。
/// 旧实现是 `(u16, String)` 且 spawn 时同步阻塞等 token 最多 5 秒：
///   · setup 阶段被拖住，慢机器/失败场景下窗口迟迟不出现（白屏）；
///   · sidecar 构造/拉起失败只发 engine-exit 事件，前端挂载晚于该事件时完全收不到，
///     门禁轮询 12s 后仍以默认相对 base 渲染 ⇒ 整个界面所有请求打到 tauri.localhost 报 404。
/// 现在改为：spawn 立即返回、token 由后台任务异步回填，失败把原因写进 error 供前端读取。
#[derive(Clone, Default)]
struct EngineStatus {
    port: u16,
    token: String,
    error: Option<String>,
    generation: u64,
}

struct EngineInfo(std::sync::Mutex<EngineStatus>);

/// 从 sidecar 的 stdout 输出块中解析 `ENGINE_TOKEN=<hex>`（逐行匹配，日志与 token 可混排）。
fn parse_engine_token(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("ENGINE_TOKEN=")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    })
}

fn set_engine_status(app: &tauri::AppHandle, status: EngineStatus) {
    if let Some(state) = app.try_state::<EngineInfo>() {
        if let Ok(mut guard) = state.0.lock() {
            *guard = status;
        }
    }
}

/// [DATADIR-SHELL 2026-11-05] 计算 sidecar 的台账目录（纯函数，便于 `#[cfg(test)]` 断言）。
///
/// 分工：引擎侧已有 `--data-dir > SQLI_LEDGER_DIR > 形态默认` 的完整优先级链，壳**只负责
/// 把变量递下去**，不重复实现判定。桌面形态下引擎的 exe 位于安装目录（Program Files 等
/// 不可写位置），形态默认值会写失败，故壳显式给出可写位置。
///
/// 优先级：
///   ① `user_set`（父进程已有 `SQLI_LEDGER_DIR`）—— 用户显式设置优先沿用，绝不覆盖；
///   ② `%LOCALAPPDATA%\sqli-scanner`；
///   ③ `<exe 目录>\data`（兜底：LOCALAPPDATA 取不到时）。
fn ledger_dir_from(
    user_set: Option<String>,
    local_appdata: Option<String>,
    exe_dir: Option<String>,
) -> Option<String> {
    if let Some(v) = user_set {
        if !v.trim().is_empty() {
            return Some(v);
        }
    }
    if let Some(base) = local_appdata {
        if !base.trim().is_empty() {
            return Some(
                std::path::Path::new(&base)
                    .join("sqli-scanner")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    exe_dir.map(|d| {
        std::path::Path::new(&d)
            .join("data")
            .to_string_lossy()
            .into_owned()
    })
}

/// 读取本机环境并落日志（真正的 `env()` 调用在同名决策之后由 spawn_engine 完成）。
fn ledger_dir_for_sidecar() -> Option<String> {
    let user = std::env::var("SQLI_LEDGER_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let local_appdata = std::env::var("LOCALAPPDATA").ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()));
    let value = ledger_dir_from(user.clone(), local_appdata.clone(), exe_dir);
    match (&user, &local_appdata) {
        (Some(_), _) => println!("[引擎] 沿用父进程已设置的 SQLI_LEDGER_DIR（不覆盖）"),
        (None, Some(_)) => println!("[引擎] 台账目录：{:?}", value),
        (None, None) => eprintln!(
            "[引擎] 未取到 LOCALAPPDATA，台账目录退到 exe 同目录 data：{:?}",
            value
        ),
    }
    value
}

// [A3 2026-09-17] 引擎实连信息见顶部 EngineStatus：端口被占则换空闲端口；
// token 由引擎（Node crypto）生成后经 stdout 回传，壳再异步回填给前端。

/// 选择引擎监听端口：优先 4567（便于人工排查），被占用则退回系统分配的空闲端口。
/// 说明：bind→drop 之间存在极短的 TOCTOU 窗口，命中时 sidecar 会启动失败，
/// 由前端「重启引擎」按钮重试（比让整个应用 panic 可控）。
/// ⚠ 端口可变动的三处出口必须同步：本函数、`tauri.conf.json` 的 CSP
/// `connect-src`（已放宽为 `http://127.0.0.1:*`，一次性 token 仍是使用门槛）、
/// 以及前端拼 URL 的地方必须走 `getApiBase()` 而非编译期 `API_BASE`
/// —— 断链判据见 `src/tests/desktopRuntimeBase.test.tsx`。
fn pick_engine_port() -> u16 {
    if TcpListener::bind("127.0.0.1:4567").is_ok() {
        return 4567;
    }
    match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l.local_addr().map(|a| a.port()).unwrap_or(4567),
        Err(_) => 4567,
    }
}

/// 记录启动失败并通知前端（构造/spawn 失败没有进程可退出，仍走同一事件契约）。
fn report_engine_failure(app: &tauri::AppHandle, message: String) {
    eprintln!("[引擎] {}", message);
    set_engine_status(
        app,
        EngineStatus {
            error: Some(message.clone()),
            ..EngineStatus::default()
        },
    );
    let _ = app.emit(
        "engine-exit",
        serde_json::json!({ "code": null, "signal": null, "error": message }),
    );
}

// 启动/重启本地 Node 检测引擎（sidecar）
// 可重入：若旧句柄仍在，先 kill 再写入新句柄（不二次 manage 覆盖丢句柄）
// [A3] 全路径免 panic：构造/spawn 失败只记录错误并广播 engine-exit，由前端提供重试入口。
// [D83] **幂等**：已有在跑的 sidecar 时直接返回，不再 kill 旧的再拉新的。
// [DESKTOP-ROBUST] 不再同步等 token（旧实现最多阻塞 setup 5 秒）：spawn 后立即返回，
// token 由后台任务异步回填到 EngineStatus，前端轮询 get_engine_info 即可拿到。
fn spawn_engine(app: &tauri::AppHandle) {
    if let Some(state) = app.try_state::<EngineChild>() {
        if let Ok(guard) = state.0.lock() {
            if guard.child.is_some() {
                println!("[引擎] sidecar 已在运行，跳过重复启动");
                return;
            }
        }
    }

    let port = pick_engine_port();
    let generation = NEXT_ENGINE_GENERATION.fetch_add(1, Ordering::Relaxed);

    let cmd = match app.shell().sidecar("sqli-engine") {
        Ok(c) => c,
        Err(e) => {
            report_engine_failure(app, format!("构造 sidecar 失败：{}", e));
            return;
        }
    };

    // 注入引擎配置：端口 / 回环监听 / 一次性 token / 允许 Tauri WebView 的 origin / 版本
    // [D128] ENGINE_VERSION 取壳自己的 crate 版本（= tauri.conf.json = package.json，由
    // version:check 三处互校）：sidecar 即便不带 SEA 版本 asset 也不会谎报，
    // 是「内嵌版本」之外的第二道保险。
    // [DESKTOP-ROBUST] SQLI_PARENT_PID：壳崩溃/被强杀时 sidecar 可能成为孤儿进程，
    // 引擎侧父进程看门狗据此自行优雅退出（避免残留引擎占用端口与台账锁）。
    let cmd = cmd
        .env("HOST", "127.0.0.1")
        .env("PORT", port.to_string())
        .env("SCAN_API_TOKEN_EMIT", "1")
        .env("ENGINE_VERSION", env!("CARGO_PKG_VERSION"))
        .env("SQLI_PARENT_PID", std::process::id().to_string())
        .env(
            "ALLOWED_ORIGINS",
            "http://tauri.localhost,tauri://localhost",
        );

    // [DATADIR-SHELL 2026-11-05] 台账目录：桌面壳的 exe 装在 Program Files 等只读位置，
    // 引擎按形态默认会尝试写 `<exe 目录>/data/ledger` 而失败。这里显式递下 SQLI_LEDGER_DIR，
    // 优先级与日志在 ledger_dir_for_sidecar 内（用户已设置则原样沿用）。
    let cmd = match ledger_dir_for_sidecar() {
        Some(dir) => cmd.env("SQLI_LEDGER_DIR", dir),
        None => cmd,
    };

    let (mut rx, child) = match cmd.spawn() {
        Ok(v) => v,
        Err(e) => {
            report_engine_failure(app, format!("启动 sidecar 失败：{}", e));
            return;
        }
    };

    // 复用 run() 时注册的 EngineChild state：先 kill 残留旧进程，再写入新句柄
    if let Some(state) = app.try_state::<EngineChild>() {
        if let Ok(mut guard) = state.0.lock() {
            if let Some(old) = guard.child.take() {
                let _ = old.kill(); // 清理可能残留的旧进程
            }
            guard.child = Some(child);
            guard.generation = generation;
        }
    }

    // 先发布「端口已知、token 待回填」的中间态：前端看到 port>0/token 为空会继续轮询，
    // 不会把半就绪当成可用，也不会因为同步等待卡住窗口创建。
    set_engine_status(
        app,
        EngineStatus {
            port,
            token: String::new(),
            error: None,
            generation,
        },
    );
    println!("[引擎] sidecar 已拉起：127.0.0.1:{}（等待 token）", port);

    // [打包修复] spawn 闭包需 'static：先 clone AppHandle，避免借用逃逸（E0521）
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                CommandEvent::Stdout(line) => {
                    let text = String::from_utf8_lossy(&line);
                    // 同一块输出可能含多行（日志与 token 混排）→ 逐行匹配更稳
                    if let Some(token) = parse_engine_token(&text) {
                        if let Some(state) = app_handle.try_state::<EngineInfo>() {
                            if let Ok(mut guard) = state.0.lock() {
                                // 只接受当前 generation 的 token：旧引擎迟到输出不能覆盖新引擎
                                if guard.generation == generation {
                                    guard.token = token;
                                    guard.error = None;
                                }
                            }
                        }
                    }
                }
                CommandEvent::Stderr(line) => {
                    println!("[引擎] {}", String::from_utf8_lossy(&line));
                }
                // 引擎进程退出：向前端广播（前端 Snackbar 提示 + 重启按钮）
                CommandEvent::Terminated(payload) => {
                    println!("[引擎] 进程退出 code={:?}", payload.code);
                    // [D83] 清空「在跑」判据的两份状态：句柄清掉后 spawn_engine 才能重拉；
                    // EngineInfo 清掉后 get_engine_info 不会把已死引擎的旧端口/token 当就绪返回
                    // （否则前端的重连轮询会立刻拿到陈旧信息、误判重连成功）。
                    // generation 校验：旧引擎的退出事件不得清掉后来拉起的新引擎状态。
                    if let Some(state) = app_handle.try_state::<EngineChild>() {
                        if let Ok(mut guard) = state.0.lock() {
                            if guard.generation == generation {
                                guard.child = None;
                            }
                        }
                    }
                    if let Some(state) = app_handle.try_state::<EngineInfo>() {
                        if let Ok(mut guard) = state.0.lock() {
                            if guard.generation == generation {
                                *guard = EngineStatus::default();
                            }
                        }
                    }
                    let _ = app_handle.emit(
                        "engine-exit",
                        serde_json::json!({
                            "code": payload.code,
                            "signal": payload.signal.map(|s| s.to_string()),
                        }),
                    );
                }
                _ => {}
            }
        }
    });
}

// 供前端调用的「启动引擎」命令（桌面版：真正重新拉起 sidecar）
#[tauri::command]
fn start_engine(app: tauri::AppHandle) -> Result<String, String> {
    spawn_engine(&app);
    Ok("引擎已重新拉起".to_string())
}

// 供前端调用的「停止引擎」命令
#[tauri::command]
fn stop_engine(app: tauri::AppHandle) -> Result<String, String> {
    let stopped = if let Some(state) = app.try_state::<EngineChild>() {
        if let Ok(mut guard) = state.0.lock() {
            if let Some(child) = guard.child.take() {
                let _ = child.kill();
                true
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };
    if stopped {
        // 不等 Terminated 事件：立即清空实连信息，避免停止后仍拿到旧 port/token
        set_engine_status(&app, EngineStatus::default());
        Ok("已停止引擎".to_string())
    } else {
        Ok("引擎未在运行".to_string())
    }
}

// [A3 2026-09-17] 前端启动后先问一次实连信息：端口（可能非 4567）+ 一次性 token。
// 未拿到 port（0）表示引擎未就绪；error 非空表示上次拉起失败（前端直接展示原因）。
#[tauri::command]
fn get_engine_info(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let status = match app.try_state::<EngineInfo>() {
        Some(state) => match state.0.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => EngineStatus::default(),
        },
        None => EngineStatus::default(),
    };
    Ok(serde_json::json!({
        "port": status.port,
        "token": status.token,
        "error": status.error,
    }))
}

// [DESKTOP-ROBUST] 文件对话框默认目录：旧实现只传裸文件名，对话框落在进程 cwd
// （开发态是仓库目录，安装态常是只读的 Program Files）——用户既困惑又可能保存失败。
// 这里返回用户可写的下载目录（回退文档/主目录），由前端拼进 defaultPath。
#[tauri::command]
fn default_file_dir(app: tauri::AppHandle) -> Option<String> {
    let paths = app.path();
    for dir in [
        paths.download_dir().ok(),
        paths.document_dir().ok(),
        paths.home_dir().ok(),
    ]
    .into_iter()
    .flatten()
    {
        if dir.is_dir() {
            return Some(dir.to_string_lossy().into_owned());
        }
    }
    None
}

/// [D386-FIX] 桌面端复制日志：WebView2 的 navigator.clipboard.writeText 在无权限上下文
/// 会静默失败，document.execCommand('copy') 在本机也不落剪贴板。用 Win32 剪贴板 API
/// 直接写入（零新增依赖），前端 tauriBridge.copyText 优先走这里；非 Windows 返回 false
/// 让浏览器通道接管。
#[cfg(windows)]
fn copy_to_clipboard_win(text: &str) -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(h_wnd: *mut std::ffi::c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        fn CloseClipboard() -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut std::ffi::c_void;
        fn GlobalLock(h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        fn GlobalUnlock(h_mem: *mut std::ffi::c_void) -> i32;
        fn GlobalFree(h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }
    const GMEM_MOVEABLE: u32 = 0x0002;
    const CF_UNICODETEXT: u32 = 13;
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    unsafe {
        let handle = GlobalAlloc(GMEM_MOVEABLE, units.len() * std::mem::size_of::<u16>());
        if handle.is_null() {
            return false;
        }
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            GlobalFree(handle);
            return false;
        }
        std::ptr::copy_nonoverlapping(units.as_ptr(), ptr as *mut u16, units.len());
        GlobalUnlock(handle);
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            GlobalFree(handle);
            return false;
        }
        EmptyClipboard();
        let ok = !SetClipboardData(CF_UNICODETEXT, handle).is_null();
        CloseClipboard();
        // 成功时句柄归系统所有，不能在此释放；失败时自行回收。
        if !ok {
            GlobalFree(handle);
        }
        ok
    }
}

#[tauri::command]
fn copy_to_clipboard(text: String) -> Result<bool, String> {
    #[cfg(windows)]
    {
        Ok(copy_to_clipboard_win(&text))
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Ok(false)
    }
}

// [D386] 系统诊断中心：壳侧只返回状态/计数与语义化目录类型，绝不返回绝对路径或 token
// 原文（复制/导出的诊断信息还会在 frontend 再脱敏一次，双层保险）。

/// 诊断用数据目录（与 sidecar 台账目录同优先级，但不回传绝对路径）。
/// 返回 (目录, 语义类型：custom=SQLI_LEDGER_DIR / userData=LOCALAPPDATA / installDir=兜底)。
fn diagnostics_data_dir() -> (std::path::PathBuf, &'static str) {
    if let Some(v) = std::env::var("SQLI_LEDGER_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        return (std::path::PathBuf::from(v), "custom");
    }
    if let Some(base) = std::env::var("LOCALAPPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        return (std::path::Path::new(&base).join("sqli-scanner"), "userData");
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
    {
        return (dir.join("data"), "installDir");
    }
    (std::path::PathBuf::from("data"), "installDir")
}

/// 目录可写探测：写一个临时探针文件后删除（不修改任何业务数据）。
fn probe_writable(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".diag-write-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"ok") {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// 找到最近的已存在祖先目录（数据目录尚未创建时用它查磁盘空间）。
fn nearest_existing_dir(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut cur = dir;
    loop {
        if cur.exists() {
            return Some(cur.to_path_buf());
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => return None,
        }
    }
}

/// 磁盘空间（Windows：GetDiskFreeSpaceExW，零新增依赖）；返回 (可用字节, 总字节)。
#[cfg(windows)]
fn disk_space(dir: &std::path::Path) -> Option<(u64, u64)> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let (mut available, mut total, mut free) = (0u64, 0u64, 0u64);
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };
    if ok != 0 {
        Some((available, total))
    } else {
        None
    }
}

#[cfg(not(windows))]
fn disk_space(_dir: &std::path::Path) -> Option<(u64, u64)> {
    None
}

fn unix_ms(time: std::time::SystemTime) -> Option<u64> {
    time.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

/// 系统诊断快照（只含版本/状态/计数，不含路径与凭据）。
#[tauri::command]
fn get_desktop_diagnostics(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let (dir, scope) = diagnostics_data_dir();
    let writable = probe_writable(&dir);
    let (free_bytes, total_bytes) = nearest_existing_dir(&dir)
        .and_then(|existing| disk_space(&existing))
        .map_or((None, None), |(free, total)| (Some(free), Some(total)));
    let exe_build_ms = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::metadata(p).ok())
        .and_then(|m| m.modified().ok())
        .and_then(unix_ms);
    let engine = app.try_state::<EngineInfo>().and_then(|state| {
        state
            .0
            .lock()
            .ok()
            .map(|g| (g.port, !g.token.is_empty(), g.error.clone()))
    });
    let (port, token_ready, error) = match engine {
        Some((port, token_ready, error)) => (Some(port), token_ready, error),
        None => (None, false, Some("引擎状态不可用".to_string())),
    };
    Ok(serde_json::json!({
        "appVersion": env!("CARGO_PKG_VERSION"),
        "sourceRev": env!("SQLI_SOURCE_REV"),
        "exeBuildMs": exe_build_ms,
        "dataDir": {
            "scope": scope,
            "writable": writable,
            "freeBytes": free_bytes,
            "totalBytes": total_bytes,
        },
        "engine": {
            "port": port,
            "tokenReady": token_ready,
            "error": error,
        }
    }))
}

/// 读取日志尾部（从尾部最多 48KB / 200 行；中途截断时丢弃不完整的首行）。
fn read_log_tail(
    path: &std::path::Path,
    max_bytes: usize,
    max_lines: usize,
) -> Option<serde_json::Value> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    let read_len = size.min(max_bytes as u64) as usize;
    let mut file = std::fs::File::open(path).ok()?;
    if size > read_len as u64 {
        let _ = file.seek(SeekFrom::Start(size - read_len as u64));
    }
    let mut buf = vec![0u8; read_len];
    let n = file.read(&mut buf).ok()?;
    buf.truncate(n);
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let text = if size > read_len as u64 {
        raw.split_once('\n')
            .map_or(String::new(), |(_, rest)| rest.to_string())
    } else {
        raw
    };
    let lines: Vec<&str> = text.lines().collect();
    let tail = if lines.len() > max_lines {
        lines[lines.len() - max_lines..].join("\n")
    } else {
        lines.join("\n")
    };
    Some(serde_json::json!({
        "modifiedMs": meta.modified().ok().and_then(unix_ms),
        "sizeBytes": size,
        "tail": tail,
    }))
}

/// 读取已知诊断日志文件的尾部（内容交由前端统一脱敏后再展示/导出）。
#[tauri::command]
fn read_diagnostic_logs() -> Result<serde_json::Value, String> {
    let mut candidates: Vec<(String, std::path::PathBuf)> = Vec::new();
    if let Some(local) = std::env::var("LOCALAPPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        let base = std::path::Path::new(&local).join("sqli-scanner");
        candidates.push(("launcher.log".to_string(), base.join("launcher.log")));
        candidates.push((
            "engine.log".to_string(),
            base.join("logs").join("engine.log"),
        ));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push((
            "engine-cwd.log".to_string(),
            cwd.join("logs").join("engine.log"),
        ));
    }
    candidates.push((
        "engine-temp.log".to_string(),
        std::env::temp_dir().join("sqli-scanner").join("engine.log"),
    ));
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for (name, path) in candidates {
        let key = path.to_string_lossy().to_lowercase();
        if !seen.insert(key) {
            continue;
        }
        if let Some(info) = read_log_tail(&path, 48 * 1024, 200) {
            files.push(serde_json::json!({
                "name": name,
                "modifiedMs": info.get("modifiedMs").cloned().unwrap_or(serde_json::Value::Null),
                "sizeBytes": info.get("sizeBytes").cloned().unwrap_or(serde_json::Value::Null),
                "tail": info.get("tail").cloned().unwrap_or(serde_json::Value::Null),
            }));
        }
    }
    Ok(serde_json::json!({
        "generatedMs": unix_ms(std::time::SystemTime::now()),
        "files": files,
    }))
}

// [D416] 前端同步「是否有扫描在跑」：托盘退出确认框据此决定是否拦截。
#[tauri::command]
fn set_scan_active(active: bool, state: tauri::State<'_, ScanActive>) {
    state.0.store(active, Ordering::SeqCst);
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn is_scanning(app: &tauri::AppHandle) -> bool {
    app.try_state::<ScanActive>()
        .map(|s| s.0.load(Ordering::SeqCst))
        .unwrap_or(false)
}

// [D416] 退出前通知本地引擎优雅关闭：引擎收到请求后会先把进行中的 sqlmap 扫描
// 快照落盘、终止子进程，再退出（见 server/index.js 的 shutdown 流程）。
// 壳与 sidecar 同机回环、已知端口/token；用 std TcpStream 轻量 HTTP，不额外引依赖。
fn notify_engine_shutdown(app: &tauri::AppHandle) {
    let (port, token) = app
        .try_state::<EngineInfo>()
        .and_then(|s| s.0.lock().ok().map(|g| (g.port, g.token.clone())))
        .unwrap_or((0, String::new()));
    if port == 0 {
        return;
    }
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Duration;
    let addr: SocketAddr = match format!("127.0.0.1:{port}").parse() {
        Ok(a) => a,
        Err(_) => return,
    };
    let mut stream = match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(600)) {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let body = "{}";
    let req = format!(
        "POST /api/engine/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nx-api-token: {token}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return;
    }
    let mut resp = [0u8; 64];
    let _ = stream.read(&mut resp);
    // 给引擎一点时间写完快照并退出（其自身优雅关闭最长 10s，这里最多等 2s，超时仍由 Exit 强杀兜底）
    std::thread::sleep(Duration::from_millis(400));
}

// [D416] 托盘退出：扫描进行中先弹确认框（在独立线程调用阻塞对话框，避免主线程死锁）。
fn request_tray_quit(app: &tauri::AppHandle) {
    let app_handle = app.clone();
    let scanning = is_scanning(&app_handle);
    std::thread::spawn(move || {
        if scanning {
            let confirmed = app_handle
                .dialog()
                .message("当前有扫描任务正在运行。退出后将立即终止扫描，未完成的扫描只会保存当前已命中的快照。\n\n确定要退出吗？")
                .title("SQL 注入检测工具")
                .kind(MessageDialogKind::Warning)
                .buttons(MessageDialogButtons::OkCancel)
                .blocking_show();
            if !confirmed {
                return;
            }
        }
        EXIT_REQUESTED.store(true, Ordering::SeqCst);
        notify_engine_shutdown(&app_handle);
        app_handle.exit(0);
    });
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "tray_show", "显示主窗口", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])?;
    let mut builder = TrayIconBuilder::with_id("main-tray")
        .tooltip("SQL 注入检测工具（后台运行中）· 点击恢复窗口")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "tray_show" => show_main_window(app),
            "tray_quit" => request_tray_quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .manage(EngineChild(std::sync::Mutex::new(
            EngineChildState::default(),
        )))
        .manage(EngineInfo(std::sync::Mutex::new(EngineStatus::default())))
        .manage(ScanActive(AtomicBool::new(false)))
        .setup(|app| {
            // [D387] 窗口以隐藏态创建：验收自动化可设 SQLI_ACCEPTANCE_HIDDEN=1 让应用
            // 全程后台运行（不显示窗口、不抢用户前台）；正常启动则在 setup 立即显示并聚焦。
            let hidden = std::env::var("SQLI_ACCEPTANCE_HIDDEN")
                .map(|v| v == "1")
                .unwrap_or(false);
            if let Some(window) = app.get_webview_window("main") {
                if !hidden {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
                // [D416] 关闭主窗口改为隐藏到托盘（后台扫描不中断）；真正退出走托盘菜单。
                // 验收脚本可通过 SQLI_CLOSE_EXITS=1 保留「关窗即退出」语义。
                let close_exits = std::env::var("SQLI_CLOSE_EXITS")
                    .map(|v| v == "1")
                    .unwrap_or(false);
                let tray_window = window.clone();
                window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        if close_exits || EXIT_REQUESTED.load(Ordering::SeqCst) {
                            return;
                        }
                        api.prevent_close();
                        let _ = tray_window.hide();
                    }
                });
            }
            // [D416] 系统托盘常驻：左键恢复窗口，右键「显示主窗口 / 退出」
            setup_tray(app)?;
            // [D387] 验收模式自动退出（毫秒）：走 app.exit 正常退出路径，用于隐藏窗口的
            // 连续启停压测——隐藏窗口无 MainWindowHandle，外部无法用 CloseMainWindow 关闭。
            if hidden {
                if let Some(ms) = std::env::var("SQLI_ACCEPTANCE_EXIT_AFTER_MS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    let handle = app.handle().clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                        handle.exit(0);
                    });
                }
            }
            // 应用启动时拉起本地检测引擎
            spawn_engine(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_engine,
            stop_engine,
            get_engine_info,
            default_file_dir,
            copy_to_clipboard,
            get_desktop_diagnostics,
            read_diagnostic_logs,
            set_scan_active
        ])
        .build(tauri::generate_context!())
        .expect("构建 Tauri 应用失败");

    // P0-7：应用退出时确保 sidecar 进程被 kill，避免僵尸进程
    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Some(state) = app_handle.try_state::<EngineChild>() {
                if let Ok(mut guard) = state.0.lock() {
                    if let Some(child) = guard.child.take() {
                        let _ = child.kill();
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{ledger_dir_from, parse_engine_token};
    use std::path::Path;

    // [DATADIR-SHELL 2026-11-05] 不启 GUI 的运行时验证：直接断言壳要递下去的取值。
    // 覆盖优先级链的三档 + 空白值当未设置 + 全不可得时不注入。

    #[test]
    fn user_set_wins_and_is_not_overridden() {
        let got = ledger_dir_from(
            Some(r"D:\mine\ledger".to_string()),
            Some(r"C:\Users\u\AppData\Local".to_string()),
            Some(r"C:\Program Files\sqli".to_string()),
        );
        assert_eq!(got.as_deref(), Some(r"D:\mine\ledger"));
    }

    #[test]
    fn falls_to_local_appdata_sqli_scanner() {
        let got = ledger_dir_from(
            None,
            Some(r"C:\Users\u\AppData\Local".to_string()),
            Some(r"C:\Program Files\sqli".to_string()),
        );
        let want = Path::new(r"C:\Users\u\AppData\Local")
            .join("sqli-scanner")
            .to_string_lossy()
            .into_owned();
        assert_eq!(got.as_deref(), Some(want.as_str()));
    }

    #[test]
    fn falls_back_to_exe_dir_data_without_local_appdata() {
        let got = ledger_dir_from(None, None, Some(r"C:\Program Files\sqli".to_string()));
        let want = Path::new(r"C:\Program Files\sqli")
            .join("data")
            .to_string_lossy()
            .into_owned();
        assert_eq!(got.as_deref(), Some(want.as_str()));
    }

    #[test]
    fn blank_values_are_treated_as_unset() {
        let got = ledger_dir_from(
            Some("   ".to_string()),
            Some(String::new()),
            Some(r"C:\opt\sqli".to_string()),
        );
        let want = Path::new(r"C:\opt\sqli")
            .join("data")
            .to_string_lossy()
            .into_owned();
        assert_eq!(got.as_deref(), Some(want.as_str()));
    }

    #[test]
    fn nothing_available_means_no_injection() {
        // 完全不注入时由引擎按形态默认值处理，壳不猜路径
        assert_eq!(ledger_dir_from(None, None, None), None);
    }

    #[test]
    fn parses_token_from_mixed_stdout() {
        let block = "some log line\nENGINE_TOKEN=abc123\nanother line\n";
        assert_eq!(parse_engine_token(block).as_deref(), Some("abc123"));
        assert_eq!(
            parse_engine_token("  ENGINE_TOKEN= deadbeef  ").as_deref(),
            Some("deadbeef")
        );
    }

    #[test]
    fn ignores_non_token_or_empty_token_lines() {
        assert_eq!(parse_engine_token("ENGINE_TOKEN="), None);
        assert_eq!(parse_engine_token("ENGINE_TOKEN=   "), None);
        assert_eq!(parse_engine_token("listening on 4567"), None);
        assert_eq!(parse_engine_token(""), None);
    }
}
