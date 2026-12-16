// SQL 注入检测工具桌面壳（Tauri v2）
// 职责：启动本地 Node 检测引擎（sidecar，监听 127.0.0.1:4567）+ 加载前端窗口
// P0-7：应用退出时 kill sidecar，避免僵尸进程；初始化 dialog/fs 插件供前端使用

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};

// [打包修复] Tauri v2 把 emit 移入 `Emitter` trait，必须显式导入（v1 在 AppHandle 固有方法上）
use tauri::{Emitter, Manager};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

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
        .setup(|app| {
            // 应用启动时拉起本地检测引擎
            spawn_engine(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_engine,
            stop_engine,
            get_engine_info,
            default_file_dir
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
