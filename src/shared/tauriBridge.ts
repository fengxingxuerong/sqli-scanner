// Tauri 桥接：Web 版为 no-op；Tauri 版通过 @tauri-apps/api 与系统交互。
// 业务组件不感知差异，统一经本模块调用引擎启停与文件保存。
import type { DesktopDiagnostics, DiagnosticLogs } from './diagnostics';

let tauriAvailable = false;
try {
  // 仅在 Tauri 运行时（window 挂载 __TAURI_INTERNALS__）置为可用
  tauriAvailable =
    typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
} catch {
  tauriAvailable = false;
}

// [D81 热修] 我们自己的重启进行中标志：Rust start_engine 会 kill 旧 sidecar ⇒ 触发
// engine-exit 事件。若 engine-exit 处理器对此无条件再发起一次重启，就会
// 「重启→杀旧引擎→exit→重启→…」无限循环（实测：横幅永远停在「重连中」）。
// 该标志让处理器能区分「意外退出」与「我们自己重启的副作用」。
let engineRestarting = false;

// [DESKTOP-ROBUST] 最近一次引擎拉起失败的原因（Rust 侧 EngineStatus.error 透传），
// 供启动门禁 UI 展示；成功拿到实连信息后清空。
let lastEngineError = '';

// 并发合流：App 门禁与「开始扫描 / 续跑」可能同时调用 restartEngineAndApply，
// 旧实现各自 invoke start_engine + 各自轮询，重复打命令且互相覆盖 engineRestarting。
let engineApplyInFlight: Promise<{ port: number; token: string } | null> | null = null;

interface EngineInfoRaw {
  port?: number;
  token?: string;
  error?: string | null;
}

async function readEngineInfo(): Promise<{ port: number; token: string; error?: string } | null> {
  if (!tauriAvailable) return null;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    // invoke 的默认返回类型是 {} —— 原先靠 `as any` 抹平，改成显式泛型：
    // Rust 侧 get_engine_info 的返回形态在这里被写进类型，改壳不改这里就会编译不过。
    const info = await invoke<EngineInfoRaw | null>('get_engine_info');
    if (info && typeof info.port === 'number') {
      return {
        port: info.port,
        token: String(info.token || ''),
        error: info.error ? String(info.error) : undefined,
      };
    }
  } catch { /* 命令不存在（旧壳）或引擎未起 → 降级为默认端口 */ }
  return null;
}

/** 把默认文件名/目录拼到用户可写目录（Windows 反斜杠优先，兼容 `/` 结尾）。 */
function joinDir(dir: string, name: string): string {
  if (!dir) return name;
  const sep = dir.includes('\\') ? '\\' : '/';
  return dir.endsWith('\\') || dir.endsWith('/') ? `${dir}${name}` : `${dir}${sep}${name}`;
}

/** 取桌面壳给出的默认文件目录（下载 → 文档 → 主目录）；旧壳无此命令时返回空串。 */
async function defaultFileDir(): Promise<string> {
  if (!tauriAvailable) return '';
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    const dir = await invoke<string | null>('default_file_dir');
    return typeof dir === 'string' ? dir : '';
  } catch {
    return '';
  }
}

/** 把一次「确保引擎在线」流程收敛为单飞：成功落地 base/token 并返回信息，失败返回 null。 */
async function ensureEngineOnce(): Promise<{ port: number; token: string } | null> {
  const { invoke } = await import('@tauri-apps/api/core');
  const { setApiBase, setApiToken } = await import('./apiClient');
  const apply = (info: { port: number; token: string }) => {
    setApiBase(`http://127.0.0.1:${info.port}/api`);
    setApiToken(info.token);
    lastEngineError = '';
  };
  // ① 已在跑：直接落地返回，不碰引擎
  const current = await readEngineInfo();
  if (current && current.port > 0 && current.token) {
    apply(current);
    return current;
  }
  // ② 未就绪：拉起 + 有界轮询等新就绪信息
  engineRestarting = true;
  try {
    const startErr = await invoke('start_engine').then(
      () => '',
      (e: unknown) => (e instanceof Error ? e.message : String(e ?? 'start_engine failed')),
    );
    // 立即看一次：spawn 失败（error 非空）无需空等 12s 轮询；正常启动则立刻进入 500ms 轮询
    const immediate = await readEngineInfo();
    if (immediate && immediate.port > 0 && immediate.token) {
      apply(immediate);
      return immediate;
    }
    if (immediate?.error) {
      lastEngineError = immediate.error;
      return null;
    }
    if (startErr) lastEngineError = startErr;
    for (let i = 0; i < 24; i++) {
      await new Promise((r) => setTimeout(r, 500));
      const info = await readEngineInfo();
      if (info && info.port > 0 && info.token) {
        apply(info);
        return info;
      }
      if (info?.error) {
        lastEngineError = info.error;
        return null;
      }
    }
  } finally {
    engineRestarting = false;
  }
  return null;
}

function applyEngineWithFlight(): Promise<{ port: number; token: string } | null> {
  if (engineApplyInFlight) return engineApplyInFlight;
  engineApplyInFlight = ensureEngineOnce().finally(() => { engineApplyInFlight = null; });
  return engineApplyInFlight;
}

export const tauriBridge = {
  isTauri: tauriAvailable,

  // 监听引擎退出事件（Tauri 桌面版：Rust 侧 emit('engine-exit')）
  // Web 版为 no-op；Tauri 版注册监听器返回取消函数
  onEngineExit(callback: (payload: { code: number | null; signal: string | null; error?: string }) => void): (() => void) | null {
    if (!tauriAvailable) return null;
    let unlisten: (() => void) | null = null;
    let cancelled = false;
    // [DESKTOP-ROBUST] 清理可能早于 listen() 异步完成（React StrictMode 双挂载 / 页面快速切换）：
    // 旧实现在取消时 unlisten 仍为 null 直接跳过，随后注册成功的监听器永远泄漏，
    // 每次 engine-exit 会触发多次 recover（重复重启/横幅抖动）。
    import('@tauri-apps/api/event')
      .then(({ listen }) => listen<{ code: number | null; signal: string | null; error?: string }>('engine-exit', (event) => {
        callback(event.payload);
      }))
      .then((fn) => {
        if (cancelled) { fn(); return; }
        unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  },

  // [A3 2026-09-17] 读取 Rust 侧 sidecar 的实连信息：{ port, token, error? }
  // 桌面版引擎不再固定 4567（被占则用随机端口），且带一次性 token，
  // 前端必须向 Rust 询问后才能正确连接（Web 版返回 null，走同源 /api）。
  async getEngineInfo(): Promise<{ port: number; token: string; error?: string } | null> {
    return readEngineInfo();
  },

  // 启动本地引擎（Tauri 由 Rust 侧 sidecar 自动拉起；Web 版无需操作）
  async startEngine(): Promise<void> {
    if (!tauriAvailable) return;
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('start_engine').catch(() => undefined);
  },

  // [D81/D83] 确保引擎在线并把**当前**实连信息应用到 apiClient。
  // D83 起语义分两档（Rust 侧 EngineInfo 在进程退出时即被清空，故「拿到有效
  // port+token」即可判定引擎在跑）：
  //   ① 现连信息已就绪 ⇒ **完全不 invoke**（旧实现每次开扫都重启引擎、换 token，
  //      是 D81 两条 bug 的总源头）；② 未就绪 ⇒ start_engine 拉起 + 有界轮询等就绪。
  // Web 版为 no-op（无 sidecar 概念）。
  async restartEngineAndApply(): Promise<{ port: number; token: string } | null> {
    if (!tauriAvailable) return null;
    return applyEngineWithFlight();
  },

  // [DESKTOP-ROBUST] 扫描入口统一调用：桌面版确保引擎在线（失败抛出可读原因），Web 版 no-op。
  // 供 ScanPage / 历史续跑 / 报告续跑共用，避免只有 ScanPage 做了引擎就绪检查。
  async ensureEngineReady(message = '检测引擎未就绪'): Promise<void> {
    if (!tauriAvailable) return;
    const info = await applyEngineWithFlight();
    if (!info) throw new Error(lastEngineError || message);
  },

  // [D81 热修] 我们自己的重启是否在进行中：engine-exit 处理器据此跳过
  // 「意外退出才重启」逻辑，避免重启→exit→重启的无限循环。
  isRestartingEngine(): boolean {
    return engineRestarting;
  },

  // [DESKTOP-ROBUST] 最近一次引擎拉起失败原因（空串 = 无错误或已成功）
  getEngineError(): string {
    return lastEngineError;
  },

  // 停止本地引擎
  async stopEngine(): Promise<void> {
    if (!tauriAvailable) return;
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('stop_engine').catch(() => undefined);
  },

  // [D386-FIX] 桌面端剪贴板：WebView2 的 navigator.clipboard 在无权限上下文会静默失败，
  // 由 Rust 侧 Win32 API 直接写入（零新增依赖）。Web 版返回 false，交给浏览器通道。
  async copyText(text: string): Promise<boolean> {
    if (!tauriAvailable) return false;
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      return await invoke<boolean>('copy_to_clipboard', { text });
    } catch {
      return false;
    }
  },

  // [D386] 系统诊断：壳侧版本/源码版本/数据目录可写性/磁盘空间/引擎状态（非桌面版返回 null）
  async getDesktopDiagnostics(): Promise<DesktopDiagnostics | null> {
    if (!tauriAvailable) return null;
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      const raw = await invoke<DesktopDiagnostics>('get_desktop_diagnostics');
      return raw && typeof raw.appVersion === 'string' ? raw : null;
    } catch {
      return null;
    }
  },

  // [D386] 读取诊断日志尾部（launcher.log / engine.log 等；内容由调用方统一脱敏）
  async readDiagnosticLogs(): Promise<DiagnosticLogs | null> {
    if (!tauriAvailable) return null;
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      const raw = await invoke<DiagnosticLogs>('read_diagnostic_logs');
      return raw && Array.isArray(raw.files) ? raw : null;
    } catch {
      return null;
    }
  },

  // 保存文件（导出报告）。Web 版用浏览器下载；Tauri 版用 dialog 选择路径落盘
  async saveFile(name: string, content: string, mime: string): Promise<void> {
    if (!tauriAvailable) {
      const blob = new Blob([content], { type: mime });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = name;
      a.click();
      URL.revokeObjectURL(a.href);
      return;
    }
    // 桌面版：选择路径并写入
    // ⚠️ 这里必须用**字面量**动态导入：以前写成变量形式（`const spec = '@tauri-apps/…'`）
    //    是为了绕开"插件包没装、Web 构建解析不了"，代价有三层，全是静默的：
    //    ① TS 拿不到模块类型 ⇒ 只能 `(dialog as any)`，插件改签名也不会报；
    //    ② Vite 不静态分析 ⇒ 产物里留下运行时裸 import("@tauri-apps/plugin-dialog")，
    //       桌面壳里按 origin 解析 ⇒ 导出/导入两条功能**发货即坏**（2026-10-09 实测取证）；
    //    ③ 依赖表里没有这两个包，任何人装依赖都不会把它们带进来。
    //    现在包已入 dependencies ⇒ 用字面量导入，类型与打包都恢复正常；
    //    Web 侧靠上面的 `if (!tauriAvailable)` 提前 return，这个 chunk 永不被加载。
    const dialog = await import('@tauri-apps/plugin-dialog');
    // [DESKTOP-ROBUST] 默认落到用户可写目录（下载/文档/主目录），不再用裸文件名让对话框
    // 落在进程 cwd（开发态是仓库目录、安装态可能是只读的 Program Files）。
    const dir = await defaultFileDir();
    const path = await dialog.save({ defaultPath: joinDir(dir, name) });
    if (path) {
      const fs = await import('@tauri-apps/plugin-fs');
      await fs.writeTextFile(path, content);
    }
  },

  // [D426] 保存二进制文件（sqlmap SQLite 拖库产物）。Web 版 blob 下载；Tauri 版 dialog + writeFile。
  async saveBinaryFile(name: string, content: Uint8Array, mime: string): Promise<void> {
    if (!tauriAvailable) {
      const blob = new Blob([new Uint8Array(content)], { type: mime });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = name;
      a.click();
      URL.revokeObjectURL(a.href);
      return;
    }
    const dialog = await import('@tauri-apps/plugin-dialog');
    const dir = await defaultFileDir();
    const path = await dialog.save({ defaultPath: joinDir(dir, name) });
    if (path) {
      const fs = await import('@tauri-apps/plugin-fs');
      await fs.writeFile(path, content);
    }
  },

  // [D416] 通知桌面壳当前是否有扫描在跑：托盘退出确认框据此决定是否拦截。
  // 旧版壳没有该命令，失败静默忽略即可（Web 版直接 no-op）。
  async setScanActive(active: boolean): Promise<void> {
    if (!tauriAvailable) return;
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      await invoke('set_scan_active', { active });
    } catch { /* 旧壳无此命令，不影响扫描 */ }
  },

  // 打开文本文件（对标 sqlmap -r 的请求文件导入）。
  // Web 版：隐藏 <input type=file> + FileReader；Tauri 版：dialog 选择 + fs 读取。
  // 返回文件文本内容；用户取消或无文件返回 null。
  async openTextFile(accept = '.txt,.req,.http'): Promise<string | null> {
    if (!tauriAvailable) {
      return await new Promise((resolve) => {
        const input = document.createElement('input');
        input.type = 'file';
        input.accept = accept;
        input.onchange = () => {
          const file = input.files && input.files[0];
          if (!file) return resolve(null);
          const reader = new FileReader();
          reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : null);
          reader.onerror = () => resolve(null);
          reader.readAsText(file);
        };
        input.click();
      });
    }
    // 桌面版：dialog 选文件 + fs 读文本（同上：字面量导入，不再用 as any 蒙住签名）
    const dialog = await import('@tauri-apps/plugin-dialog');
    const extensions = accept
      .split(',')
      .map((s) => s.trim().replace(/^\./, ''))
      .filter(Boolean);
    const dir = await defaultFileDir();
    const path = await dialog.open({
      multiple: false,
      ...(extensions.length ? { filters: [{ name: 'HTTP Request', extensions }] } : {}),
      ...(dir ? { defaultPath: dir } : {}),
    });
    if (typeof path !== 'string') return null;
    const fs = await import('@tauri-apps/plugin-fs');
    return await fs.readTextFile(path);
  },
};

export default tauriBridge;
