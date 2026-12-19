import { displayDiagnostic } from './shared/displayDiagnostic';
import WaitingStatus from './components/WaitingStatus';
import { CssBaseline, ThemeProvider, createTheme, Snackbar, Alert, Button, Box, Typography } from '@mui/material';
import {
  useState,
  useEffect,
  useCallback,
  Suspense,
} from 'react';
import type { ReactNode } from 'react';
import { RouterProvider } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import router, { PageFallback } from './router';
import DisclaimerDialog from './components/DisclaimerDialog';
import OnboardingTour from './components/OnboardingTour';
import ErrorBoundary from './components/ErrorBoundary';
import HistoryPersistenceBootstrap from './components/HistoryPersistenceBootstrap';
import UnsavedGuardDialog from './components/UnsavedGuardDialog';
import { tauriBridge } from './shared/tauriBridge';
import { useEngineRecovery } from './hooks/useEngineRecovery';
import { useEngineGate } from './hooks/useEngineGate';
import { useDesktopScanActivity } from './hooks/useDesktopScanActivity';
import { storageGet, storageSet } from './shared/safeStorage';
import './i18n';

// 主题模式：浅色 / 跟随系统 / 暗色

// 首启合规声明持久化 key（勾选「已知晓」后不再弹出，参考 THEME_KEY 模式）
const DISCLAIMER_KEY = 'sqli_disclaimer';
import type { ThemeMode } from './shared/themeMode';
import { THEME_KEY, ThemeModeContext, useThemeDataset } from './shared/themeMode';
// 再导出：保持既有 import 路径不变（TopBar 等组件仍可从 App 取到主题类型/hook）
export type { ThemeMode } from './shared/themeMode';
export { useThemeMode } from './shared/themeMode';

// [D84] 引擎就绪门禁的载入态单独成组件：这段 JSX 是一次性的容器 markup，挪出后可让
// AppThemeProvider 变浅 —— 它本就在复杂度基线的豁免名单上，再长胖不合适（只许持平或变浅）。
// [D86 修白屏] 载入态补文案：原来只有一个转圈，桌面 dev 白屏时用户分不清「正在加载」
// 还是「死了」——排查 FirstBlood 白屏现场时根本无法从 UI 区分这两种状态。
// [DESKTOP-ROBUST] error !== null 表示引擎拉起失败：不再放行到「处处 404」的主界面，
// 而是明确提示失败原因并提供「重试」按钮（错误详情放在次要位置，避免长堆栈淹没操作）。
function EngineGate({ ready, error, onRetry, children }: { ready: boolean; error: string | null; onRetry: () => void; children: ReactNode }) {
  const { t } = useTranslation();
  if (ready) return <>{children}</>;
  if (error !== null) {
    const detail = displayDiagnostic(error, '');
    return (
      <Box sx={{ display: 'flex', flexDirection: 'column', justifyContent: 'center', alignItems: 'center', height: '100vh', gap: 2, p: 3 }}>
        <Alert severity="error" variant="outlined" sx={{ maxWidth: 560 }}>
          <Typography variant="body2" sx={{ fontWeight: 600 }}>{t('common.engineBootFailed')}</Typography>
          {detail && (
            <Typography variant="caption" sx={{ display: 'block', mt: 0.5, wordBreak: 'break-all', color: 'text.secondary' }}>
              {detail}
            </Typography>
          )}
        </Alert>
        <Button variant="contained" onClick={onRetry}>{t('common.engineRestart')}</Button>
      </Box>
    );
  }
  return <WaitingStatus startup />;
}

// [D394] 主题色盘按模式分流：浅色下 primary/info 若沿用霓虹青 #00d4ff，白底上对比度不足 2:1，
// 文字按钮（如「查看全部」）、链接、帮助图标都会发白看不清；浅色换同色相深青 #0369a1。
const DARK_PALETTE_EXTRA = {
  primary: { main: '#00d4ff', light: '#33dfff', dark: '#0099cc', contrastText: '#0a0e16' },
  secondary: { main: '#8b5cf6', light: '#a78bfa', dark: '#6d28d9' },
  error: { main: '#ef4444' },
  warning: { main: '#fbbf24' },
  success: { main: '#22c55e' },
  info: { main: '#00d4ff' },
  background: { default: '#0a0e16', paper: '#111827' },
  // [D393] 暗色辅助文字提亮：旧值 #64748b 在 #0a0e16/#111827 上仅约 3.7:1，小字发灰看不清；
  // 次级文字 #94a3b8（≈6.4:1）、提示/禁用文字 #7d8ba1（≈4.9:1）均过 WCAG AA。
  text: { primary: '#e2e8f0', secondary: '#94a3b8', disabled: '#7d8ba1' },
};

const LIGHT_PALETTE_EXTRA = {
  primary: { main: '#0369a1', light: '#0284c7', dark: '#075985', contrastText: '#ffffff' },
  secondary: { main: '#6d28d9', light: '#7c3aed', dark: '#5b21b6' },
  // [D394] 浅色下语义色作为文字色（如 warning.main 的「结论不可信」、success.main 的退出码）
  // 需压深到白底 AA：原 #fbbf24/#22c55e/#ef4444 在白底只有 1.9~3.7:1。
  error: { main: '#dc2626' },
  warning: { main: '#b45309' },
  success: { main: '#15803d' },
  info: { main: '#0369a1' },
  background: { default: '#f0f4f8', paper: '#ffffff' },
  // [D393] 浅色提示/禁用文字由默认 rgba(0,0,0,0.38)（≈2.8:1）改为 #64748b（≈4.8:1），说明类小字可读。
  text: { primary: '#0f172a', secondary: '#475569', disabled: '#64748b' },
};

const BASE_TYPOGRAPHY = {
  fontFamily: '"Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif',
  h3: { fontWeight: 800, letterSpacing: '-0.03em' },
  h4: { fontWeight: 800, letterSpacing: '-0.02em' },
  h5: { fontWeight: 700, letterSpacing: '-0.01em' },
  h6: { fontWeight: 700 },
  subtitle1: { fontWeight: 700 },
  subtitle2: { fontWeight: 600 },
  button: { fontWeight: 600 },
};

const PRIMARY_BTN_DARK = {
  background: 'linear-gradient(135deg, #00d4ff 0%, #8b5cf6 100%)',
  color: '#0a0e16',
  boxShadow: '0 10px 24px -12px rgba(0, 212, 255, 0.65)',
  '&:hover': {
    background: 'linear-gradient(135deg, #33dfff 0%, #a78bfa 100%)',
    boxShadow: '0 14px 28px -12px rgba(0, 212, 255, 0.75)',
    transform: 'translateY(-1px)',
  },
};

const PRIMARY_BTN_LIGHT = {
  background: 'linear-gradient(135deg, #0369a1 0%, #6d28d9 100%)',
  color: '#ffffff',
  boxShadow: '0 10px 24px -14px rgba(3, 105, 161, 0.65)',
  '&:hover': {
    background: 'linear-gradient(135deg, #0284c7 0%, #7c3aed 100%)',
    boxShadow: '0 14px 28px -14px rgba(109, 40, 217, 0.55)',
    transform: 'translateY(-1px)',
  },
};

const INPUT_FIELD_DARK = {
  borderRadius: 10,
  backgroundColor: 'rgba(0, 212, 255, 0.025)',
  transition: 'box-shadow 0.2s ease, background-color 0.2s ease',
  '& fieldset': { borderColor: 'rgba(0, 212, 255, 0.16)' },
  '&:hover fieldset': { borderColor: 'rgba(0, 212, 255, 0.34)' },
  '&.Mui-focused': { boxShadow: '0 0 0 3px rgba(0, 212, 255, 0.12)' },
  '&.Mui-focused fieldset': { borderColor: '#00d4ff' },
};

const INPUT_FIELD_LIGHT = {
  borderRadius: 10,
  backgroundColor: '#ffffff',
  transition: 'box-shadow 0.2s ease, background-color 0.2s ease',
  '& fieldset': { borderColor: 'rgba(3, 105, 161, 0.2)' },
  '&:hover fieldset': { borderColor: 'rgba(3, 105, 161, 0.4)' },
  '&.Mui-focused': { boxShadow: '0 0 0 3px rgba(3, 105, 161, 0.12)' },
  '&.Mui-focused fieldset': { borderColor: '#0369a1' },
};

const CARD_DARK = {
  borderRadius: 12,
  boxShadow: '0 0 0 1px rgba(0, 212, 255, 0.06), 0 4px 24px rgba(0,0,0,0.4)',
  border: '1px solid rgba(0, 212, 255, 0.08)',
  backgroundColor: 'rgba(17, 24, 39, 0.8)',
  backdropFilter: 'blur(8px)',
  transition: 'border-color 0.2s, box-shadow 0.2s',
  '&:hover': {
    borderColor: 'rgba(0, 212, 255, 0.25)',
    boxShadow: '0 0 0 1px rgba(0, 212, 255, 0.15), 0 4px 24px rgba(0,0,0,0.5)',
  },
};

const CARD_LIGHT = {
  borderRadius: 12,
  boxShadow: '0 0 0 1px rgba(15, 23, 42, 0.05), 0 12px 32px -24px rgba(15, 23, 42, 0.35), 0 1px 2px rgba(15, 23, 42, 0.04)',
  transition: 'border-color 0.2s, box-shadow 0.2s',
  '&:hover': {
    boxShadow: '0 0 0 1px rgba(3, 105, 161, 0.12), 0 16px 36px -24px rgba(15, 23, 42, 0.35)',
  },
};

function buttonStyleOverrides(dark: boolean) {
  return {
    root: {
      borderRadius: 10,
      textTransform: 'none',
      fontWeight: 600,
      transition: 'box-shadow 0.2s ease, transform 0.18s ease, background 0.2s ease',
      '&.MuiButton-containedPrimary': dark ? PRIMARY_BTN_DARK : PRIMARY_BTN_LIGHT,
      '&.MuiButton-outlinedPrimary': {
        borderColor: dark ? 'rgba(0, 212, 255, 0.3)' : 'rgba(3, 105, 161, 0.35)',
        '&:hover': {
          borderColor: dark ? '#00d4ff' : '#0369a1',
          bgcolor: dark ? 'rgba(0, 212, 255, 0.08)' : 'rgba(3, 105, 161, 0.06)',
        },
      },
    },
  };
}

function buildThemeComponents(dark: boolean) {
  return {
    MuiCssBaseline: {
      styleOverrides: {
        body: {
          scrollbarColor: dark ? '#1e293b #0a0e16' : '#cbd5e1 #f0f4f8',
          '&::-webkit-scrollbar': { width: '8px', height: '8px' },
          '&::-webkit-scrollbar-thumb': { borderRadius: 4, background: dark ? '#1e293b' : '#cbd5e1' },
        },
      },
    },
    MuiCard: { styleOverrides: { root: dark ? CARD_DARK : CARD_LIGHT } },
    MuiPaper: { styleOverrides: { root: { borderRadius: 12 } } },
    MuiButton: { styleOverrides: buttonStyleOverrides(dark) },
    MuiChip: { styleOverrides: { root: { borderRadius: 6, fontWeight: 500 } } },
    MuiLinearProgress: {
      styleOverrides: {
        root: { borderRadius: 4, height: 6, backgroundColor: dark ? 'rgba(0, 212, 255, 0.1)' : undefined },
        bar: { borderRadius: 4, background: 'linear-gradient(90deg, #00d4ff, #8b5cf6)' },
      },
    },
    MuiTextField: {
      styleOverrides: {
        root: { '& .MuiOutlinedInput-root': dark ? INPUT_FIELD_DARK : INPUT_FIELD_LIGHT },
      },
    },
    MuiAppBar: { styleOverrides: { root: { boxShadow: 'none' } } },
  };
}

// 顶层主题 Provider：动态 createTheme，主题模式持久化到 localStorage
function AppThemeProvider({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const { engineDown, engineRecovering, restartEngine } = useEngineRecovery();
  const [mode, setModeState] = useState<ThemeMode>(() => {
    const saved = storageGet(THEME_KEY);
    if (saved === 'light' || saved === 'system' || saved === 'dark') return saved;
    // [D80 2026-10-14] 默认主题改暗色：视觉语言（点阵/霓虹描边/青色辉光/毛玻璃）整套按暗底
    // 设计，浅色只是附加项；原默认 light 让用户第一眼看到的是"灰色 SaaS"，赛博资产
    // （.glass/.dot-grid/.neon-border/.scanline-active）反而只在暗色下现身。
    // 已存过 sqli_theme 的历史用户不受影响（读存档优先）。
    return 'dark';
  });
  const [systemDark, setSystemDark] = useState(false);

  // 监听系统配色变化（仅「跟随系统」模式需要）
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const update = () => setSystemDark(mq.matches);
    update();
    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', update);
      return () => mq.removeEventListener?.('change', update);
    }
    mq.addListener?.(update);
    return () => mq.removeListener?.(update);
  }, []);

  // 持久化主题模式
  useEffect(() => {
    storageSet(THEME_KEY, mode);
  }, [mode]);

  // [A3 2026-09-17] 桌面版：向 Rust 询问 sidecar 实际端口与一次性 token。
  // 引擎不再固定 4567（端口被占时随机），且带鉴权 token，前端必须按实况连接。
  // [D84] 这里还加了**渲染门禁**：引擎实连信息是异步取得的，深链路由（冷启动直达 /report/:id）
  // 在旧实现下页面比它先发请求 ⇒ 用默认 base 打 404 ⇒ 「未找到报告」（而报告其实好好的在）。
  // 现在：等引擎就绪（有界等待）后再渲染路由，覆盖所有深链页；web/测试环境立即就绪（isTauri=false 不开门禁）。
  // [DESKTOP-ROBUST] 门禁状态与失败重试拆到 useEngineGate：失败时保持门禁并展示错误，
  // 不再放行到默认相对 base（否则整页 404 且无任何引擎失败提示）。
  const { ready: engineReady, error: engineError, retry: retryEngine } = useEngineGate();

  // [D81] 引擎生命周期 UI（自动重连 + 手动重启 + 横幅）抽至 useEngineRecovery
  const effectiveMode: 'light' | 'dark' =
    mode === 'system' ? (systemDark ? 'dark' : 'light') : mode;

  // [D86] 生效模式同步到 <html data-theme>：浅色赛博资产经 CSS 变量切换（见 index.css）
  useThemeDataset(effectiveMode);

  const setMode = useCallback((m: ThemeMode) => setModeState(m), []);

  const theme = createTheme({
    palette: {
      mode: effectiveMode,
      ...(effectiveMode === 'dark' ? DARK_PALETTE_EXTRA : LIGHT_PALETTE_EXTRA),
    },
    typography: BASE_TYPOGRAPHY,
    shape: { borderRadius: 10 },
    components: buildThemeComponents(effectiveMode === 'dark'),
  });

  return (
    <ThemeModeContext.Provider value={{ mode, effectiveMode, setMode }}>
      <ThemeProvider theme={theme}>
        {/* [D84] 引擎就绪前不渲染路由：否则深链页会提前发请求、打默认 base。
            web/测试环境 engineReady 初值即 true，看不到这个加载态。 */}
        <EngineGate ready={engineReady} error={engineError} onRetry={retryEngine}>{children}</EngineGate>
      </ThemeProvider>
      {/* Tauri 桌面版：引擎退出提示（D81：重连中/已失败两态） */}
      {tauriBridge.isTauri && (
        <Snackbar open={engineDown} autoHideDuration={null} anchorOrigin={{ vertical: 'top', horizontal: 'center' }}>
          <Alert
            severity={engineRecovering ? 'info' : 'error'}
            variant="filled"
            action={
              engineRecovering ? undefined : (
                <Button color="inherit" size="small" onClick={restartEngine}>{t('common.engineRestart')}</Button>
              )
            }
          >
            {engineRecovering ? t('common.engineReconnecting') : t('common.engineStopped')}
          </Alert>
        </Snackbar>
      )}
    </ThemeModeContext.Provider>
  );
}

// 应用根组件：主题 + 一次性免责声明门禁 + 顶栏 + 路由出口。
// 未接受授权声明（localStorage['sqli_disclaimer'] !== '1'）时不渲染任何业务内容。
export default function App() {
  const [disclaimerAccepted, setDisclaimerAccepted] = useState<boolean>(() => storageGet(DISCLAIMER_KEY) === '1');
  // [D416] 桌面壳：同步扫描运行状态（托盘退出时做确认拦截）
  useDesktopScanActivity();

  // 勾选「已知晓」后写入 localStorage，此后不再弹出
  const acceptDisclaimer = useCallback(() => {
    storageSet(DISCLAIMER_KEY, '1');
    setDisclaimerAccepted(true);
  }, []);

  return (
    <AppThemeProvider>
      <CssBaseline />
      {/* [D86 修白屏] App 层 ErrorBoundary：原来的 ErrorBoundary 只包 router 内的页面出口，
          App/主题/DisclaimerDialog/OnboardingTour 任一渲染抛错都是整树卸载 ⇒ 纯白屏且
          无任何可见反馈。上移一层后运行时错误至少渲染出错误文案（含 message），可诊断。 */}
      <ErrorBoundary>
        <HistoryPersistenceBootstrap />
        <UnsavedGuardDialog />
        <DisclaimerDialog open={!disclaimerAccepted} onAccept={acceptDisclaimer} />
        {disclaimerAccepted && (
          // 外层兜底 Suspense：真实页面懒加载由 router.tsx 内层 Suspense（包裹 Outlet）
          // 承接，顶栏不受影响；此处仅兜底「Layout 之上未来可能出现的挂起节点」，
          // 正常路由切换时不会触发，不会造成整页闪白。
          <Suspense fallback={<PageFallback />}>
            <RouterProvider router={router} />
          </Suspense>
        )}
        {/* [D85] 首次启动欢迎引导：免责声明之后、路由之外挂载，冷启动直达任意路由都能看到 */}
        {disclaimerAccepted && <OnboardingTour />}
      </ErrorBoundary>
    </AppThemeProvider>
  );
}
