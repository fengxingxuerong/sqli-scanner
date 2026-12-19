import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import { execSync } from 'node:child_process';
import { fileURLToPath, URL } from 'node:url';
import packageJson from './package.json' with { type: 'json' };

const { version } = packageJson;
const ROOT_DIR = fileURLToPath(new URL('.', import.meta.url));

// [D386] 版本与构建元数据：除版本号外再注入构建时间与源码版本（git 短哈希，脏工作树加
// -dirty 后缀）。诊断中心据此判断「界面/桌面壳/引擎是否同一份代码构建」，避免源码与
// 运行版本不一致时无从察觉。非 git 环境或命令失败回退 unknown，不阻断构建。
function resolveSourceRev(): string {
  try {
    const rev = execSync('git rev-parse --short HEAD', { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (!rev) return 'unknown';
    const status = execSync('git status --porcelain --untracked-files=no', { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    return status ? `${rev}-dirty` : rev;
  } catch {
    return 'unknown';
  }
}
const buildTime = new Date().toISOString();
const sourceRev = resolveSourceRev();

// Vite 配置：开发期将 /api 代理到本地检测引擎（默认端口 4567；可用 VITE_API_PROXY_TARGET 覆盖）
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ROOT_DIR, '');
  const apiProxyTarget = env.VITE_API_PROXY_TARGET || 'http://localhost:4567';
  return {
  plugins: [react()],
  // [D85] 版本号构建期注入：单一来源是 package.json（与 version:check 门禁同源），
  // 前端 TopBar 版本角标消费 __APP_VERSION__（类型声明见 src/vite-env.d.ts）。
  define: {
    __APP_VERSION__: JSON.stringify(version),
    __APP_BUILD_TIME__: JSON.stringify(buildTime),
    __APP_SOURCE_REV__: JSON.stringify(sourceRev),
  },
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    // [D86 修白屏] 本机 localhost 优先解析 IPv6（::1），vite 默认只听 ::1 ⇒ Tauri
    // 桌面端 devUrl（http://localhost:5173）的 WebView2 走 IPv4 连不上 ⇒ 纯白板。
    // 显式绑 127.0.0.1：IPv4/IPv6 回环客户端都能连（::1 客户端会 fallback 到 v4），
    // 且不开 0.0.0.0（不暴露局域网）。strictPort 防端口被占时静默漂移。
    host: '127.0.0.1',
    strictPort: true,
    // Tauri 桌面开发（tauri dev）：cargo 会持续写 src-tauri/target/debug/deps/*.dll，
    // vite 的文件监视与它对撞 ⇒ Windows 上 EBUSY（-4082）直接崩掉 beforeDevCommand，
    // 表现为「tauri dev 起不来、\`The beforeDevCommand terminated with a non-zero status code\`」。
    // 排除后 watcher 不再碰构建产物目录（只影响 dev 期热更新监听，不影响代理与构建）。
    watch: {
      // 仓库根含多个超大目录（.verify-labs / dist-npm.prev-* / node_modules 等）；
      // Vite 8 dev watcher 递归扫描会把 dev server 拖死（CPU 持续 100%、首屏请求无响应）。
      // 用路径段判据一次性忽略所有重型产物/缓存目录，保留 src 的 HMR 监听。
      ignored: (p: string) => /(?:^|[\\/])(node_modules|dist|dist-npm[^\\/]*|\.verify-labs|\.verify-npm|\.git|coverage|logs|reports|output|gate-records|src-tauri|bench|recipes|server[\\/]data|\.box-agent[^\\/]*|\.workbuddy[^\\/]*|\.zcode|\.zwork)(?:[\\/]|$)/.test(p),
    },
    proxy: {
      '/api': {
        target: apiProxyTarget,
        changeOrigin: true,
      },
    },
  },
  // Tauri 构建时通过 .env.tauri 注入 VITE_API_BASE=http://127.0.0.1:4567
  envPrefix: ['VITE_'],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('/node_modules/@mui/icons-material/')) return 'mui-icons';
          if (id.includes('/node_modules/@mui/material/') || id.includes('/node_modules/@emotion/')) return 'mui-vendor';
          if (id.includes('/node_modules/react/') || id.includes('/node_modules/react-dom/') || id.includes('/node_modules/react-router/')) return 'react-vendor';
          if (id.includes('/node_modules/i18next/') || id.includes('/node_modules/react-i18next/')) return 'i18n-vendor';
          if (id.includes('/node_modules/zustand/')) return 'state-vendor';
        },
      },
    },
    // 压缩提示
    minify: 'esbuild',
    sourcemap: false,
  },
  };
});