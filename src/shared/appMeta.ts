// [D386] 应用版本与构建元数据：构建期由 vite.config.ts define 注入，运行期只读。
// 所有读取都做 typeof 守卫：vitest 不走 vite define（测试环境回退 dev/unknown），
// 避免测试里访问未定义全局变量直接抛 ReferenceError。

function injected(pick: () => string | undefined, fallback: string): string {
  try {
    const v = pick();
    return typeof v === 'string' && v.trim() ? v.trim() : fallback;
  } catch {
    return fallback;
  }
}

export const APP_VERSION = injected(
  () => (typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : undefined),
  'dev'
);

export const APP_BUILD_TIME = injected(
  () => (typeof __APP_BUILD_TIME__ !== 'undefined' ? __APP_BUILD_TIME__ : undefined),
  'unknown'
);

export const APP_SOURCE_REV = injected(
  () => (typeof __APP_SOURCE_REV__ !== 'undefined' ? __APP_SOURCE_REV__ : undefined),
  'unknown'
);

/** 把 ISO 构建时间格式化为可读的本地时间（无效值原样返回，不显示 Invalid Date）。 */
export function formatBuildTime(iso: string | null | undefined): string {
  if (!iso || iso === 'unknown') return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** 毫秒时间戳 → 本地可读时间（壳 exe 构建时间用）。 */
export function formatTimestamp(ms: number | null | undefined): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return '';
  return formatBuildTime(new Date(ms).toISOString());
}
