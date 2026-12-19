// sqlmapTechnique —— sqlmap 命中行 technique 的本地化与类型归一（D409）
// sqlmap 的 technique 是英文描述（如 "boolean-based blind"），摘要块里多种技术用 ' / ' 连接。
// 报告卡片与分布图表共用这一份映射，避免两处翻译漂移。

const TECH_RULES: Array<[RegExp, string]> = [
  [/boolean/i, 'boolean'],
  [/error/i, 'error'],
  [/union/i, 'union'],
  [/stacked/i, 'stacked'],
  [/time/i, 'time'],
  [/inline/i, 'inline'],
  [/out-of-band|oob/i, 'oob'],
];

/** 把单段 sqlmap 技术描述翻成当前语言；未知描述原样返回（不吞信息） */
export function translateTechnique(raw: string, t: (key: string) => string): string {
  const s = String(raw || '').trim();
  if (!s || /^unknown$/i.test(s)) return localized(t, 'report.sqlmapVuln.unknownTechnique', s || 'unknown');
  // 旧版桥只认 is vulnerable 交互提示行，历史记录里 technique 被误存成 "(if any)"
  if (/^if any$/i.test(s)) return localized(t, 'report.sqlmapVuln.legacyTechnique', s);
  for (const [re, key] of TECH_RULES) {
    if (!re.test(s)) continue;
    const translated = localized(t, `report.sqlmapVuln.tech.${key}`, '');
    if (translated) return translated;
  }
  return s;
}

function localized(t: (key: string) => string, key: string, fallback: string): string {
  const v = t(key);
  return v && v !== key ? v : fallback;
}

/** 整串 technique（可能含多技术）→ 本地化展示串（顿号连接） */
export function techniqueLabel(raw: string, t: (key: string) => string): string {
  const parts = String(raw || '').split(' / ').map((s) => s.trim()).filter(Boolean);
  if (!parts.length) return 'unknown';
  return parts.map((p) => translateTechnique(p, t)).join('、');
}

/** 识别单段技术对应的内部 TechniqueType 键（boolean / error / union / time / stacked / inline / oob），无则 null */
export function techniqueKey(raw: string): string | null {
  const s = String(raw || '');
  for (const [re, key] of TECH_RULES) if (re.test(s)) return key;
  return null;
}