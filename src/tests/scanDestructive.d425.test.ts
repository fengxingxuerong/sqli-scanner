import { describe, it, expect } from 'vitest';
import { destructiveKind, hasDestructiveSqlmapExtraArgs } from '../shared/scanDestructive';
import { DEFAULT_CONFIG, DEFAULT_SQLMAP_CONFIG } from '../shared/constants';

describe('[D425] destructiveKind / hasDestructiveSqlmapExtraArgs', () => {
  it('safe 枚举/检测类附加参数不触发破坏性确认', () => {
    for (const raw of ['--dbs --tables', '--dump-format SQLITE', '--proxy-file proxies.txt', '--schema --count']) {
      expect(hasDestructiveSqlmapExtraArgs(raw)).toBe(false);
      expect(destructiveKind('sqlmap', DEFAULT_CONFIG, { ...DEFAULT_SQLMAP_CONFIG, extraArgs: raw })).toBeNull();
    }
  });

  it('拖库/利用/代码执行类原始参数触发 sqlmap 破坏性确认', () => {
    for (const raw of ['--dump', '--dump -D db', '--dump-all', '--os-shell', '--sql-query "SELECT 1"',
      '--file-read /etc/passwd', '--file-write a --file-dest b', '--eval "x=1"', '--reg-read', '--cleanup']) {
      expect(hasDestructiveSqlmapExtraArgs(raw), raw).toBe(true);
      expect(destructiveKind('sqlmap', DEFAULT_CONFIG, { ...DEFAULT_SQLMAP_CONFIG, extraArgs: raw }), raw).toBe('sqlmap');
    }
  });

  it('空值/缺省 false；内置引擎仍按 enableExtract 判定', () => {
    expect(hasDestructiveSqlmapExtraArgs(null)).toBe(false);
    expect(destructiveKind('sqlmap', DEFAULT_CONFIG, { ...DEFAULT_SQLMAP_CONFIG, extraArgs: null })).toBeNull();
    expect(destructiveKind('builtin', { ...DEFAULT_CONFIG, enableExtract: true })).toBe('extract');
  });
});