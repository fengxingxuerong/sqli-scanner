// [D387] 扫描页未保存内容守卫：计算表单 dirty 判据并挂接站内导航/关闭提醒。
import { useMemo } from 'react';
import { DEFAULT_CONFIG, DEFAULT_SQLMAP_CONFIG } from '../shared/constants';
import type { EngineType, ScanConfig, SqlmapConfig } from '../shared/types';
import { useUnsavedChangesGuard } from './useUnsavedChangesGuard';

export interface ScanFormGuardInput {
  status: string;
  running: boolean;
  starting: boolean;
  url: string;
  bodyText: string;
  cookieText: string;
  headerText: string;
  activePreset: string | null;
  engine: EngineType;
  config: ScanConfig;
  sqlmapConfig: SqlmapConfig;
  /** [D391] 无参数目标自动发现开关；默认开，关闭视为显式改动。 */
  autoDiscover?: boolean;
}

/** 判定扫描表单是否有未保存内容：仅未开扫（pending）时生效，开扫后离开页面不会丢输入。 */
function isScanFormDirty(input: ScanFormGuardInput): boolean {
  if (input.status !== 'pending' || input.running || input.starting) return false;
  return input.url.trim() !== ''
    || input.bodyText.trim() !== ''
    || input.cookieText.trim() !== ''
    || input.headerText.trim() !== ''
    || input.activePreset !== null
    || input.engine !== 'builtin'
    || JSON.stringify(input.config) !== JSON.stringify(DEFAULT_CONFIG)
    || JSON.stringify(input.sqlmapConfig) !== JSON.stringify(DEFAULT_SQLMAP_CONFIG)
    || input.autoDiscover === false;
}

export function useScanFormGuard(input: ScanFormGuardInput): boolean {
  const { status, running, starting, url, bodyText, cookieText, headerText, activePreset, engine, config, sqlmapConfig, autoDiscover } = input;
  const dirty = useMemo(() => isScanFormDirty({
    status, running, starting, url, bodyText, cookieText, headerText, activePreset, engine, config, sqlmapConfig, autoDiscover,
  }), [status, running, starting, url, bodyText, cookieText, headerText, activePreset, engine, config, sqlmapConfig, autoDiscover]);
  useUnsavedChangesGuard(dirty);
  return dirty;
}

export default useScanFormGuard;
