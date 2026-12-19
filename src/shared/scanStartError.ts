// [D403] 启动扫描失败时的错误归因：单条启动（useScanStartRequest）与批量队列（batchRunner）
// 共用同一份判据，避免「单条报「引擎忙」、批量报英文原始码」这类两套文案。
import { ApiError } from './apiClient';
import { ErrorCode } from './types';

type Translate = (key: string) => string;

// [D402] 目标 URL 非法时补一句可操作提示：服务端只回「目标 URL 格式非法」，
// 用户不知道该改成什么样（真机实测：填 abc 直接报错，没有任何下一步指引）。
function withUrlFormatHint(message: string, t: Translate): string {
  return /URL/i.test(message) ? `${message}（${t('scan.errors.urlFormatHint')}）` : message;
}

/** 把启动失败归一成给用户看的一句话。 */
export function resolveStartError(e: unknown, t: Translate): string {
  if (e instanceof ApiError) {
    if (e.code === ErrorCode.ENGINE_BUSY) return t('scan.errors.engineBusy');
    if (e.code === ErrorCode.RATE_LIMITED) return t('scan.errors.rateLimited');
    const message = e.message || t('scan.errors.startFailed');
    return e.code === ErrorCode.INVALID_PARAM ? withUrlFormatHint(message, t) : message;
  }
  if (e instanceof Error) return e.message || t('scan.errors.startFailed');
  return t('scan.errors.startFailed');
}
