// [D418] 扫描会话是否处于「进行中/已收尾」的展示态（取代整块配置表单 + 过期右栏）。
// 空闲（pending 且无 scanId）或出错（error，需要用户改配置重试）时展示完整向导。
export function isActiveScan(scanId: string | null | undefined, status: string): boolean {
  return Boolean(scanId) && status !== 'pending' && status !== 'error';
}