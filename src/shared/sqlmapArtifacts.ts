// [D426] sqlmap SQLite 拖库产物下载（REST 鉴权 + Web/Tauri 双端落盘）
import { getApiBase, getApiToken } from './apiClient';
import { tauriBridge } from './tauriBridge';
import type { SqlmapArtifactEntry } from './types';

export function buildSqlmapArtifactUrl(scanId: string, artifactId: string): string {
  return `${getApiBase()}/sqlmap/${encodeURIComponent(scanId)}/artifacts/${encodeURIComponent(artifactId)}`;
}

export function formatByteSize(bytes: number): string {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * 下载一份 SQLite 产物。必须校验 content-disposition：后端缺产物/过期时是 404 JSON，
 * 不能把错误信封当 .sqlite3 存给用户。
 */
export async function downloadSqlmapArtifact(scanId: string, artifact: SqlmapArtifactEntry): Promise<void> {
  const token = getApiToken();
  const res = await fetch(buildSqlmapArtifactUrl(scanId, artifact.id), {
    headers: token ? { 'x-api-token': token } : {},
  });
  if (!res.ok || !res.headers.get('content-disposition')) {
    let reason = `HTTP ${res.status}`;
    try {
      const j = (await res.json()) as { message?: string };
      if (j?.message) reason = j.message;
    } catch { /* 非 JSON 保留状态码 */ }
    throw new Error(reason);
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  await tauriBridge.saveBinaryFile(artifact.name || artifact.id, bytes, 'application/vnd.sqlite3');
}