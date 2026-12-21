// [D426] sqlmap 结构化结果前端：提取数据视图/下载触发/wrap 透传/产物 URL
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import SqlmapStructuredView from '../components/SqlmapStructuredView';
import { wrapSqlmapReport } from '../shared/sqlmapReport';
import { buildSqlmapArtifactUrl, formatByteSize } from '../shared/sqlmapArtifacts';
import * as artifactApi from '../shared/sqlmapArtifacts';
import type { SqlmapArtifactEntry, SqlmapStructuredResult } from '../shared/types';

const RESULT: SqlmapStructuredResult = {
  info: { dbms: 'SQLite', currentDb: 'appdb', currentUser: 'app', hostname: 'db01', isDba: false },
  databases: ['appdb'],
  tables: [{ database: 'appdb', name: 'users' }],
  columns: [{ database: 'appdb', table: 'users', name: 'id', type: 'INTEGER' }],
  dumps: [{
    database: 'appdb', table: 'users', columns: ['id', 'username'],
    rows: [{ id: '1', username: '张三' }], rowCount: 1, truncated: false,
  }],
  counts: { databases: 1, tables: 1, columns: 1, dumpTables: 1, dumpRows: 1 },
};
const ARTIFACT: SqlmapArtifactEntry = { id: 'appdb.sqlite3', name: 'appdb.sqlite3', kind: 'sqlite', size: 8192 };

beforeEach(() => { vi.restoreAllMocks(); });

describe('SqlmapStructuredView [D426]', () => {
  it('渲染枚举信息/表/列/拖库数据与 SQLite 下载按钮', () => {
    render(<SqlmapStructuredView scanId="scan1" result={RESULT} artifacts={[ARTIFACT]} />);
    expect(screen.getByText(/数据库类型：SQLite/)).toBeInTheDocument();
    expect(screen.getAllByText('appdb.users').length).toBeGreaterThan(0);
    expect(screen.getAllByText('id').length).toBeGreaterThan(0);
    expect(screen.getByText('INTEGER')).toBeInTheDocument();
    expect(screen.getByText('张三')).toBeInTheDocument();
    expect(screen.getByText('appdb.sqlite3')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '下载 SQLite' })).toBeInTheDocument();
  });

  it('点击下载按钮调用 downloadSqlmapArtifact(scanId, artifact)', async () => {
    const spy = vi.spyOn(artifactApi, 'downloadSqlmapArtifact').mockResolvedValue(undefined);
    render(<SqlmapStructuredView scanId="scan9" result={RESULT} artifacts={[ARTIFACT]} />);
    fireEvent.click(screen.getByRole('button', { name: '下载 SQLite' }));
    await Promise.resolve();
    expect(spy).toHaveBeenCalledWith('scan9', ARTIFACT);
  });

  it('空结果给出提示；截断时显示完整数据见 SQLite 文件', () => {
    const { rerender } = render(<SqlmapStructuredView scanId="s" result={null} artifacts={[]} />);
    expect(screen.getByText(/没有枚举或拖库结果/)).toBeInTheDocument();
    const truncated: SqlmapStructuredResult = {
      ...RESULT,
      dumps: [{ ...RESULT.dumps[0], rowCount: 500, truncated: true }],
    };
    rerender(<SqlmapStructuredView scanId="s" result={truncated} artifacts={[]} />);
    expect(screen.getByText(/共 500 行，报告展示前 1 行/)).toBeInTheDocument();
    expect(screen.getByText(/完整数据请下载 SQLite 文件/)).toBeInTheDocument();
  });

  it('wrapSqlmapReport 透传 result/artifacts，下载 URL 与字节格式正确', () => {
    const report = wrapSqlmapReport('s1', { status: 'completed', logs: [], vulns: [], result: RESULT, artifacts: [ARTIFACT] });
    expect(report.sqlmap?.result?.tables[0].name).toBe('users');
    expect(report.sqlmap?.artifacts?.[0].id).toBe('appdb.sqlite3');
    expect(buildSqlmapArtifactUrl('s1', 'appdb.sqlite3')).toMatch(/\/sqlmap\/s1\/artifacts\/appdb\.sqlite3$/);
    expect(formatByteSize(8192)).toBe('8.0 KB');
    expect(formatByteSize(512)).toBe('512 B');
  });
});