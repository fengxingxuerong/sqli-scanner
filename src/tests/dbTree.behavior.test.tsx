import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import DbTree, { extractedDbModel } from '../components/DbTree';
import { tauriBridge } from '../shared/tauriBridge';
import type { ExtractedData } from '../shared/types';

vi.mock('../shared/tauriBridge', () => ({
  tauriBridge: { saveFile: vi.fn().mockResolvedValue(undefined) },
}));

const rows = Array.from({ length: 25 }, (_, i) => ({ id: i + 1, name: `user${i + 1}` }));
const data = {
  databases: ['appdb'],
  tables: { appdb: ['users', 'empty'] },
  columns: { 'appdb.users': ['id:INTEGER', 'name:TEXT'], 'appdb.empty': ['id'] },
  rows: { 'appdb.users': rows, 'appdb.empty': [] },
} as ExtractedData;

const saveFile = vi.mocked(tauriBridge.saveFile);

beforeEach(() => {
  saveFile.mockReset();
  saveFile.mockResolvedValue(undefined);
});

function openTable(table: string) {
  fireEvent.click(screen.getByRole('treeitem', { name: /数据库 appdb/ }));
  fireEvent.click(screen.getByRole('treeitem', { name: new RegExp(`表 ${table}`) }));
}

describe('拖库数据树', () => {
  it('库清单可从表或行键推导，空数据返回空模型', () => {
    expect(extractedDbModel(null)).toEqual([]);
    expect(extractedDbModel({ databases: [], tables: {}, columns: {}, rows: { 'appdb.users': [{ id: 1 }] } } as ExtractedData))
      .toEqual([{ db: 'appdb', tables: ['users'] }]);
    expect(extractedDbModel({ databases: [], tables: { shop: ['orders'] }, columns: {}, rows: {} } as ExtractedData))
      .toEqual([{ db: 'shop', tables: ['orders'] }]);
  });

  it('空数据与无匹配搜索显示明确空态', () => {
    const { rerender } = render(<DbTree data={null} />);
    expect(screen.getByText('暂无提取数据')).toBeTruthy();
    rerender(<DbTree data={data} />);
    fireEvent.change(screen.getByPlaceholderText('搜索数据库 / 表名...'), { target: { value: '__missing__' } });
    expect(screen.getByText('无匹配的数据库或表')).toBeTruthy();
  });

  it('支持键盘展开、列预览、分页和单表 CSV/JSON 导出', () => {
    render(<DbTree data={data} />);
    const dbNode = screen.getByRole('treeitem', { name: /数据库 appdb/ });
    fireEvent.keyDown(dbNode, { key: 'ArrowRight' });
    expect(dbNode.getAttribute('aria-expanded')).toBe('true');
    const tableNode = screen.getByRole('treeitem', { name: /表 users/ });
    fireEvent.keyDown(dbNode, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(tableNode);
    fireEvent.keyDown(tableNode, { key: 'ArrowUp' });
    expect(document.activeElement).toBe(dbNode);
    fireEvent.keyDown(dbNode, { key: 'ArrowLeft' });
    expect(dbNode.getAttribute('aria-expanded')).toBe('false');
    fireEvent.keyDown(dbNode, { key: 'Enter' });
    expect(dbNode.getAttribute('aria-expanded')).toBe('true');
    fireEvent.keyDown(dbNode, { key: ' ' });
    expect(dbNode.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(dbNode);
    const openTableNode = screen.getByRole('treeitem', { name: /表 users/ });
    fireEvent.click(openTableNode);
    fireEvent.click(screen.getByRole('treeitem', { name: /列 \(2\)/ }));
    expect(screen.getByText('id:INTEGER , name:TEXT')).toBeTruthy();
    fireEvent.click(screen.getByRole('treeitem', { name: '数据预览' }));
    expect(screen.getByText('user1')).toBeTruthy();
    expect(screen.getByText('user20')).toBeTruthy();
    expect(screen.queryByText('user21')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Go to next page' }));
    expect(screen.getByText('user21')).toBeTruthy();
    expect(screen.queryByText('user1')).toBeNull();

    fireEvent.click(screen.getByTitle('导出 users 为 CSV（首行表头=列名）'));
    expect(saveFile.mock.calls[0][0]).toBe('table_appdb.users.csv');
    expect(saveFile.mock.calls[0][1]).toContain('id,name');
    fireEvent.click(screen.getByTitle('导出 users 为 JSON'));
    expect(saveFile.mock.calls[1][0]).toBe('table_appdb.users.json');
    expect(JSON.parse(saveFile.mock.calls[1][1]).rows).toHaveLength(25);
  });

  it('空表显示无数据，导出失败显示可读错误', async () => {
    const { unmount } = render(<DbTree data={data} />);
    openTable('empty');
    fireEvent.click(screen.getByRole('treeitem', { name: '数据预览' }));
    expect(screen.getByText('无数据')).toBeTruthy();
    unmount();

    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {});
    saveFile.mockRejectedValueOnce(new Error('disk full'));
    render(<DbTree data={data} />);
    openTable('users');
    fireEvent.click(screen.getByTitle('导出 users 为 CSV（首行表头=列名）'));
    expect(await screen.findByText(/导出单表失败：disk full/)).toBeTruthy();
    consoleError.mockRestore();
  });
});
