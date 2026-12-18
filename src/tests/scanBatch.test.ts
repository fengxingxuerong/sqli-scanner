// [D403] 批量清单纯函数：集合解析结果 / URL 列表文本 → 可勾选的目标条目。
import { describe, it, expect } from 'vitest';
import {
  BATCH_LIST_MAX,
  BATCH_RUN_MAX,
  buildBatchItemsFromCollection,
  buildBatchItemsFromUrlList,
  type CollectionParseItem,
  type CollectionParseResult,
} from '../shared/scanBatch';

function collection(items: CollectionParseItem[], warnings: string[] = []): CollectionParseResult {
  return { format: 'burp', total: items.length, truncated: false, items, warnings };
}

const RAW_POST = [
  'POST /login HTTP/1.1',
  'Host: t.local',
  'Content-Type: application/x-www-form-urlencoded',
  '',
  'user=admin&pass=1',
].join('\r\n');
const RAW_GET = 'GET /search?q=1 HTTP/1.1\r\nHost: t.local\r\n\r\n';
const RAW_HOME = 'GET / HTTP/1.1\r\nHost: t.local\r\n\r\n';
const RAW_HEAD = 'HEAD /x HTTP/1.1\r\nHost: t.local\r\n\r\n';

describe('buildBatchItemsFromCollection', () => {
  it('集合条目 → 表单文本与参数计数（query 与 body 都算参数）', () => {
    const out = buildBatchItemsFromCollection(collection([
      { method: 'POST', url: 'http://t.local/login', label: 'POST /login', raw: RAW_POST },
      { method: 'GET', url: 'http://t.local/search?q=1', label: 'GET /search?q=1', raw: RAW_GET },
    ]));
    expect(out.items).toHaveLength(2);
    expect(out.items[0]).toMatchObject({
      id: 'b0',
      method: 'POST',
      url: 'http://t.local/login',
      label: 'POST /login',
      paramCount: 2,
      status: 'pending',
      selected: true,
    });
    // body 由前端 requestParser 还原成表单 JSON —— 与「单请求文件导入」同一语义
    expect(JSON.parse(out.items[0].bodyText)).toEqual({ user: 'admin', pass: '1' });
    expect(out.items[1].paramCount).toBe(1);
    expect(out.items[1].bodyText).toBe('');
    expect(out.skipped).toBe(0);
  });

  it('有参数的目标默认勾选，无参数的不勾（避免整批去爬首页）', () => {
    const out = buildBatchItemsFromCollection(collection([
      { method: 'GET', url: 'http://t.local/', label: '', raw: RAW_HOME },
      { method: 'GET', url: 'http://t.local/search?q=1', label: '', raw: RAW_GET },
    ]));
    expect(out.items.map((i) => i.selected)).toEqual([false, true]);
    expect(out.items[0].label).toBe('GET http://t.local/');
  });

  it('全部无参数时默认全选', () => {
    const out = buildBatchItemsFromCollection(collection([
      { method: 'GET', url: 'http://t.local/', label: '', raw: RAW_HOME },
    ]));
    expect(out.items[0].selected).toBe(true);
  });

  it('重复条目、方法越界、非 http(s)、报文解析失败都跳过并计数（不静默丢）', () => {
    const out = buildBatchItemsFromCollection(collection([
      { method: 'GET', url: 'http://t.local/search?q=1', label: '', raw: RAW_GET },
      { method: 'GET', url: 'http://t.local/search?q=1', label: '', raw: RAW_GET },
      { method: 'HEAD', url: 'http://t.local/x', label: '', raw: RAW_HEAD },
      { method: 'GET', url: 'ftp://t.local/x', label: '', raw: RAW_GET },
      { method: 'GET', url: 'http://t.local/y', label: '', raw: '这不是报文' },
    ], ['服务端警告']));
    expect(out.items).toHaveLength(1);
    expect(out.skipped).toBe(4);
    expect(out.warnings[0]).toBe('服务端警告');
  });

  it('清单上限 200：超出部分不导入并给出警告；默认勾选不超过单批上限', () => {
    const many = Array.from({ length: 230 }, (_, i) => ({
      method: 'GET',
      url: `http://t.local/p${i}?id=${i}`,
      label: '',
      raw: `GET /p${i}?id=${i} HTTP/1.1\r\nHost: t.local\r\n\r\n`,
    }));
    const out = buildBatchItemsFromCollection(collection(many));
    expect(out.items).toHaveLength(BATCH_LIST_MAX);
    expect(out.skipped).toBe(30);
    expect(out.items.filter((i) => i.selected)).toHaveLength(BATCH_RUN_MAX);
    expect(out.warnings.some((w) => w.includes(String(BATCH_LIST_MAX)))).toBe(true);
  });
});

describe('buildBatchItemsFromUrlList', () => {
  it('每行一个 URL：注释与空行不算目标，重复与非 http(s) 跳过并计数', () => {
    const out = buildBatchItemsFromUrlList([
      '# 注释',
      '',
      'http://t.local/a?id=1',
      'http://t.local/a?id=1',
      'ftp://t.local/b',
      'http://t.local/home',
    ].join('\n'));
    expect(out.items.map((i) => i.url)).toEqual(['http://t.local/a?id=1', 'http://t.local/home']);
    expect(out.items.map((i) => i.paramCount)).toEqual([1, 0]);
    expect(out.skipped).toBe(2);
    expect(out.items.every((i) => i.selected && i.method === 'GET' && i.status === 'pending')).toBe(true);
  });

  it('不是 URL 的文本（解析不出目标）→ 空清单', () => {
    const out = buildBatchItemsFromUrlList('login: admin\npassword: 123');
    expect(out.items).toHaveLength(0);
    expect(out.skipped).toBe(2);
  });
});
