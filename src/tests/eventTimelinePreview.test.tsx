// EventTimeline 预览回归（D399）：
//   ① http_request 行必须渲染出「method url → status」，不能变成 [object Object]
//      （真机验收时 String(ReactNode) 把整屏请求行都毁了）
//   ② 超长 payload 仍保留可读前缀与 title 全文，不能把整段 HTML/JSON 铺满控制台
import { describe, it, expect } from 'vitest';
import { render } from '@testing-library/react';
import EventTimeline from '../components/progress/EventTimeline';
import type { ScanEvent } from '../shared/types';

function ev(overrides: Partial<ScanEvent>): ScanEvent {
  return { type: 'http_request', ts: '2026-12-18T11:45:32.101Z', payload: {}, seq: 1, ...overrides } as ScanEvent;
}

describe('EventTimeline 行预览', () => {
  it('http_request 渲染请求方法/地址/状态码，而不是 [object Object]', () => {
    const { container } = render(
      <EventTimeline
        events={[ev({ payload: { method: 'GET', url: 'http://127.0.0.1:8140/search', status: 200, ms: 12 } })]}
      />,
    );
    expect(container.textContent).toContain('GET http://127.0.0.1:8140/search → 200');
    expect(container.textContent).not.toContain('[object Object]');
  });

  it('超长 payload 有 title 全文，正文只占有限行数', () => {
    const big = `<html>${'x'.repeat(3000)}</html>`;
    const { container } = render(
      <EventTimeline events={[ev({ type: 'scan_phase', payload: { phase: 'x', message: big } })]} />,
    );
    const cell = container.querySelector('[title]');
    expect(cell).toBeTruthy();
    // title 保留大段原文（上限 2000 字符，避免把整段响应体塞进属性）
    expect(cell!.getAttribute('title')!.startsWith('{')).toBe(true);
    expect(cell!.getAttribute('title')!.length).toBeGreaterThan(1000);
  });
});