import { describe, expect, it } from 'vitest';
import { redactDiagnosticLine, redactDiagnosticText } from '../shared/diagnosticRedaction';

describe('diagnosticRedaction 统一脱敏', () => {
  it.each([
    ['https://user:supersecret@example.test/path', 'supersecret'],
    ['Authorization: Bearer abc123token', 'abc123token'],
    ['Cookie: session=xyz987; theme=dark', 'xyz987'],
    ['{"token":"deadbeefcafe","name":"demo"}', 'deadbeefcafe'],
    ['password=hunter2&user=a', 'hunter2'],
    ['http://127.0.0.1:4567/api/scans?token=secretQueryValue', 'secretQueryValue'],
    ['ENGINE_TOKEN=0123456789abcdef0123456789abcdef', '0123456789abcdef0123456789abcdef'],
    ['SCAN_API_TOKEN=env-secret-value', 'env-secret-value'],
    ['C:\\Users\\张三\\AppData\\Local\\sqli-scanner\\launcher.log', '张三'],
    ['/home/alice/.config/app.log', 'alice'],
  ])('脱敏敏感串 %#', (input, secret) => {
    const out = redactDiagnosticText(input);
    expect(out).not.toContain(secret);
  });

  it('保留可读的正常诊断文本与路径结构', () => {
    const out = redactDiagnosticText('应用版本: 1.4.2 路径: C:\\Users\\demo\\AppData\\Local');
    expect(out).toContain('1.4.2');
    expect(out).toContain('C:\\Users\\<user>\\AppData\\Local');
  });

  it('redactDiagnosticLine 压成单行并截断', () => {
    const out = redactDiagnosticLine('first\nsecond Authorization: Bearer topsecret ' + 'x'.repeat(300), 60);
    expect(out).not.toContain('\n');
    expect(out).not.toContain('topsecret');
    expect(out.length).toBeLessThanOrEqual(61);
  });
});
