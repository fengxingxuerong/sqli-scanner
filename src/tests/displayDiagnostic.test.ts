import { describe, expect, it } from 'vitest';
import { displayDiagnostic } from '../shared/displayDiagnostic';

describe('displayDiagnostic', () => {
  it.each(['Cookie: demo', 'api_key=demo', 'https://example.invalid/?id=1',
    'C:\\Users\\demo\\app', 'line\nline', 'a'.repeat(513), '', null])('suppresses unsafe diagnostic %#', value => {
    expect(displayDiagnostic(value, 'fallback')).toBe('fallback');
  });
  it('keeps a short readable error', () => {
    expect(displayDiagnostic('  File missing  ', 'fallback')).toBe('File missing');
  });
});
