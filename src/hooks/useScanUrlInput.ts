// useScanUrlInput —— URL 输入与原始请求/curl 粘贴自动识别（D391）。
//
// 从 ScanWizardInner 拆出：这块自身有 3 个分支 + 6 个回填回调，留在向导里会顶破
// 「存量只许变浅」的复杂度基线。识别语义逐字迁移，行为零变化。
import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { tryAutoDetect, looksLikeRawRequest } from '../shared/requestParser';
import type { MethodType } from '../shared/types';

interface UrlInputParams {
  onUrlChange: (v: string) => void;
  onMethodChange: (m: MethodType) => void;
  onBodyTextChange: (v: string) => void;
  onCookieTextChange: (v: string) => void;
  onHeaderTextChange: (v: string) => void;
}

export function useScanUrlInput(p: UrlInputParams) {
  const { t } = useTranslation();
  const [autoHint, setAutoHint] = useState('');
  const clearAutoHint = useCallback(() => setAutoHint(''), []);
  const { onUrlChange, onMethodChange, onBodyTextChange, onCookieTextChange, onHeaderTextChange } = p;

  const handleUrlChange = useCallback((v: string) => {
    onUrlChange(v);
    const detected = tryAutoDetect(v);
    if (detected) {
      // 仅当规范化 URL 与输入不同才二次回填：避免同一 keystroke 双重 setState。
      if (detected.url !== v) onUrlChange(detected.url);
      onMethodChange(detected.method);
      if (detected.cookieText) onCookieTextChange(detected.cookieText);
      if (detected.headerText) onHeaderTextChange(detected.headerText);
      if (detected.bodyText) onBodyTextChange(detected.bodyText);
      setAutoHint(t('scan.autoDetected', { method: detected.method, url: detected.url }));
    } else if (looksLikeRawRequest(v)) {
      setAutoHint(t('scan.autoDetectFailed'));
    } else {
      setAutoHint('');
    }
  }, [onUrlChange, onMethodChange, onBodyTextChange, onCookieTextChange, onHeaderTextChange, t]);

  return { autoHint, setAutoHint, clearAutoHint, handleUrlChange };
}

export default useScanUrlInput;
