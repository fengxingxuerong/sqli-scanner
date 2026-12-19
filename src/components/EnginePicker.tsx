// EnginePicker —— 引擎选择区（D85 自 ScanWizard 拆出；D409 提到主区并面向小白重写）
// 搬移内容：内置 / sqlmap 两个 Chip + 小白引导 InfoHint + sqlmap 可用性预检
// （原 ScanWizard 的 sqlmapStatus state 与预检 effect 一并搬入，组件自包含）。
// 拆移动机：ScanWizardInner 函数体超复杂度基线（203 > 197），引擎区是自成一体的
// 状态 + 副作用块，拆出后两者都回到基线内；渲染结构与拆分前逐字一致。
//
// [D409] 用户诉求「图形化 sqlmap，给一个目标一键出漏洞报告」：入口原先埋在「高级设置」
// 折叠里，且叫「sqlmap 高级模式」，小白根本找不到。现改为常驻主区（ScanWizard 紧跟
// 目标地址），选中后直接给一句人话说明 + 就绪态，默认参数点「开始扫描」即出报告。

import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Box, Chip, Stack, Typography } from '@mui/material';
import { sqlmapClient } from '../shared/apiClient';
import InfoHint from './InfoHint';
import type { EngineType } from '../shared/types';

interface EnginePickerProps {
  engine: EngineType;
  running: boolean;
  onEngineChange: (e: EngineType) => void;
}

// sqlmap 可用性预检（选中 sqlmap 时才查；切回内置引擎即清空）
function useSqlmapStatus(engine: EngineType): { available: boolean } | null {
  const [status, setStatus] = useState<{ available: boolean } | null>(null);
  useEffect(() => {
    if (engine !== 'sqlmap') { setStatus(null); return; }
    let cancelled = false;
    sqlmapClient.status()
      .then((s) => { if (!cancelled) setStatus(s); })
      .catch(() => { if (!cancelled) setStatus({ available: false }); });
    return () => { cancelled = true; };
  }, [engine]);
  return status;
}

// 选中 sqlmap 后的状态行：就绪给绿字定心丸，不可用给警告（含修复指引）
function SqlmapStatusLine({ status }: { status: { available: boolean } | null }) {
  const { t } = useTranslation();
  if (status?.available === true) {
    return (
      <Typography variant="caption" sx={{ color: 'success.main', display: 'block', mt: 0.5 }}>
        {t('scan.engineSqlmapReady')}
      </Typography>
    );
  }
  if (status?.available === false) {
    return (
      <Alert severity="warning" variant="outlined" sx={{ mt: 1 }}>
        {t('scan.sqlmapUnavailable')}
      </Alert>
    );
  }
  return null;
}

export default function EnginePicker({ engine, running, onEngineChange }: EnginePickerProps) {
  const { t } = useTranslation();
  const sqlmapStatus = useSqlmapStatus(engine);

  return (
    <Box>
      <Stack
        direction="row"
        spacing={1}
        useFlexGap
        sx={{ alignItems: "center", flexWrap: "wrap" }}>
        <Typography variant="subtitle2" sx={{ color: "text.secondary" }}>{t('scan.engine')}</Typography>
        {/* [D85] 小白引导：两种引擎怎么选，一句话讲清 */}
        <InfoHint rich title={t('scan.engine')} text={t('configHints.enginePick')} />
        <Chip label={t('scan.engineBuiltin')} size="small"
          color={engine === 'builtin' ? 'primary' : 'default'}
          variant={engine === 'builtin' ? 'filled' : 'outlined'}
          aria-pressed={engine === 'builtin'}
          onClick={() => !running && onEngineChange('builtin')} />
        <Chip label={t('scan.engineSqlmap')} size="small"
          color={engine === 'sqlmap' ? 'secondary' : 'default'}
          variant={engine === 'sqlmap' ? 'filled' : 'outlined'}
          aria-pressed={engine === 'sqlmap'}
          onClick={() => !running && onEngineChange('sqlmap')} />
      </Stack>

      {/* [D409] 选中即解释：小白不用点问号也能看懂当前引擎会做什么 */}
      <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 0.75 }}>
        {t(engine === 'sqlmap' ? 'scan.engineSqlmapHint' : 'scan.engineBuiltinHint')}
      </Typography>
      {engine === 'sqlmap' && <SqlmapStatusLine status={sqlmapStatus} />}
    </Box>
  );
}