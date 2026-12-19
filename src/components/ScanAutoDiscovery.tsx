// ScanAutoDiscovery —— 无参数目标的自动发现开关 + 生效提示（D391）。
//
// 为什么单独成组件：原 ScanWizardInner 已贴着复杂度基线（142 行 / 25 圈），直接塞入
// 表单解析 + 计划计算 + 两个 UI 分支会把函数推到 170 行 / 29 圈，违反「存量只许变浅」。
// 这里把「算不打算自动发现」和「展示」整体外移，ScanWizard 只传 props。
import { useTranslation } from 'react-i18next';
import { Alert, FormControlLabel, Switch } from '@mui/material';
import { parseScanFormInputs } from '../shared/scanFormParse';
import { planBareTargetDiscovery } from '../shared/scanAutoDiscovery';
import type { ScanPresetId } from '../shared/scanPresets';
import type { EngineType, MethodType, ScanConfig } from '../shared/types';

interface ScanAutoDiscoveryProps {
  url: string;
  method: MethodType;
  engine: EngineType;
  bodyText: string;
  cookieText: string;
  headerText: string;
  config: ScanConfig;
  activePreset?: ScanPresetId | null;
  enabled: boolean;
  running: boolean;
  onChange: (v: boolean) => void;
}

export default function ScanAutoDiscovery({
  url, method, engine, bodyText, cookieText, headerText,
  config, activePreset, enabled, running, onChange,
}: ScanAutoDiscoveryProps) {
  const { t } = useTranslation();
  // [D409] sqlmap 自身负责探测参数（桥不消费 autoDiscover），展示这个开关只会误导小白
  if (engine === 'sqlmap') return null;
  // 解析失败与显式参数都不提示：避免「其实不会自动发现」却给用户假承诺。
  const parsed = parseScanFormInputs({ url, bodyText, cookieText, headerText });
  const applied = 'errorKey' in parsed ? false : planBareTargetDiscovery({
    url, method, engine,
    bodyParams: parsed.bodyParams, cookieParams: parsed.cookieParams, headerParams: parsed.headerParams,
    config, activePreset, enabled,
  }).applied;

  return (
    <>
      <FormControlLabel
        className="mt-1"
        control={
          <Switch
            size="small"
            checked={enabled}
            disabled={running}
            onChange={(e) => onChange(e.target.checked)}
          />
        }
        label={t('scan.autoDiscoverLabel')}
      />
      {applied && (
        <Alert severity="info" variant="outlined" className="mt-1">
          {t('scan.autoDiscoveryHint')}
        </Alert>
      )}
    </>
  );
}
