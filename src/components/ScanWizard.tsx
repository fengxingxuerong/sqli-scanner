// ScanWizard —— 扫描向导：URL 输入 + 开始/停止按钮 + 高级设置 + WAF 建议

import { memo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Box, Card, CardContent, Button, TextField, Stack, Typography, Alert,
  Collapse, Divider, InputAdornment,
} from '@mui/material';
import { ExpandMore, ExpandLess } from '@mui/icons-material';
import TargetForm from './TargetForm';
import ClosableAlert from './ClosableAlert';
import ScanConfigPanel from './ScanConfigPanel';
import SqlmapOptions from './SqlmapOptions';
import EnginePicker from './EnginePicker';
import { ScanWizardHeader, ScanIntensitySelector, ScanActionButtons } from './ScanWizardControls';
import { useScanUrlInput } from '../hooks/useScanUrlInput';
import ScanAutoDiscovery from './ScanAutoDiscovery';
import ScanSessionBar from './ScanSessionBar';
import { isActiveScan } from '../shared/scanSession';
import type { ScanPresetId } from '../shared/scanPresets';
import type { MethodType, ScanConfig, SqlmapConfig, WafDetectedPayload, EngineType } from '../shared/types';

// ── Props ──
interface ScanWizardProps {
  url: string;
  /** [D418] 当前扫描会话 id：有会话且非 pending/error 时切换为紧凑任务条（由 ScanWizardSwitch 判定） */
  scanId?: string | null;
  onRestart?: () => void;
  method: MethodType;
  bodyText: string;
  cookieText: string;
  headerText: string;
  config: ScanConfig;
  sqlmapConfig: SqlmapConfig;
  engine: EngineType;
  running: boolean;
  starting?: boolean;
  error: string;
  wafSuggestion: WafDetectedPayload | null;
  status: string;
  /** 当前生效的扫描预设档位（受控，null = 未选过任何预设） */
  activePreset?: ScanPresetId | null;
  onUrlChange: (v: string) => void;
  onMethodChange: (m: MethodType) => void;
  onBodyTextChange: (v: string) => void;
  onCookieTextChange: (v: string) => void;
  onHeaderTextChange: (v: string) => void;
  onConfigChange: (patch: Partial<ScanConfig>) => void;
  onSqlmapConfigChange: (patch: Partial<SqlmapConfig>) => void;
  onEngineChange: (e: EngineType) => void;
  onErrorClear: () => void;
  onStart: () => void;
  onStop: () => void;
  onPause: () => void;
  onResume: () => void;
  /** 应用扫描预设档位（quick / standard / deep） */
  onApplyPreset?: (id: ScanPresetId) => void;
  /** [D391] 无参数目标自动发现开关（默认开） */
  autoDiscover?: boolean;
  onAutoDiscoverChange?: (v: boolean) => void;
}

// WAF 建议提示条（拆出以控主组件行数）
function WafSuggestionAlert({
  wafSuggestion, onApply,
}: { wafSuggestion: WafDetectedPayload | null; onApply: () => void }) {
  const { t } = useTranslation();
  if (!wafSuggestion || wafSuggestion.vendors.length === 0) return null;
  return (
    <Alert severity="info" variant="outlined" className="mt-3"
      action={<Button color="primary" size="small" onClick={onApply}>{t('waf.applySuggestion')}</Button>}>
      {t('waf.detected', { vendors: wafSuggestion.vendors.map((v) => v.vendor).join('、') })}
      {'，'}
      {t('waf.suggestedTamper', { plugins: wafSuggestion.suggestions[0]?.plugins.join(' + ') || '—' })}
      {'（'}
      {t('waf.applyHint')}
      {'）。'}
    </Alert>
  );
}

// H3：memo 化 —— ScanPage 在扫描中因 status/report 等变化重渲染时，
// 若表单 props 未变（回调已由父级 useCallback/setter 稳定化），跳过整棵向导子树的 diff。
function ScanWizardInner(props: ScanWizardProps) {
  const { t } = useTranslation();
  const {
    url, method, bodyText, cookieText, headerText, config, sqlmapConfig,
    engine, running, starting, error, wafSuggestion, status, activePreset,
    onUrlChange, onMethodChange, onBodyTextChange, onCookieTextChange, onHeaderTextChange,
    onConfigChange, onSqlmapConfigChange, onEngineChange, onErrorClear,
    onStart, onStop, onPause, onResume, onApplyPreset,
    autoDiscover = true, onAutoDiscoverChange,
  } = props;

  const [advancedOpen, setAdvancedOpen] = useState(false);
  const { autoHint, setAutoHint, clearAutoHint, handleUrlChange } = useScanUrlInput({
    onUrlChange, onMethodChange, onBodyTextChange, onCookieTextChange, onHeaderTextChange,
  });

  const applyWafSuggestion = () => {
    if (!wafSuggestion || !wafSuggestion.suggestions.length) return;
    const recommended = wafSuggestion.suggestions[0].plugins;
    onConfigChange({
      wafEvasion: {
        ...config.wafEvasion,
        tamper: { ...config.wafEvasion.tamper, plugins: [...recommended] },
      },
    });
  };

  return (
    <>
      {/* 标题 */}
      <ScanWizardHeader />

      {error && (
        <ClosableAlert severity="error" className="mb-3" onClose={onErrorClear}>{error}</ClosableAlert>
      )}

      {/* 主卡片 */}
      <Card variant="outlined" className="cyber-panel cyber-clip cyber-panel--scan" sx={{ borderRadius: 0 }}>
        <CardContent sx={{ p: { xs: 2.5, md: 4 } }}>
          <TextField
            fullWidth
            label={t('scan.urlLabel')}
            placeholder={t('scan.urlPlaceholder')}
            value={url}
            onChange={(e) => handleUrlChange(e.target.value)}
            disabled={running}
            helperText={t('scan.urlHelper')}
            slotProps={{ input: { startAdornment: <InputAdornment position="start">🔗</InputAdornment> } }}
          />

          {autoHint && (
            <ClosableAlert severity="info" variant="outlined" className="mt-2" onClose={() => setAutoHint('')}>{autoHint}</ClosableAlert>
          )}

          {/* [D391] 自动发现开关：显式参数优先；组件内只显示当前是否真的会生效 */}
          <ScanAutoDiscovery
            url={url} method={method} engine={engine}
            bodyText={bodyText} cookieText={cookieText} headerText={headerText}
            config={config} activePreset={activePreset}
            enabled={autoDiscover} running={running}
            onChange={(v) => onAutoDiscoverChange?.(v)}
          />

          {/* [D409] 引擎选择常驻主区（原先埋在「高级设置」折叠里，小白找不到 sqlmap）：
              目标地址 → 选引擎（内置快速 / sqlmap 深度检测）→ 强度 → 一键开始 */}
          <Box sx={{ mt: 3 }}><EnginePicker engine={engine} running={running} onEngineChange={onEngineChange} /></Box>

          {/* [D107] 扫描强度三档：原本预设 chips 埋在「高级设置」折叠里，
              新用户第一次打开只看到一个 URL 框，不知道该选多重。提到主区后，
              「快 / 标准 / 深」一眼可选，选中档位即时显示它改了什么。 */}
          <ScanIntensitySelector
            engine={engine}
            sqlmapConfig={sqlmapConfig}
            activePreset={activePreset}
            running={running}
            onApplyPreset={onApplyPreset}
          />

          {/* 大按钮 + 暂停/续跑 */}
          <ScanActionButtons
            engine={engine}
            running={running}
            starting={starting}
            status={status}
            onStart={onStart}
            onStop={onStop}
            onPause={onPause}
            onResume={onResume}
          />

          <Stack direction="row" className="mt-2" sx={{ justifyContent: "space-between", alignItems: "center" }}>
            <Button size="small" onClick={() => setAdvancedOpen(!advancedOpen)}
              endIcon={advancedOpen ? <ExpandLess /> : <ExpandMore />}>
              {t('scan.advanced')}
            </Button>
            <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('scan.advancedHint')}</Typography>
          </Stack>

          <Collapse in={advancedOpen}>
            <Box className="pt-2 space-y-4">
              <Divider />
              <TargetForm
                url={url} method={method} bodyText={bodyText}
                cookieText={cookieText} headerText={headerText}
                onChange={(p) => {
                  const keys = Object.keys(p);
                  // 仅 URL 单独变化（用户手动输入）→ 触发粘贴自动识别；
                  // 请求文件导入等多字段 patch → 直接整体填充，不再自动识别
                  if (p.url !== undefined && keys.length === 1) {
                    handleUrlChange(p.url);
                  } else {
                    if (p.url !== undefined) onUrlChange(p.url);
                    if (p.method !== undefined) onMethodChange(p.method);
                    if (p.bodyText !== undefined) onBodyTextChange(p.bodyText);
                    if (p.cookieText !== undefined) onCookieTextChange(p.cookieText);
                    if (p.headerText !== undefined) onHeaderTextChange(p.headerText);
                    clearAutoHint();
                  }
                }}
              />

              <ScanConfigPanel
                config={config} mode={engine}
                onChange={(patch) => onConfigChange(patch)}
                wafSuggestion={wafSuggestion?.suggestions}
                activePreset={activePreset}
                onApplyPreset={onApplyPreset}
              />

              {engine === 'sqlmap' && (
                <SqlmapOptions config={sqlmapConfig} onChange={(patch) => onSqlmapConfigChange(patch)} />
              )}
            </Box>
          </Collapse>
        </CardContent>
      </Card>

      {/* WAF 建议 */}
      <WafSuggestionAlert wafSuggestion={wafSuggestion} onApply={applyWafSuggestion} />
    </>
  );
}

// [D418] 会话态切换壳：空闲/出错展示完整向导（ScanWizardInner 保持原样守基线），
// 开始后展示紧凑任务条，避免整块配置表单+过期右栏挤走进度和结果。
function ScanWizardSwitch(props: ScanWizardProps) {
  if (!isActiveScan(props.scanId, props.status)) return <ScanWizardInner {...props} />;
  return (
    <ScanSessionBar
      url={props.url}
      engine={props.engine}
      status={props.status}
      activePreset={props.activePreset}
      sqlmapConfig={props.sqlmapConfig}
      onStop={props.onStop}
      onPause={props.onPause}
      onResume={props.onResume}
      onRestart={() => props.onRestart?.()}
    />
  );
}

const ScanWizard = memo(ScanWizardSwitch);
export default ScanWizard;
