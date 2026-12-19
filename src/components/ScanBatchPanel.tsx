// [D403] 批量扫描面板：集合导入 / URL 列表 → 勾选目标 → 串行排队扫描。
//
// 位置约定：没有导入目标时只占一行（折叠），不挤占「扫描向导 → 结果卡」的首屏动线；
// 一旦有清单或队列在跑就自动展开。
//
// [D404] 引擎 / 拖库放开：不再禁用 sqlmap 引擎与「拖库」——整批用当前选中的引擎跑；
// 破坏性开关（自带拖库 / sqlmap 拖库·OS Shell·读文件）由整批二次确认兜底（ScanBatchConfirmDialog）。
import { useCallback, useEffect, useRef, useState, type RefObject } from 'react';
import { useTranslation } from 'react-i18next';
import { Link as RouterLink } from 'react-router-dom';
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Collapse, Dialog, DialogActions,
  DialogContent, DialogTitle, LinearProgress, List, ListItem, ListItemText, Stack, TextField, Typography,
} from '@mui/material';
import { ExpandLess, ExpandMore } from '@mui/icons-material';
import ClosableAlert from './ClosableAlert';
import ScanBatchConfirmDialog from './ScanBatchConfirmDialog';
import { apiClient } from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';
import {
  BATCH_RUN_MAX,
  buildBatchItemsFromCollection,
  buildBatchItemsFromUrlList,
  type BatchItem,
  type BatchItemStatus,
  type CollectionParseResult,
} from '../shared/scanBatch';
import { destructiveKind, type DestructiveKind } from '../shared/scanDestructive';
import { startBatchScan, stopBatchScan } from '../store/batchRunner';
import { useScanStore } from '../store/scanStore';
import type { EngineType, ScanConfig, SqlmapConfig } from '../shared/types';
import type { ScanPresetId } from '../shared/scanPresets';

type Translate = (key: string, opts?: Record<string, unknown>) => string;

// 动作引用在 store 创建时就固定了，不需要订阅：直接取（也避免一串同构 selector 触发重复代码门禁）
const batchActions = useScanStore.getState();

const STATUS_COLOR: Record<BatchItemStatus, 'default' | 'info' | 'success' | 'error' | 'warning'> = {
  pending: 'default',
  running: 'info',
  completed: 'success',
  failed: 'error',
  stopped: 'warning',
  skipped: 'default',
};

/** 面板的三个派生开关（抽出去让主组件的分支数留在复杂度软上限内）。 */
function panelFlags(open: boolean, items: BatchItem[], running: boolean, importing: boolean, selectedCount: number) {
  return {
    expanded: open || items.length > 0,
    locked: running || importing,
    canStart: !running && selectedCount > 0 && selectedCount <= BATCH_RUN_MAX,
  };
}

/** 导入文本 → 清单：服务端解析出条目就用集合结果，否则退回「每行一个 URL」。 */
function buildOutcome(text: string, result: CollectionParseResult) {
  return result.items.length ? buildBatchItemsFromCollection(result) : buildBatchItemsFromUrlList(text);
}

/** 异常 → 给用户看的一句话。 */
function errorMessage(e: unknown, t: Translate, fallbackKey: string): string {
  return e instanceof Error ? e.message : t(fallbackKey);
}

function ScanBatchItemRow({ item, locked, onToggle }: { item: BatchItem; locked: boolean; onToggle: (id: string) => void }) {
  const { t } = useTranslation();
  const reportLink = item.status === 'completed' && item.scanId ? (
    <Button component={RouterLink} to={`/report/${item.scanId}`} size="small">{t('batch.viewReport')}</Button>
  ) : null;
  return (
    <ListItem dense disableGutters secondaryAction={reportLink}>
      <Checkbox
        size="small"
        edge="start"
        checked={item.selected}
        disabled={locked || item.status !== 'pending'}
        onChange={() => onToggle(item.id)}
        slotProps={{ input: { 'aria-label': item.url } }}
      />
      <ListItemText
        slotProps={{ primary: { component: 'div' }, secondary: { component: 'div' } }}
        primary={(
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center', minWidth: 0 }}>
            <Chip size="small" label={item.method} />
            <Typography variant="body2" noWrap title={item.url}>{item.url}</Typography>
          </Stack>
        )}
        secondary={(
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
            <Chip size="small" color={STATUS_COLOR[item.status]} label={t(`batch.status.${item.status}`)} />
            <Typography variant="caption" color="text.secondary">{t('batch.itemMeta', { count: item.paramCount })}</Typography>
            {item.status === 'completed' && (
              <Typography variant="caption" color="text.secondary">{t('batch.itemVulns', { count: item.vulnCount ?? 0 })}</Typography>
            )}
            {item.error && <Typography variant="caption" color="error">{item.error}</Typography>}
          </Stack>
        )}
      />
    </ListItem>
  );
}

interface QueueProps {
  items: BatchItem[];
  source: string;
  warnings: string[];
  running: boolean;
  hasFinished: boolean;
  engine: EngineType;
  destructive: DestructiveKind | null;
  canStart: boolean;
  selectedCount: number;
  doneCount: number;
  onToggle: (id: string) => void;
  onClear: () => void;
  onReset: () => void;
  onStart: () => void;
}

/** 清单区：导入结果、目标列表、开始/停止入口。 */
function ScanBatchQueue(props: QueueProps) {
  const { t } = useTranslation();
  const { items, running, destructive, selectedCount } = props;
  if (items.length === 0) {
    return <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>{t('batch.empty')}</Typography>;
  }
  return (
    <>
      <Typography variant="body2" sx={{ mt: 1 }}>
        {t('batch.imported', { source: t(`batch.source.${props.source}`), count: items.length })}
      </Typography>
      {props.warnings.length > 0 && (
        <Alert severity="warning" sx={{ mt: 1, whiteSpace: 'pre-line' }}>{props.warnings.join('\n')}</Alert>
      )}
      <List dense sx={{ maxHeight: 220, overflow: 'auto' }}>
        {items.map((item) => <ScanBatchItemRow key={item.id} item={item} locked={running} onToggle={props.onToggle} />)}
      </List>
      {props.engine === 'sqlmap' && (
        <Alert severity="info" sx={{ mt: 1 }}>{t('batch.engineSqlmapNote')}</Alert>
      )}
      {destructive && (
        <Alert severity="warning" sx={{ mt: 1 }}>
          {destructive === 'sqlmap' ? t('batch.destructive.sqlmap') : t('batch.destructive.extract')}
        </Alert>
      )}
      {selectedCount > BATCH_RUN_MAX && (
        <Alert severity="warning" sx={{ mt: 1 }}>{t('batch.errors.tooMany', { max: BATCH_RUN_MAX })}</Alert>
      )}
      <Stack direction="row" spacing={1} sx={{ mt: 1, alignItems: 'center' }}>
        <Button variant="contained" size="small" disabled={!props.canStart} onClick={props.onStart}>
          {t('batch.start', { count: selectedCount })}
        </Button>
        <Typography variant="caption" color="text.secondary">
          {t('batch.progress', { done: props.doneCount, total: items.length })}
        </Typography>
      </Stack>
      <Stack direction="row" spacing={1} sx={{ mt: 1, flexWrap: 'wrap' }}>
        <Button size="small" color="inherit" disabled={running} onClick={props.onClear}>{t('batch.clear')}</Button>
        {props.hasFinished && (
          <Button size="small" color="inherit" disabled={running} onClick={props.onReset}>{t('batch.reset')}</Button>
        )}
      </Stack>
      <Typography variant="caption" color="text.secondary">{t('batch.stopEndsBatch')}</Typography>
    </>
  );
}

interface HeaderProps {
  count: number;
  running: boolean;
  expanded: boolean;
  onToggle: () => void;
  onStop: () => void;
}

/** 标题行：折叠开关 + 运行中的进度条与「停止整批」。 */
function ScanBatchHeader({ count, running, expanded, onToggle, onStop }: HeaderProps) {
  const { t } = useTranslation();
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
      <Button size="small" color="inherit" onClick={onToggle} endIcon={expanded ? <ExpandLess /> : <ExpandMore />}>
        {count > 0 ? t('batch.titleCount', { count }) : t('batch.title')}
      </Button>
      {running && <LinearProgress sx={{ flex: 1 }} />}
      {running && <Button size="small" color="error" onClick={onStop}>{t('batch.stop')}</Button>}
    </Stack>
  );
}

interface PasteDialogProps {
  open: boolean;
  text: string;
  busy: boolean;
  onTextChange: (v: string) => void;
  onClose: () => void;
  onConfirm: () => void;
}

function ScanBatchPasteDialog({ open, text, busy, onTextChange, onClose, onConfirm }: PasteDialogProps) {
  const { t } = useTranslation();
  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{t('batch.pasteTitle')}</DialogTitle>
      <DialogContent>
        <TextField
          autoFocus
          fullWidth
          multiline
          minRows={6}
          value={text}
          onChange={(e) => onTextChange(e.target.value)}
          placeholder={t('batch.pastePlaceholder')}
          slotProps={{ htmlInput: { 'aria-label': t('batch.pasteTitle') } }}
        />
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!text.trim() || busy} onClick={onConfirm}>{t('batch.pasteConfirm')}</Button>
      </DialogActions>
    </Dialog>
  );
}

interface ScanBatchPanelProps {
  engine: EngineType;
  config: ScanConfig;
  sqlmapConfig: SqlmapConfig;
  activePreset: ScanPresetId | null;
  autoDiscover: boolean;
}

/** 导入成功后把整张卡片滚进右栏可视区（清单与「开始批量扫描」常在首屏之下）。 */
function useBatchReveal(cardRef: RefObject<HTMLDivElement | null>, expanded: boolean, items: BatchItem[]) {
  const revealRef = useRef(false);
  const wasExpandedRef = useRef(false);
  const revealCard = useCallback(() => {
    if (!revealRef.current) return;
    revealRef.current = false;
    cardRef.current?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
  }, [cardRef, revealRef]);
  useEffect(() => {
    if (wasExpandedRef.current) revealCard();
    wasExpandedRef.current = expanded;
  }, [items, expanded, revealCard]);
  return { revealRef, revealCard };
}

export default function ScanBatchPanel({ engine, config, sqlmapConfig, activePreset, autoDiscover }: ScanBatchPanelProps) {
  const { t } = useTranslation();
  const items = useScanStore((s) => s.batchItems);
  const batchRunning = useScanStore((s) => s.batchRunning);
  const batchSource = useScanStore((s) => s.batchSource);
  const batchWarnings = useScanStore((s) => s.batchWarnings);
  const [open, setOpen] = useState(false);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteText, setPasteText] = useState('');
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState('');
  const [confirmKind, setConfirmKind] = useState<DestructiveKind | null>(null);
  // 导入成功后把整张卡片滚进右栏可视区：清单与「开始批量扫描」常在首屏之下（真机实测默认窗口下被裁）。
  const cardRef = useRef<HTMLDivElement>(null);

  const selectedCount = items.filter((i) => i.selected && i.status === 'pending').length;
  const doneCount = items.filter((i) => !['pending', 'running', 'skipped'].includes(i.status)).length;
  const hasFinished = items.some((i) => i.status !== 'pending');
  const destructive = destructiveKind(engine, config, sqlmapConfig);
  const { expanded, locked, canStart } = panelFlags(open, items, batchRunning, importing, selectedCount);
  // 面板本来就在展开态（手动开过，或带着旧清单）→ 清单更新后直接滚；折叠态首次导入 → 等展开动画结束再滚。
  const { revealRef, revealCard } = useBatchReveal(cardRef, expanded, items);

  const importText = useCallback(async (text: string, source: string) => {
    setError('');
    setImporting(true);
    try {
      // 桌面版引擎按需拉起：解析端点在引擎进程里，必须先确保它活着。
      await tauriBridge.ensureEngineReady(t('common.engineUnavailable'));
      const result = await apiClient.post<CollectionParseResult>('/collection/parse', { text });
      const outcome = buildOutcome(text, result);
      if (!outcome.items.length) {
        setError(t('batch.errors.noTargets'));
        return;
      }
      revealRef.current = true;
      batchActions.setBatchImport(outcome.items, { source, warnings: outcome.warnings });
      setPasteOpen(false);
      setPasteText('');
    } catch (e) {
      setError(errorMessage(e, t, 'batch.errors.importFailed'));
    } finally {
      setImporting(false);
    }
  }, [t, revealRef]);

  const handleFile = useCallback(async () => {
    const content = await tauriBridge.openTextFile('.xml,.har,.json,.yaml,.yml,.txt,.req,.http');
    if (content == null) return; // 用户取消
    await importText(content, 'file');
  }, [importText]);

  const launch = useCallback(() => {
    setError('');
    void startBatchScan({ engine, config, sqlmapConfig, activePreset, autoDiscover })
      .catch((e) => setError(errorMessage(e, t, 'batch.errors.startFailed')));
  }, [engine, config, sqlmapConfig, activePreset, autoDiscover, t]);

  const handleStart = useCallback(() => {
    if (destructive) { setConfirmKind(destructive); return; }
    launch();
  }, [destructive, launch]);

  return (
    <Card ref={cardRef} variant="outlined" sx={{ borderRadius: 0 }}>
      <CardContent sx={{ p: 2 }}>
        <ScanBatchHeader
          count={items.length}
          running={batchRunning}
          expanded={expanded}
          onToggle={() => setOpen(!open)}
          onStop={() => void stopBatchScan()}
        />

        <Collapse in={expanded} unmountOnExit onEntered={revealCard}>
          <Box sx={{ pt: 1.5 }}>
            <Typography variant="caption" color="text.secondary">{t('batch.hint')}</Typography>
            {error && <ClosableAlert severity="error" sx={{ mt: 1 }} onClose={() => setError('')}>{error}</ClosableAlert>}
            <Stack direction="row" spacing={1} sx={{ mt: 1, flexWrap: 'wrap' }}>
              <Button size="small" variant="outlined" disabled={locked} onClick={() => void handleFile()}>{t('batch.importFile')}</Button>
              <Button size="small" variant="outlined" disabled={locked} onClick={() => setPasteOpen(true)}>{t('batch.paste')}</Button>
            </Stack>
            <ScanBatchQueue
              items={items} source={batchSource} warnings={batchWarnings} running={batchRunning}
              hasFinished={hasFinished} engine={engine} destructive={destructive} canStart={canStart} selectedCount={selectedCount}
              doneCount={doneCount} onToggle={batchActions.toggleBatchItem} onClear={batchActions.clearBatch} onReset={batchActions.resetBatchRun} onStart={handleStart}
            />
          </Box>
        </Collapse>

        <ScanBatchPasteDialog
          open={pasteOpen}
          text={pasteText}
          busy={importing}
          onTextChange={setPasteText}
          onClose={() => setPasteOpen(false)}
          onConfirm={() => void importText(pasteText, 'paste')}
        />
        <ScanBatchConfirmDialog
          kind={confirmKind}
          count={selectedCount}
          onCancel={() => setConfirmKind(null)}
          onConfirm={() => { setConfirmKind(null); launch(); }}
        />
      </CardContent>
    </Card>
  );
}
