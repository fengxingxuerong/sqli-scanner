// [D387] 历史页筛选工具栏：搜索目标/scanId + 风险等级 / 结果 / 来源筛选 + 结果计数与清除。
import {
  Box, Button, FormControl, InputAdornment, InputLabel, MenuItem, Select, Stack, TextField, Typography,
} from '@mui/material';
import SearchIcon from '@mui/icons-material/Search';
import FilterAltOffIcon from '@mui/icons-material/FilterAltOff';
import { useTranslation } from 'react-i18next';
import type { HistoryFilter, ResultFilter, RiskFilter, SourceFilter } from '../shared/historyQuery';

interface HistoryToolbarProps {
  filter: HistoryFilter;
  active: boolean;
  matched: number;
  total: number;
  onPatch: (patch: Partial<HistoryFilter>) => void;
  onReset: () => void;
}

export default function HistoryToolbar({ filter, active, matched, total, onPatch, onReset }: HistoryToolbarProps) {
  const { t } = useTranslation();
  return (
    <Box className="mb-4">
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} sx={{ flexWrap: 'wrap', alignItems: { md: 'center' } }}>
        <TextField
          size="small"
          value={filter.query}
          onChange={(e) => onPatch({ query: e.target.value })}
          placeholder={t('history.searchPlaceholder')}
          slotProps={{
            htmlInput: { 'aria-label': t('history.searchLabel') },
            input: {
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon fontSize="small" />
                </InputAdornment>
              ),
            },
          }}
          sx={{ flex: '1 1 240px', minWidth: 0 }}
        />
        <FormControl size="small" sx={{ minWidth: 128, flex: { xs: '1 1 128px', md: '0 0 auto' } }}>
          <InputLabel id="history-risk-label">{t('history.filterRisk')}</InputLabel>
          <Select
            labelId="history-risk-label"
            label={t('history.filterRisk')}
            value={filter.risk}
            onChange={(e) => onPatch({ risk: e.target.value as RiskFilter })}
          >
            <MenuItem value="all">{t('history.filterAll')}</MenuItem>
            <MenuItem value="Critical">{t('risk.critical')}</MenuItem>
            <MenuItem value="High">{t('risk.high')}</MenuItem>
            <MenuItem value="Medium">{t('risk.medium')}</MenuItem>
            <MenuItem value="Low">{t('risk.low')}</MenuItem>
            <MenuItem value="unknown">{t('history.riskUnknown')}</MenuItem>
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 136, flex: { xs: '1 1 136px', md: '0 0 auto' } }}>
          <InputLabel id="history-result-label">{t('history.filterResult')}</InputLabel>
          <Select
            labelId="history-result-label"
            label={t('history.filterResult')}
            value={filter.result}
            onChange={(e) => onPatch({ result: e.target.value as ResultFilter })}
          >
            <MenuItem value="all">{t('history.filterAll')}</MenuItem>
            <MenuItem value="vulns">{t('history.filterVulns')}</MenuItem>
            <MenuItem value="clean">{t('history.filterClean')}</MenuItem>
            <MenuItem value="inconclusive">{t('history.filterInconclusive')}</MenuItem>
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 140, flex: { xs: '1 1 140px', md: '0 0 auto' } }}>
          <InputLabel id="history-source-label">{t('history.filterSource')}</InputLabel>
          <Select
            labelId="history-source-label"
            label={t('history.filterSource')}
            value={filter.source}
            onChange={(e) => onPatch({ source: e.target.value as SourceFilter })}
          >
            <MenuItem value="all">{t('history.filterAll')}</MenuItem>
            <MenuItem value="server">{t('history.filterSourceServer')}</MenuItem>
            <MenuItem value="local">{t('history.filterSourceLocal')}</MenuItem>
          </Select>
        </FormControl>
        {active && (
          <Button size="small" variant="text" startIcon={<FilterAltOffIcon />} onClick={onReset} sx={{ flexShrink: 0 }}>
            {t('history.clearFilters')}
          </Button>
        )}
      </Stack>
      {active && (
        <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
          {t('history.filterSummary', { matched, total })}
        </Typography>
      )}
    </Box>
  );
}
