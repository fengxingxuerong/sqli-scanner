// ClosableAlert —— 带关闭按钮的 Alert（D402）
// MUI 的关闭按钮 aria-label 固定是英文 "Close"，中文界面下读屏软件与自动化工具会串语言。
// 这里统一把关闭按钮的 aria-label 换成当前界面语言，其余行为与 <Alert> 完全一致。
import { Alert } from '@mui/material';
import type { AlertProps } from '@mui/material';
import { useTranslation } from 'react-i18next';

export default function ClosableAlert({ children, ...rest }: AlertProps) {
  const { t } = useTranslation();
  return (
    <Alert {...rest} slotProps={{ closeButton: { 'aria-label': t('common.close') } }}>
      {children}
    </Alert>
  );
}
