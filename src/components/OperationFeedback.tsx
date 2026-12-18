// [D387] 统一操作反馈展示：底部居中 Snackbar + Alert，成功短停留、失败停留更久便于阅读。
import { Snackbar } from '@mui/material';
import ClosableAlert from './ClosableAlert';
import type { OperationFeedbackState } from '../hooks/useOperationFeedback';

interface OperationFeedbackProps {
  feedback: OperationFeedbackState | null;
  onClose: () => void;
}

export default function OperationFeedback({ feedback, onClose }: OperationFeedbackProps) {
  return (
    <Snackbar
      open={!!feedback}
      autoHideDuration={feedback?.severity === 'error' ? 6000 : 3000}
      onClose={onClose}
      anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
    >
      {/* [D402] 关闭按钮 aria-label 跟随界面语言（默认英文 Close，中文界面会串语言） */}
      <ClosableAlert severity={feedback?.severity ?? 'info'} variant="filled" onClose={onClose} role="status">
        {feedback?.message ?? ''}
      </ClosableAlert>
    </Snackbar>
  );
}
