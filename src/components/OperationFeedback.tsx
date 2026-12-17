// [D387] 统一操作反馈展示：底部居中 Snackbar + Alert，成功短停留、失败停留更久便于阅读。
import { Alert, Snackbar } from '@mui/material';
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
      <Alert severity={feedback?.severity ?? 'info'} variant="filled" onClose={onClose} role="status">
        {feedback?.message ?? ''}
      </Alert>
    </Snackbar>
  );
}
