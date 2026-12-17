// [D387] 统一操作反馈：成功/失败/警告/信息统一走 Snackbar + Alert，避免各页面各写一套。
import { useCallback, useState } from 'react';

export type FeedbackSeverity = 'success' | 'error' | 'warning' | 'info';

export interface OperationFeedbackState {
  message: string;
  severity: FeedbackSeverity;
}

export function useOperationFeedback() {
  const [feedback, setFeedback] = useState<OperationFeedbackState | null>(null);
  const notify = useCallback((message: string, severity: FeedbackSeverity = 'success') => {
    setFeedback({ message, severity });
  }, []);
  const clear = useCallback(() => setFeedback(null), []);
  return { feedback, notify, clear };
}

export default useOperationFeedback;
