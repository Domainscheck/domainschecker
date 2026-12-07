import { memo } from 'react';
import type { CheckStatus } from '../../types/diagnostics';

interface StatusPillProps {
  status: CheckStatus;
  label?: string;
  fixedWidth?: boolean;
}

const DEFAULT_LABELS: Record<CheckStatus, string> = {
  PASS: 'HEALTHY',
  WARN: 'WARNING',
  FAIL: 'CRITICAL',
  UNAVAILABLE: 'UNAVAILABLE',
  INFO: 'INFO',
};

export const StatusPill = memo(function StatusPill({
  status,
  label,
  fixedWidth = false,
}: StatusPillProps) {
  return (
    <span
      className={`brutal-badge status-${status} ${fixedWidth ? 'min-w-[88px] justify-center' : ''}`}
    >
      {label ?? DEFAULT_LABELS[status]}
    </span>
  );
});
