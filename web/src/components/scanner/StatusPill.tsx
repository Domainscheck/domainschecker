import { memo } from 'react';
import type { CheckStatus } from '../../types/diagnostics';

interface StatusPillProps {
  status: CheckStatus;
  label?: string;
  fixedWidth?: boolean;
  compact?: boolean;
}

const DEFAULT_LABELS: Record<CheckStatus, string> = {
  PASS: 'HEALTHY',
  WARN: 'WARNING',
  FAIL: 'CRITICAL',
  UNAVAILABLE: 'UNAVAILABLE',
  INFO: 'INFO',
};

const COMPACT_LABELS: Record<CheckStatus, string> = {
  PASS: 'PASS',
  WARN: 'WARN',
  FAIL: 'FAIL',
  UNAVAILABLE: 'N/A',
  INFO: 'INFO',
};

export const StatusPill = memo(function StatusPill({
  status,
  label,
  fixedWidth = false,
  compact = false,
}: StatusPillProps) {
  if (compact) {
    return (
      <span className={`brutal-badge-compact status-${status}`}>
        {label ?? COMPACT_LABELS[status]}
      </span>
    );
  }

  return (
    <span
      className={`brutal-badge status-${status} ${fixedWidth ? 'w-[86px] justify-center' : ''}`}
    >
      {label ?? DEFAULT_LABELS[status]}
    </span>
  );
});
