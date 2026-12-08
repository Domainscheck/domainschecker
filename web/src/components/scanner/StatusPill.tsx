import { memo } from 'react';
import type { CheckStatus } from '../../types/diagnostics';

interface StatusPillProps {
  status: CheckStatus;
  label?: string;
  fixedWidth?: boolean;
  compact?: boolean;
}

const DEFAULT_LABELS: Record<CheckStatus, string> = {
  PASS: 'PASS',
  WARN: 'WARNING',
  FAIL: 'FAIL',
  UNAVAILABLE: 'UNAVAILABLE',
  INFO: 'INFO',
  NOT_CONFIGURED: 'NOT CONFIGURED',
  NOT_TESTED: 'NOT TESTED',
};

const COMPACT_LABELS: Record<CheckStatus, string> = {
  PASS: 'PASS',
  WARN: 'WARN',
  FAIL: 'FAIL',
  UNAVAILABLE: 'N/A',
  INFO: 'INFO',
  NOT_CONFIGURED: 'UNSET',
  NOT_TESTED: 'UNTESTED',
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
      className={`brutal-badge status-${status} ${fixedWidth ? 'w-[104px] justify-center' : ''}`}
    >
      {label ?? DEFAULT_LABELS[status]}
    </span>
  );
});
