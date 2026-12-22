import { memo } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  MinusCircle,
} from 'lucide-react';
import type { CheckStatus } from '../../types/diagnostics';

interface StatusPillProps {
  status: CheckStatus;
  label?: string;
  fixedWidth?: boolean;
  compact?: boolean;
}

const DEFAULT_LABELS: Record<CheckStatus, string> = {
  PASS: 'Passed',
  WARN: 'Warning',
  FAIL: 'Critical',
  UNAVAILABLE: 'Incomplete',
  INFO: 'Note',
  NOT_CONFIGURED: 'Optional',
  NOT_TESTED: 'Not tested',
};

const COMPACT_LABELS: Record<CheckStatus, string> = {
  PASS: 'Passed',
  WARN: 'Warning',
  FAIL: 'Critical',
  UNAVAILABLE: 'Incomplete',
  INFO: 'Note',
  NOT_CONFIGURED: 'Optional',
  NOT_TESTED: 'Not tested',
};

function StatusIcon({ status, className }: { status: CheckStatus; className: string }) {
  switch (status) {
    case 'PASS':
      return <CheckCircle2 className={className} aria-hidden="true" />;
    case 'WARN':
      return <AlertTriangle className={className} aria-hidden="true" />;
    case 'FAIL':
      return <AlertCircle className={className} aria-hidden="true" />;
    case 'UNAVAILABLE':
      return <HelpCircle className={className} aria-hidden="true" />;
    case 'NOT_TESTED':
      return <MinusCircle className={className} aria-hidden="true" />;
    case 'NOT_CONFIGURED':
    case 'INFO':
    default:
      return <Info className={className} aria-hidden="true" />;
  }
}

export const StatusPill = memo(function StatusPill({
  status,
  label,
  fixedWidth = false,
  compact = false,
}: StatusPillProps) {
  if (compact) {
    return (
      <span className={`brutal-badge-compact gap-1 status-${status}`}>
        <StatusIcon status={status} className="h-3 w-3 shrink-0" />
        <span>{label ?? COMPACT_LABELS[status]}</span>
      </span>
    );
  }

  return (
    <span
      className={`brutal-badge gap-1.5 status-${status} ${fixedWidth ? 'w-[120px] justify-center' : ''}`}
    >
      <StatusIcon status={status} className="h-3.5 w-3.5 shrink-0" />
      <span>{label ?? DEFAULT_LABELS[status]}</span>
    </span>
  );
});
