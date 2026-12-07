import type { CheckStatus } from '../../types/diagnostics';

interface StatusPillProps {
  status: CheckStatus;
  label?: string;
}

export function StatusPill({ status, label }: StatusPillProps) {
  return (
    <span className={`brutal-badge status-${status}`}>
      {label ?? status}
    </span>
  );
}
