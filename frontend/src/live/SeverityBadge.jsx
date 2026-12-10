export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export const SEVERITY_GLYPHS = {
  CRITICAL: '◆',
  HIGH: '▲',
  MEDIUM: '●',
  LOW: '○',
  INFO: '▬',
};

export function normalizeSeverity(value) {
  return SEVERITIES.includes(value) ? value : 'INFO';
}

export default function SeverityBadge({ severity }) {
  const value = normalizeSeverity(severity);
  return <span className={`live-severity-chip severity-${value.toLowerCase()}`}>
    <span aria-hidden="true">{SEVERITY_GLYPHS[value]}</span>{value}
  </span>;
}
