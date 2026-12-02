export const logSources = [
  { id: 'ssh', label: 'SSH Authentication', eventType: 'ssh_login' },
  { id: 'apache', label: 'Apache Access', eventType: 'apache_access' },
  { id: 'edr', label: 'EDR (synthetic JSONL)', eventType: 'edr' },
  { id: 'dns', label: 'DNS (synthetic JSONL)', eventType: 'dns' },
  { id: 'dhcp', label: 'DHCP (synthetic JSONL)', eventType: 'dhcp' },
  { id: 'sqlserver', label: 'SQL Server Audit (synthetic JSONL)', eventType: 'sqlserver_audit' },
  { id: 'postgresql', label: 'PostgreSQL Audit (synthetic JSONL)', eventType: 'postgresql_audit' },
];
