import { useEffect, useRef, useState } from 'react';
import { logSources } from './logSources.js';
import { alertLabel } from './alertLabels.js';
import './kpi.css';

const TITLES = {
  events: 'Total events',
  findings: 'Active findings',
  critical: 'Critical findings',
  incidents: 'Open incidents',
};
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const PAGE_SIZE = 25;

function RecordDetails({ record, kind, apiFetch }) {
  const [incident, setIncident] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const loadIncident = async event => {
    if (kind !== 'incidents' || !apiFetch || !event.currentTarget.open || incident || loading) return;
    setLoading(true);
    setError('');
    try {
      const response = await apiFetch(`/incidents/${encodeURIComponent(record.id)}`);
      setIncident(await response.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const evidence = kind === 'events' ? [record.raw_log]
    : kind === 'incidents' ? incident?.alerts?.flatMap(alert => alert.evidence || []).map(item => item.raw_log)
      : record.evidence?.map(item => item.raw_log);
  const ips = kind === 'incidents' ? record.entities?.ips : [record.source_ip];
  const affected = kind === 'events' ? [record.username !== '-' && record.username, record.hostname, record.path]
    : kind === 'incidents' ? [...(record.entities?.users || []), ...(record.entities?.hosts || []), ...(record.entities?.paths || [])]
      : [...(record.affected_users || []), ...(record.affected_hosts || []),
        ...(record.affected_domains || []), ...(record.affected_paths || [])];
  const name = kind === 'events' ? record.event_type : kind === 'incidents' ? record.title : alertLabel(record.alert_type);
  const timestamp = kind === 'incidents' ? record.last_seen : record.timestamp;
  const preview = kind === 'events' ? record.raw_log
    : kind === 'incidents' ? record.summary : record.evidence?.[0]?.raw_log;

  return <details className="kpi-record" onToggle={loadIncident}>
    <summary>
      <span><b className="kpi-record-name">{name?.replaceAll('_', ' ')}</b><small>{affected.filter(Boolean).join(', ') || 'No affected entity recorded'}</small></span>
      <span>{timestamp || '—'}</span>
      <span>{record.severity || '—'} · {kind === 'events' ? record.status : kind === 'incidents' ? record.status : 'Unresolved'}</span>
      <span>{ips?.filter(Boolean).join(', ') || '—'}<small>{kind === 'incidents' ? record.id : record.incident_id || 'No related incident'}</small></span>
      <span className="kpi-preview">{preview || 'No evidence preview available.'}</span>
    </summary>
    <div className="kpi-record-detail">
      <p><b>Source IP:</b> {ips?.filter(Boolean).join(', ') || '—'}</p>
      <p><b>Affected user, host or path:</b> {affected.filter(Boolean).join(', ') || '—'}</p>
      {kind !== 'events' && kind !== 'incidents' && <p><b>Affected domains:</b> {record.affected_domains?.join(', ') || '—'}</p>}
      <p><b>Related incident:</b> {kind === 'incidents' ? record.id : record.incident_id || '—'}</p>
      {record.description && <p>{record.description}</p>}
      {record.summary && <p>{record.summary}</p>}
      {record.mitre_id && <p>MITRE: {record.mitre_id} · {record.mitre_technique} · {record.tactic}</p>}
      {loading && <p>Loading incident evidence…</p>}
      {error && <p role="alert">Could not load incident evidence: {error}</p>}
      <b>Evidence</b>
      {evidence?.filter(Boolean).length ? evidence.filter(Boolean).map((line, index) => <pre key={index}>{line}</pre>)
        : !loading && !error && <p>No evidence recorded.</p>}
    </div>
  </details>;
}

export default function KpiDialog({ kind, apiFetch, onClose, source, localRecords, minute, initialSeverity = '' }) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState(initialSeverity);
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(0);
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const dialogRef = useRef(null);

  useEffect(() => {
    const previousFocus = document.activeElement;
    dialogRef.current?.focus();
    const handleKey = event => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      } else if (event.key === 'Tab') {
        const nodes = [...dialogRef.current.querySelectorAll('button:not(:disabled), input, select, summary, [tabindex="0"]')];
        if (!nodes.length) return;
        if (event.shiftKey && (document.activeElement === nodes[0] || document.activeElement === dialogRef.current)) {
          event.preventDefault();
          nodes[nodes.length - 1].focus();
        } else if (!event.shiftKey && document.activeElement === nodes[nodes.length - 1]) {
          event.preventDefault();
          nodes[0].focus();
        }
      }
    };
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('keydown', handleKey);
      previousFocus?.focus();
    };
  }, [onClose]);

  useEffect(() => {
    if (localRecords) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ kind, limit: String(PAGE_SIZE), offset: String(page * PAGE_SIZE) });
    if (search.trim()) params.set('search', search.trim());
    if (source) params.set('source', source.eventType);
    else if (filter) params.set(kind === 'events' ? 'source' : 'severity', filter);
    if (status) params.set('status', status);
    setLoading(true);
    setError('');
    apiFetch(`/dashboard/records?${params}`, { signal: controller.signal })
      .then(response => response.json())
      .then(result => { setData(result); setLoading(false); })
      .catch(e => {
        if (e.name !== 'AbortError') { setError(e.message); setLoading(false); }
      });
    return () => controller.abort();
  }, [apiFetch, kind, search, filter, status, page, source, localRecords]);

  const changeFilter = setter => event => { setter(event.target.value); setPage(0); };
  const filteredRecords = localRecords?.filter(record => {
    const timestamp = (record.event_timestamp || record.timestamp || record.last_seen || '').replace('T', ' ');
    return (!minute || timestamp.slice(0, 16) === minute.replace('T', ' ').slice(0, 16)) &&
      (!filter || record.severity === filter) && (!status || record.status === status) &&
      (!search.trim() || JSON.stringify(record).toLowerCase().includes(search.trim().toLowerCase()));
  });
  const displayData = localRecords ? { items: filteredRecords.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE), total: filteredRecords.length } : data;
  const displayLoading = localRecords ? false : loading;
  return <div className="kpi-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) onClose(); }}>
    <section className="kpi-dialog" role="dialog" aria-modal="true" aria-labelledby="kpi-dialog-title" tabIndex="-1" ref={dialogRef}>
      <header className="kpi-header">
        <div><p className="eyebrow">DASHBOARD RECORDS</p><h2 id="kpi-dialog-title">{source ? source.label : TITLES[kind]}</h2></div>
        <button className="icon-button" onClick={onClose} aria-label="Close dialog">×</button>
      </header>
      {localRecords && <p className="kpi-local-note">{minute ? `Minute: ${minute}. ` : ''}Showing available Live records{kind === 'findings' ? ' (up to 200 recent alerts)' : ''}.</p>}
      <div className="kpi-toolbar">
        <input aria-label="Search records" placeholder="Search records…" maxLength={200} value={search} onChange={changeFilter(setSearch)} />
        {kind === 'events' && !source && <select aria-label="Filter event source" value={filter} onChange={changeFilter(setFilter)}><option value="">All event types</option>{logSources.map(item => <option value={item.eventType} key={item.id}>{item.label}</option>)}</select>}
        {(kind === 'findings' || kind === 'incidents') && <select aria-label="Filter severity" value={filter} onChange={changeFilter(setFilter)}><option value="">All severities</option>{SEVERITIES.map(value => <option key={value}>{value}</option>)}</select>}
        {(kind === 'events' || kind === 'incidents') && <select aria-label="Filter status" value={status} onChange={changeFilter(setStatus)}><option value="">All statuses</option>{(kind === 'events' ? ['success', 'failed', 'unknown'] : ['New', 'Open', 'Investigating']).map(value => <option key={value}>{value}</option>)}</select>}
      </div>
      <div className="kpi-content" aria-live="polite">
        {displayLoading ? <p className="kpi-message">Loading records…</p> : error ? <p className="error-box" role="alert">{error}</p>
          : displayData?.items.length ? <><div className="kpi-columns"><span>NAME / TYPE</span><span>TIMESTAMP</span><span>SEVERITY / STATUS</span><span>SOURCE IP</span></div>{displayData.items.map(record => <RecordDetails key={record.id} record={record} kind={kind} apiFetch={apiFetch} />)}</>
            : <p className="kpi-message">No records match these filters.</p>}
      </div>
      <footer className="kpi-footer">
        <span>{displayData ? `${displayData.total} matching records` : '—'}</span>
        <div><button className="button secondary" onClick={() => setPage(page - 1)} disabled={displayLoading || page === 0}>Previous</button>
          <span>Page {page + 1}</span><button className="button secondary" onClick={() => setPage(page + 1)} disabled={displayLoading || !displayData || (page + 1) * PAGE_SIZE >= displayData.total}>Next</button></div>
      </footer>
    </section>
  </div>;
}
