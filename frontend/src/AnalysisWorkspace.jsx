import { useCallback, useEffect, useState } from 'react';
import { logSources } from './logSources.js';
import { alertLabel } from './alertLabels.js';
import './analysis.css';

const sources = Object.fromEntries(logSources.map(({ id, label }) => [id, label]));
sources.mixed = 'Mixed Analysis';
const sourceNames = {
  ssh: 'SSH', apache: 'Apache', edr: 'EDR', dns: 'DNS', dhcp: 'DHCP',
  sqlserver: 'SQL Server', postgresql: 'PostgreSQL',
};
const eventSource = {
  ssh_login: 'SSH', apache_access: 'Apache', edr: 'EDR', dns: 'DNS',
  dhcp: 'DHCP', sqlserver_audit: 'SQL Server', postgresql_audit: 'PostgreSQL',
};

function saveReport(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 5000);
}

export default function AnalysisWorkspace({ apiFetch, openIncident, refresh }) {
  const [history, setHistory] = useState([]);
  const [source, setSource] = useState('ssh');
  const [text, setText] = useState('');
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [fileKey, setFileKey] = useState(0);
  const [reportOpen, setReportOpen] = useState(false);
  useEffect(() => {
    if (!reportOpen) return undefined;
    const handleKey = event => {
      if (event.key === 'Escape') setReportOpen(false);
    };
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [reportOpen]);

  const loadHistory = useCallback(async () => {
    const response = await apiFetch('/analysis?limit=500');
    setHistory(await response.json());
  }, [apiFetch]);
  useEffect(() => { loadHistory().catch(e => setError(e.message)); }, [loadHistory]);
  async function open(id) {
    setBusy(true); setError('');
    try {
      const response = await apiFetch(`/analysis/${encodeURIComponent(id)}`);
      setResult(await response.json());
      setReportOpen(true);
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  }

  async function submit(event) {
    event.preventDefault();
    setBusy(true); setError('');
    try {
      const body = new FormData();
      if (file) body.append('file', file);
      else body.append('text', text);
      const response = await apiFetch(`/analysis?source=${encodeURIComponent(source)}`, { method: 'POST', body });
      setResult(await response.json());
      setReportOpen(true);
      await Promise.all([loadHistory(), refresh()]);
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  }

  async function rename(batch) {
    const name = window.prompt('Rename analysis', batch.name);
    if (name === null) return;
    if (!name.trim()) { setError('Analysis name cannot be blank'); return; }
    setError('');
    try {
      const response = await apiFetch(`/analysis/${encodeURIComponent(batch.id)}`, {
        method: 'PATCH', body: JSON.stringify({ name: name.trim() }),
      });
      const updated = await response.json();
      if (result?.id === batch.id) setResult(updated);
      await loadHistory();
    } catch (e) { setError(e.message); }
  }

  async function remove(batch) {
    if (!window.confirm(`Delete analysis "${batch.name}"? Events, alerts and incidents will be retained.`)) return;
    setError('');
    try {
      await apiFetch(`/analysis/${encodeURIComponent(batch.id)}`, { method: 'DELETE' });
      if (result?.id === batch.id) { setResult(null); setReportOpen(false); }
      await loadHistory();
    } catch (e) { setError(e.message); }
  }

  function reset() {
    setResult(null); setReportOpen(false); setText(''); setFile(null); setFileKey(key => key + 1); setError('');
  }

  async function downloadReport(format) {
    try {
      const response = await apiFetch(`/analysis/${encodeURIComponent(result.id)}/export/${format}`);
      saveReport(await response.blob(), `secvanta-analysis-${result.id}.${format}`);
    } catch (e) { setError(e.message); }
  }

  const sourceFindings = (result?.alerts || []).map(alert => ({
    ...alert,
    reportSources: [...new Set((alert.evidence || []).map(item => eventSource[item.event_type]).filter(Boolean))],
  }));
  const ips = new Set(result?.alerts.flatMap(alert => alert.affected_ips || []) || []);
  const entities = new Set(result?.alerts.flatMap(alert => [
    ...(alert.affected_users || []), ...(alert.affected_paths || []),
    ...(alert.affected_hosts || []), ...(alert.affected_domains || []),
  ]) || []);

  const reportBody = result && <div className="analysis-results">
    <h3>Submission Summary</h3>
    <p><b>{sources[result.source] || result.source}</b> · {result.created_at} UTC · Batch <span className="mono">{result.id}</span></p>
    <div className="analysis-counts">{[
      ['Lines', result.lines_read], ['Parsed', result.ingested + result.duplicates],
      ['Ingested', result.ingested], ['Duplicates', result.duplicates],
      ['Ignored', result.ignored], ['Errors', result.errors.length],
      ['Unclassified', (result.line_results || []).filter(line => line.status === 'unclassified').length],
      ['Findings', result.alerts_created], ['Affected IPs', ips.size], ['Affected entities', entities.size],
    ].map(([label, count]) => <div key={label}><b>{count}</b><small>{label}</small></div>)}</div>
    <h3>Source Breakdown</h3>
    {Object.entries(result.source_counts || {}).map(([sourceId, counts]) => <p key={sourceId}>
      <b>{sourceNames[sourceId] || sourceId}</b>: {counts.lines} lines · {counts.ingested} ingested ·
      {counts.duplicates} duplicates · {counts.errors} errors · {counts.ignored} ignored ·
      {sourceFindings.filter(alert => alert.reportSources.includes(sourceNames[sourceId])).length} findings
    </p>)}
    {!!result.errors.length && <details open><summary>Parsing errors ({result.errors.length})</summary>{result.errors.map((item, index) => <p key={index}>Line {item.line} · {sourceNames[item.source] || item.source || 'Unknown source'}: {item.message}</p>)}</details>}
    <h3>Original Input and Source Identification</h3>
    {result.line_results?.length ? <div className="analysis-original-lines">{result.line_results.map(line => <div className="analysis-evidence" key={line.line_number}>
      <small>Line {line.line_number} — {sourceNames[line.source] || (line.source ? sources[line.source] : 'Unclassified')} · {line.format || 'format unavailable'} · {line.status}</small>
      <pre>{line.raw_line}</pre>
      {line.error && <small>{line.error}</small>}
    </div>)}</div> : <div className="analysis-evidence"><pre>{result.input_text || 'Original input was not retained for this legacy report.'}</pre></div>}
    {result.line_results?.some(line => line.status === 'unclassified') && <details open>
      <summary>Unclassified Lines ({result.line_results.filter(line => line.status === 'unclassified').length})</summary>
      {result.line_results.filter(line => line.status === 'unclassified').map(line => <p key={line.line_number}>Line {line.line_number}: {line.raw_line}</p>)}
    </details>}
    <h3>Detected Security Findings</h3>
    {!sourceFindings.length && <p className="muted">No new findings were generated for this submission.</p>}
    {sourceFindings.map(alert => <details className="analysis-finding" key={alert.id}>
      <summary><b>{alertLabel(alert.alert_type)}</b><span>{alert.reportSources.join(', ') || 'Source unavailable'} · {alert.severity} · {alert.confidence} confidence · {alert.source_ip}</span></summary>
      <p>{alert.description}</p>
      <p>Detected: {alert.timestamp} · Event time: {alert.event_timestamp || '—'}</p>
      <p>Users: {alert.affected_users?.join(', ') || '—'} · Hosts: {alert.affected_hosts?.join(', ') || '—'}</p>
      <p>Domains: {alert.affected_domains?.join(', ') || '—'} · Database objects / paths: {alert.affected_paths?.join(', ') || '—'}</p>
      <p>MITRE: {alert.mitre_id || 'Not mapped'} {alert.mitre_technique} {alert.tactic && `· ${alert.tactic}`}</p>
      <p>Recommended remediation: {alert.remediation?.join(' · ') || 'Investigate the activity'}</p>
      {alert.incident_snapshot ? <div><p>Incident at analysis: {alert.incident_snapshot.id} · {alert.incident_snapshot.severity} · {alert.incident_snapshot.status} · Risk {alert.incident_snapshot.risk_score}</p><p>{alert.incident_snapshot.summary}</p><p>Entities: {Object.entries(alert.incident_snapshot.entities || {}).map(([kind, values]) => `${kind}: ${values.join(', ') || '—'}`).join(' · ')}</p></div> : <p className="muted">Original incident snapshot unavailable for this finding.</p>}
      {alert.incident_id && <p>Current {alert.incident_relation || ''} incident: <button className="analysis-link" onClick={() => openIncident(alert.incident_id)}>{alert.incident_id}</button> · {alert.incident_severity} · {alert.incident_status}</p>}
      <h4>Matched Evidence</h4>
      {alert.evidence.map((item, index) => <div className="analysis-evidence" key={index}>      <small>{item.line_number ? `Line ${item.line_number} · ` : ''}Event #{item.event_id || '—'} · Source batch {item.source_batch_id || 'unavailable'} · {sourceNames[item.source] || eventSource[item.event_type] || item.event_type} · {item.timestamp} · {item.hostname || item.source_ip}</small><pre>{item.raw_log}</pre></div>)}
    </details>)}
    <details className="analysis-unmatched"><summary>Analyzed Events Without Detections ({result.unmatched_events.length})</summary>
      <p className="muted">Events not included in newly generated findings; duplicates and suppressed findings are not necessarily benign.</p>
      {result.unmatched_events.map(event => <div className="analysis-evidence" key={event.id}><small>Event #{event.id} · {event.timestamp} · {eventSource[event.event_type] || event.event_type}{!event.batch_inserted && ' · duplicate'}</small><pre>{event.raw_log}</pre></div>)}
    </details>
  </div>;

  return <section id="analysis-workspace" className="analysis-workspace panel section-panel">
    <div className="panel-heading"><div><p className="eyebrow">INVESTIGATION WORKSPACE</p><h2>Log Analysis Results</h2></div><button className="button secondary" onClick={reset}>New Analysis</button></div>
    <div className="analysis-layout">
      <aside className="analysis-history"><h3>Analysis History</h3>
        {!history.length && <p className="muted">No saved submissions.</p>}
        {history.map(batch => <div className={`analysis-history-item ${result?.id === batch.id ? 'selected' : ''}`} key={batch.id}>
          <button className="history-open" onClick={() => open(batch.id)}><b>{batch.name}</b><small>{sources[batch.source] || batch.source} · {batch.created_at} · {batch.alerts_created} findings</small></button>
        </div>)}
      </aside>
      <div className="analysis-main">
        <form className="analysis-form" onSubmit={submit}>
          <label>Log source<select value={source} onChange={event => setSource(event.target.value)}>{Object.entries(sources).map(([key, label]) => <option value={key} key={key}>{label}</option>)}</select></label>
          <label>Paste log records<textarea rows="5" value={text} onChange={event => setText(event.target.value)} placeholder="Paste log lines here…" /></label>
          <label>Or upload a file<input key={fileKey} type="file" onChange={event => setFile(event.target.files[0] || null)} /></label>
          <button className="button primary" disabled={busy || (!file && !text.trim())}>{busy ? 'Analyzing…' : 'Analyze'}</button>
          {file && <small className="muted">The uploaded file takes precedence over pasted text.</small>}
        </form>
        {error && <div className="error-box" role="alert">{error}</div>}
        {busy && <p>Loading analysis…</p>}
        {!reportOpen && reportBody}
      </div>
    </div>
    {result && reportOpen && <div className="analysis-report-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) setReportOpen(false); }}>
      <section className="analysis-report-dialog" role="dialog" aria-modal="true" aria-labelledby="analysis-report-title">
        <header className="analysis-report-header">
          <div className="analysis-report-actions">
            <h2 id="analysis-report-title">{result.name}</h2>
            <button className="button tiny secondary" onClick={() => rename(result)}>Rename</button>
            <button className="button tiny secondary" onClick={() => remove(result)}>Delete</button>
          </div>
          <button className="icon-button" aria-label="Close analysis report" onClick={() => setReportOpen(false)}>×</button>
        </header>
        <div className="analysis-report-scroll">{error && <div role="alert" className="error-box">{error}</div>}{reportBody}</div>
        <footer className="analysis-report-footer">
          {['pdf', 'json', 'csv'].map(format => <button key={format} className="button secondary" onClick={() => downloadReport(format)}>Download {format.toUpperCase()}</button>)}
        </footer>
      </section>
    </div>}
  </section>;
}
