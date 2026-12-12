import { useCallback, useEffect, useState } from 'react';
import './chart.css';
import KpiDialog from './KpiDialog.jsx';
import AnalysisWorkspace from './AnalysisWorkspace.jsx';
import LiveMonitoring from './LiveMonitoring.jsx';
import LiveIncidentDetail from './live/IncidentDetail.jsx';
import { FindingRow, IncidentCard } from './FeedCards.jsx';
import { logSources } from './logSources.js';
import { alertLabel } from './alertLabels.js';
import Icon from './Icons.jsx';
import './login.css';

const API = '/api';
const statuses = ['New', 'Open', 'Investigating', 'Resolved', 'False Positive'];
const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function App() {
  const [mode, setMode] = useState(() => {
    try { return localStorage.getItem('secvanta-mode') === 'live' ? 'live' : 'manual'; }
    catch { return 'manual'; }
  });
  const [login, setLogin] = useState({ username: '', password: '' });
  const [credentials, setCredentials] = useState(null);
  const [stats, setStats] = useState(null);
  const [eventCounts, setEventCounts] = useState(null);
  const [logs, setLogs] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [detail, setDetail] = useState(null);
  const [detailError, setDetailError] = useState('');
  const [liveActionError, setLiveActionError] = useState('');
  const [failedLiveIncidentId, setFailedLiveIncidentId] = useState('');
  const [analysis, setAnalysis] = useState(null);
  const [liveAiStatus, setLiveAiStatus] = useState(null);
  const [liveMlStatus, setLiveMlStatus] = useState(null);
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [kpiDialog, setKpiDialog] = useState(null);
  const closeKpiDialog = useCallback(() => setKpiDialog(null), []);

  useEffect(() => {
    try { localStorage.setItem('secvanta-mode', mode); } catch { /* Storage may be unavailable. */ }
  }, [mode]);

  const apiFetch = useCallback(async (path, options = {}, auth = credentials) => {
    const headers = new Headers(options.headers || {});
    if (auth) headers.set('Authorization', `Basic ${btoa(`${auth.username}:${auth.password}`)}`);
    if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    const response = await fetch(`${API}${path}`, { ...options, headers });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(body.error || `Request failed (${response.status})`);
    }
    return response;
  }, [credentials]);

  const refresh = useCallback(async (auth = credentials, reportError = setError) => {
    if (!auth) return;
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams({ limit: '500' });
      if (query.trim()) params.set('search', query.trim());
      if (sourceFilter) params.set('event_type', sourceFilter);
      const alertParams = new URLSearchParams({ limit: '200' });
      if (severityFilter) alertParams.set('severity', severityFilter);
      if (query.trim()) alertParams.set('search', query.trim());
      const [statsResponse, logsResponse, alertsResponse, incidentsResponse, countsResponse] = await Promise.all([
        apiFetch('/stats', {}, auth),
        apiFetch(`/logs?${params}`, {}, auth),
        apiFetch(`/alerts?${alertParams}`, {}, auth),
        apiFetch(`/incidents?limit=200${statusFilter ? `&status=${encodeURIComponent(statusFilter)}` : ''}${query.trim() ? `&search=${encodeURIComponent(query.trim())}` : ''}`, {}, auth),
        apiFetch('/dashboard/event-counts', {}, auth),
      ]);
      setStats(await statsResponse.json());
      setLogs(await logsResponse.json());
      setAlerts(await alertsResponse.json());
      setIncidents(await incidentsResponse.json());
      setEventCounts(await countsResponse.json());
    } catch (e) {
      reportError(e.message);
    } finally {
      setLoading(false);
    }
  }, [apiFetch, credentials, query, severityFilter, sourceFilter, statusFilter]);

  useEffect(() => {
    if (credentials) refresh(credentials);
  }, [credentials, refresh]);

  const submitLogin = async event => {
    event.preventDefault();
    setError('');
    const auth = { ...login };
    try {
      await apiFetch('/stats', {}, auth);
      setCredentials(auth);
    } catch (e) { setError(e.message); }
  };

  const openIncident = async id => {
    setError(''); setDetailError(''); setLiveActionError(''); setFailedLiveIncidentId(''); setAnalysis(null);
    try {
      const response = await apiFetch(`/incidents/${encodeURIComponent(id)}`);
      setDetail(await response.json());
    } catch (e) {
      if (mode === 'live') {
        setFailedLiveIncidentId(id);
        setLiveActionError(e.message);
      }
      else setError(e.message);
    }
  };

  const updateIncident = async changes => {
    if (!detail) return;
    setDetailError('');
    try {
      const response = await apiFetch(`/incidents/${encodeURIComponent(detail.id)}`, {
        method: 'PATCH', body: JSON.stringify(changes),
      });
      setDetail({ ...detail, ...await response.json() });
      await refresh(credentials, mode === 'live' ? setDetailError : setError);
    } catch (e) {
      if (mode === 'live') setDetailError(e.message);
      else setError(e.message);
    }
  };

  const changeIncidentStatus = status => {
    if (status !== 'False Positive') return updateIncident({ status });
    const reason = window.prompt('Reason for marking this incident as a false positive:');
    if (reason?.trim()) return updateIncident({ status, false_positive_reason: reason.trim() });
  };

  const submitNote = async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const note = new FormData(form).get('note')?.toString().trim();
    if (!note || !detail) return;
    setDetailError('');
    try {
      await apiFetch(`/incidents/${encodeURIComponent(detail.id)}/notes`, { method: 'POST', body: JSON.stringify({ note }) });
      form.reset();
      await openIncident(detail.id);
    } catch (e) {
      if (mode === 'live') setDetailError(e.message);
      else setError(e.message);
    }
  };

  const runAnalysis = async () => {
    if (!detail) return;
    setDetailError('');
    setNotice('');
    try {
      const response = await apiFetch(`/incidents/${encodeURIComponent(detail.id)}/analyze`, { method: 'POST' });
      setAnalysis(await response.json());
      const refreshed = await apiFetch(`/incidents/${encodeURIComponent(detail.id)}`);
      setDetail(await refreshed.json());
    } catch (e) {
      if (mode === 'live') setDetailError(e.message);
      else setError(e.message);
    }
  };

  const downloadReport = async format => {
    if (!detail) return;
    setDetailError('');
    try {
      const response = await apiFetch(`/reports/${format}?incident_id=${encodeURIComponent(detail.id)}`);
      const blob = await response.blob();
      saveBlob(blob, `secvanta-${detail.id}.${format}`);
    } catch (e) {
      if (mode === 'live') setDetailError(e.message);
      else setError(e.message);
    }
  };

  const loadDemo = async () => {
    setError(''); setNotice('');
    try {
      const response = await apiFetch('/demo/ingest', { method: 'POST' });
      const result = await response.json();
      setNotice(`Demo loaded · SSH ${result.ssh.ingested} · Apache ${result.apache.ingested} · incidents ${result.incidents_created}`);
      await refresh();
    } catch (e) { setError(e.message); }
  };

  const downloadAll = async format => {
    try {
      const response = await apiFetch(`/reports/${format}`);
      const blob = await response.blob();
      saveBlob(blob, `secvanta-incidents.${format}`);
    } catch (e) { setError(e.message); }
  };

  if (!credentials) return <main className="login-shell"><form className="login-card" onSubmit={submitLogin}>
    <div className="brand-mark">V</div><p className="eyebrow">DETECT. ANALYZE. RESPOND.</p><h1>SecVanta</h1>
    <p className="muted">Authenticate with the analyst credentials configured on the server.</p>
    <label>Username<input autoComplete="username" required value={login.username} onChange={e => setLogin({ ...login, username: e.target.value })} /></label>
    <label>Password<input type="password" autoComplete="current-password" required value={login.password} onChange={e => setLogin({ ...login, password: e.target.value })} /></label>
    {error && <div className="error-box">{error}</div>}<button className="button primary wide">Connect securely</button>
  </form></main>;

  return <>
    <div className="app-shell" hidden={mode !== 'manual'}>
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark">V</div><div><b>SecVanta</b><small>DETECT. ANALYZE. RESPOND.</small></div></div>
      <div className="nav-label">WORKSPACE</div><a className="nav-item active" href="#overview"><Icon name="overview" /> <span>Overview</span></a><a className="nav-item" href="#analysis-workspace"><Icon name="analysis" /> <span>Log analysis</span></a><a className="nav-item" href="#events"><Icon name="activity" /> <span>Event stream</span></a><a className="nav-item" href="#findings"><Icon name="findings" /> <span>Findings</span></a><a className="nav-item" href="#incidents"><Icon name="incidents" /> <span>Incidents</span></a>
      <div className="sidebar-bottom"><span className="status-dot"/> API connected <button onClick={() => { setCredentials(null); setEventCounts(null); }}>Sign out</button></div>
    </aside>
    <main className="main-content">
      <div className="mode-switch" role="group" aria-label="Monitoring mode">
        <button type="button" aria-pressed={mode === 'manual'} onClick={() => setMode('manual')}>Manual Analysis</button>
        <button type="button" aria-pressed={mode === 'live'} onClick={() => setMode('live')}>Live Monitoring</button>
      </div>
      <header className="topbar"><div><p className="eyebrow">DEFENSIVE MONITORING</p><h1>Security overview</h1></div><div className="top-actions"><button className="button secondary" onClick={loadDemo}>Load demo data</button><button className="button" onClick={() => refresh()}><Icon name="refresh" /> Refresh</button></div></header>
      {error && <div className="error-box banner">{error}<button onClick={() => setError('')}>×</button></div>}
      {notice && <div className="notice-box">{notice}<button onClick={() => setNotice('')}>×</button></div>}

      <section id="overview" className="metric-grid">
        <Metric label="Total events" value={stats?.total_logs ?? '—'} icon="activity" tone="blue" detail="Persisted log records" onClick={() => setKpiDialog('events')} />
        <Metric label="Active findings" value={stats?.total_alerts ?? '—'} icon="findings" tone="amber" detail="Unresolved detections" onClick={() => setKpiDialog('findings')} />
        <Metric label="Critical findings" value={stats?.critical_alerts ?? '—'} icon="critical" tone="red" detail="Immediate analyst review" onClick={() => setKpiDialog('critical')} />
        <Metric label="Open incidents" value={stats?.open_incidents ?? '—'} icon="incidents" tone="violet" detail="Correlated investigations" onClick={() => setKpiDialog('incidents')} />
      </section>

      <section className="grid-two">
        <AnalysisWorkspace apiFetch={apiFetch} openIncident={openIncident} refresh={refresh} />
        <div className="panel"><div className="panel-heading"><div><p className="eyebrow">TELEMETRY</p><h2>Events by source type</h2></div><span className="panel-sub">Persisted records</span></div>
          {eventCounts ? <div className="chart-wrap"><div className="bar-chart">{logSources.map(item => {
            const count = eventCounts[item.eventType] ?? 0;
            const max = Math.max(1, ...logSources.map(source => eventCounts[source.eventType] ?? 0));
            return <button type="button" className="bar-row" key={item.id} onClick={() => setKpiDialog(item)} aria-label={`${item.label}: ${count} events`}><span>{item.label}</span><span className="bar-track"><i style={{ width: `${count ? Math.max(3, count / max * 100) : 0}%` }} /></span><b>{count}</b></button>;
          })}</div></div> : <Empty text={loading ? "Loading event data…" : "Event counts unavailable."} />}
        </div>
      </section>

      <section id="events" className="panel section-panel"><div className="panel-heading"><div><p className="eyebrow">RAW TELEMETRY</p><h2>SSH and Apache activity</h2></div><div className="filters"><input aria-label="Search events" placeholder="Search IP, account, path…" value={query} onChange={e => setQuery(e.target.value)} /><select aria-label="Event type" value={sourceFilter} onChange={e => setSourceFilter(e.target.value)}><option value="">All sources</option><option value="ssh_login">SSH</option><option value="apache_access">Apache</option></select></div></div>
        {loading && !logs.length ? <Empty text="Loading logs…" /> : logs.length ? <div className="table-scroll"><table><thead><tr><th>TIME</th><th>SOURCE</th><th>EVENT</th><th>ACCOUNT</th><th>REQUEST</th><th>RESULT</th></tr></thead><tbody>{logs.slice(0, 100).map(log => <tr key={log.id}><td className="mono">{log.timestamp}</td><td className="mono">{log.source_ip}</td><td><span className="tag">{log.event_type}</span></td><td>{log.username || '—'}</td><td className="request-cell" title={log.raw_log}>{log.method ? `${log.method} ${log.path}` : log.raw_log}</td><td><span className={`status-pill ${log.status === 'success' ? 'good' : 'warn'}`}>{log.status}{log.status_code ? ` · ${log.status_code}` : ''}</span></td></tr>)}</tbody></table></div> : <Empty text="No events match the current query." />}
      </section>

      <section id="findings" className="panel section-panel"><div className="panel-heading"><div><p className="eyebrow">DETECTION ENGINE</p><h2>Active findings</h2></div><select aria-label="Filter by severity" value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}><option value="">All severities</option>{severities.map(value => <option key={value}>{value}</option>)}</select></div>
        {alerts.length ? <div className="finding-list">{alerts.slice(0, 100).map(alert => <FindingRow key={alert.id} alert={alert} openIncident={openIncident} />)}</div> : <Empty text="No active findings for this filter." />}
      </section>

      <section id="incidents" className="panel section-panel"><div className="panel-heading"><div><p className="eyebrow">CORRELATED CASES</p><h2>Incident investigations</h2></div><div className="filters"><select aria-label="Filter incidents" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}><option value="">All statuses</option>{statuses.map(value => <option key={value}>{value}</option>)}</select><div className="report-buttons">{['json', 'csv', 'pdf'].map(format => <button className="button tiny secondary" key={format} onClick={() => downloadAll(format)}>{format.toUpperCase()}</button>)}</div></div></div>
        {incidents.length ? <div className="incident-grid">{incidents.map(incident => <IncidentCard key={incident.id} incident={incident} openIncident={openIncident} />)}</div> : <Empty text="No correlated incidents yet. Detections will create incidents automatically." />}
      </section>
      <footer>SecVanta · local defensive analysis · risk scores are deterministic and separate from AI output</footer>
    </main>
    </div>
    {mode === 'live' && <LiveMonitoring
      apiFetch={apiFetch}
      openIncident={openIncident}
      externalError={liveActionError}
      onRetryExternalError={() => failedLiveIncidentId
        ? openIncident(failedLiveIncidentId) : setLiveActionError('')}
      onModeChange={setMode}
      onSignOut={() => { setCredentials(null); setEventCounts(null); }}
      onAiStatus={setLiveAiStatus}
      onMlStatus={setLiveMlStatus}
      selectedIncidentId={detail?.id}
      onIncidentUpdate={setDetail}
    />}
    {detail && mode === 'live' && <LiveIncidentDetail incident={detail} analysis={analysis} apiFetch={apiFetch}
      aiAuto={liveAiStatus?.ai_auto} mlThreshold={liveMlStatus?.threshold}
      error={detailError} onClose={() => { setDetail(null); setAnalysis(null); setDetailError(''); }}
      onStatus={changeIncidentStatus}
      onSeverity={severity => updateIncident({ severity })} onNote={submitNote} onAnalyze={runAnalysis} onReport={downloadReport} />}
    {detail && mode === 'manual' && <IncidentDrawer incident={detail} analysis={analysis}
      onClose={() => { setDetail(null); setAnalysis(null); }} onStatus={changeIncidentStatus}
      onSeverity={severity => updateIncident({ severity })} onNote={submitNote} onAnalyze={runAnalysis} onReport={downloadReport} />}
    {kpiDialog && <KpiDialog key={typeof kpiDialog === 'string' ? kpiDialog : kpiDialog.id} kind={typeof kpiDialog === 'string' ? kpiDialog : 'events'} source={typeof kpiDialog === 'string' ? undefined : kpiDialog} apiFetch={apiFetch} onClose={closeKpiDialog} />}
  </>;
}

function Metric({ label, value, icon, tone, detail, onClick }) {
  return <button type="button" className="metric-card" onClick={onClick} aria-label={`${label}: ${value}. View records`}><div className={`metric-icon ${tone}`}><Icon name={icon} /></div><div><span>{label}</span><strong>{value}</strong><small>{detail}</small></div></button>;
}
function Empty({ text }) { return <div className="empty-state"><span><Icon name="search" /></span><p>{text}</p></div>; }
function IncidentDrawer({ incident, analysis, onClose, onStatus, onSeverity, onNote, onAnalyze, onReport }) {
  return <div className="drawer-backdrop" onClick={onClose}><aside className="drawer" onClick={event => event.stopPropagation()}><header className="drawer-header"><div><p className="eyebrow">INCIDENT DETAILS</p><h2>{incident.title}</h2><small>{incident.id}</small></div><button className="icon-button" onClick={onClose} aria-label="Close incident">×</button></header>
    <div className="drawer-scroll"><div className="risk-banner"><span>DETERMINISTIC RISK</span><b>{incident.risk_score}<small>/100</small></b><div>{Object.entries(incident.risk_factors || {}).filter(([key]) => key !== 'formula').map(([key, value]) => `${key.replaceAll('_', ' ')}: ${value}`).join(' · ')}</div></div>
    <div className="control-row"><label>Status<select value={incident.status} onChange={e => onStatus(e.target.value)}>{statuses.map(value => <option key={value}>{value}</option>)}</select></label><label>Severity<select value={incident.severity} onChange={e => onSeverity(e.target.value)}>{severities.map(value => <option key={value}>{value}</option>)}</select></label></div>
    {incident.status === 'False Positive' && <p className="muted">Reason: {incident.false_positive_reason || 'No reason recorded'}</p>}
    <div className="detail-block"><h3>Timeline</h3><p>First seen: {incident.first_seen}</p><p>Last seen: {incident.last_seen}</p>{incident.history?.map(item => <p className="history-item" key={item.id}>{item.created_at} · {item.actor} · {item.action}: {item.new_value}</p>)}</div>
    <div className="detail-block"><h3>Correlated entities</h3><p>IPs: {incident.entities?.ips?.join(', ') || '—'}</p><p>Accounts: {incident.entities?.users?.join(', ') || '—'}</p><p>Hosts: {incident.entities?.hosts?.join(', ') || '—'}</p><p>Paths: {incident.entities?.paths?.join(', ') || '—'}</p><p>Risk factors: {incident.risk_factors?.formula}</p></div>
    <div className="detail-block"><h3>Confirmed MITRE mappings</h3>{incident.mitre?.length ? incident.mitre.map((entry, index) => <p key={index}><b>{entry[0]}</b> · {entry[1]} · {entry[2]}</p>) : <p>No confirmed mapping.</p>}</div>
    <div className="detail-block"><h3>Threat intelligence provenance</h3>{Object.keys(incident.threat_intel || {}).length ? Object.entries(incident.threat_intel).map(([ip, value]) => <p key={ip}>{ip} · {value.source} · {value.malicious === null ? 'unavailable' : value.malicious ? 'flagged' : 'not flagged'} · score {value.score ?? '—'}</p>) : <p>No provider results saved.</p>}</div>
    <div className="detail-block"><h3>Evidence and findings</h3>{incident.alerts?.map(alert => <article className="evidence-card" key={alert.id}><b>{alert.severity} · {alertLabel(alert.alert_type)}</b><p>{alert.description}</p><small>{alert.timestamp} · {alert.mitre_id} · confidence {alert.confidence}</small>{alert.evidence?.map((evidence, index) => evidence.file_path ? <div key={index}><small>File {evidence.file_path} · Line {evidence.file_line_number}</small><pre>{evidence.raw_log}</pre></div> : <pre key={index}>{evidence.raw_log}</pre>)}</article>)}</div>
    <div className="detail-block"><h3>Analyst notes</h3>{incident.notes?.map(note => <p className="note" key={note.id}>{note.note}<small>{note.author} · {note.created_at}</small></p>)}<form className="note-form" onSubmit={onNote}><textarea name="note" rows="3" maxLength="4000" placeholder="Add investigation notes…" required/><button className="button primary">Save note</button></form></div>
    <div className="detail-block ai-block"><div className="panel-heading"><h3>AI analysis</h3><button className="button secondary" onClick={onAnalyze}>Analyze incident</button></div>{analysis && <Analysis result={analysis} />}{incident.analyses?.map(item => <Analysis key={item.id} result={item.result} />)}</div>
    </div><div className="drawer-footer">{['pdf', 'csv', 'json'].map(format => <button className="button secondary" key={format} onClick={() => onReport(format)}>Download {format.toUpperCase()}</button>)}</div>
  </aside></div>;
}
function Analysis({ result }) { return <div className="analysis-result"><p><b>{result.provider === 'gemini' ? 'Gemini' : 'Fallback'} analysis</b> · confidence {result.confidence}</p><p>{result.summary}</p><p><b>Interpretation:</b> {result.attack_interpretation}</p><p><b>Impact:</b> {result.impact}</p><h4>Investigation steps</h4><ul>{result.investigation_steps?.map((item, index) => <li key={index}>{item}</li>)}</ul><h4>Remediation</h4><ul>{result.remediation_recommendations?.map((item, index) => <li key={index}>{item}</li>)}</ul><h4>AI MITRE suggestions (unconfirmed)</h4>{result.mitre_suggestions?.length ? result.mitre_suggestions.map((item, index) => <p key={index}>{item.technique_id} · {item.technique}: {item.reason}</p>) : <small>No AI suggestions.</small>}</div>; }

export default App;
