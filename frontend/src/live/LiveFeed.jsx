import { useState } from 'react';
import SeverityBadge, { normalizeSeverity } from './SeverityBadge.jsx';
import LiveSkeleton from './LiveSkeleton.jsx';
import AnomalyFeatures from './AnomalyFeatures.jsx';
import { alertLabel } from '../alertLabels.js';

function readDensity() {
  try {
    return window.localStorage.getItem('secvanta-live-feed-density') === 'dense';
  } catch {
    return false;
  }
}

function readTactic() {
  try {
    return window.localStorage.getItem('secvanta-live-tactic-filter') || '';
  } catch {
    return '';
  }
}

function sourceType(alert) {
  const source = `${alert.source || ''} ${alert.detection_source || ''}`.toLowerCase();
  return source.includes('ml') || source.includes('anomaly') ? 'ml' : 'rule';
}

function HighlightedLine({ raw, fragment }) {
  if (!fragment || !raw.includes(fragment)) return <pre>{raw}</pre>;
  const chunks = raw.split(fragment);
  return <pre>{chunks.map((chunk, index) => <span key={`${index}-${chunk}`}>
    {chunk}{index < chunks.length - 1 && <mark>{fragment}</mark>}
  </span>)}</pre>;
}

function Evidence({ evidence }) {
  const raw = typeof evidence.raw_log === 'string' ? evidence.raw_log : '';
  const fragment = typeof evidence.matched_fragment === 'string' ? evidence.matched_fragment : '';
  return <div className="live-evidence-line">
    <small>{evidence.file_path
      ? `File ${evidence.file_path} · Line ${evidence.file_line_number ?? '—'}`
      : 'Source file unavailable'}</small>
    <HighlightedLine raw={raw} fragment={fragment} />
    {!fragment && <small className="live-evidence-note">Matched fragment unavailable in current rule evidence.</small>}
  </div>;
}

function FeedRow({ item, dense, isNew, onOpenIncident }) {
  const { alert, incident } = item;
  const ml = sourceType(alert) === 'ml';
  const severity = normalizeSeverity(alert.severity);
  const evidence = Array.isArray(alert.evidence) ? alert.evidence : [];
  const users = Array.isArray(alert.affected_users) ? alert.affected_users.filter(Boolean) : [];

  return <article className={`live-feed-row${dense ? ' dense' : ''}${isNew ? ' newly-arrived' : ''}`}>
    <div className="live-feed-row-main">
      <time>{alert.event_timestamp || alert.timestamp || '—'}</time>
      <SeverityBadge severity={severity} />
      <span className={`live-source-chip${ml ? ' ml' : ''}`}>{ml ? 'ML anomaly' : 'Rule'}</span>
      {incident
        ? <button type="button" className="live-feed-open" onClick={() => onOpenIncident(incident.id)}>
          <b>{alertLabel(alert.alert_type)}</b>
          {alert.alert_type === 'ai_prompt_injection' && <span className="live-source-chip">Targets AI tooling</span>}
          <span>{alert.description || 'No description available.'}</span>
        </button>
        : <div className="live-feed-message">
          <b>{alertLabel(alert.alert_type)}</b>
          {alert.alert_type === 'ai_prompt_injection' && <span className="live-source-chip">Targets AI tooling</span>}
          <span>{alert.description || 'No description available.'}</span>
        </div>}
      <code>{alert.source_ip || '—'}</code>
    </div>
    {ml && evidence.map((entry, index) => <AnomalyFeatures key={index}
      score={entry.score} features={entry.top_features || []} />)}
    <details className="live-feed-evidence">
      <summary>Evidence{evidence.length ? ` (${evidence.length})` : ''}</summary>
      {users.length > 0 && <p className="live-targeted-users">Targeted accounts: {users.join(', ')}</p>}
      {ml ? <p className="live-evidence-note">The anomaly feature breakdown is shown above.</p> : (evidence.length
        ? evidence.map((entry, index) => <Evidence key={`${entry.file_path || ''}-${entry.file_line_number || index}`} evidence={entry} />)
        : <p className="live-evidence-note">No raw evidence was recorded for this alert.</p>)}
    </details>
  </article>;
}

export default function LiveFeed({
  items,
  paused,
  newCount,
  newIds,
  loading = false,
  error = '',
  onRetry = () => {},
  onTogglePause,
  onOpenIncident,
}) {
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('all');
  const [ip, setIp] = useState(() => {
    try { const value = window.localStorage.getItem('secvanta-live-ip-filter') || ''; window.localStorage.removeItem('secvanta-live-ip-filter'); return value; }
    catch { return ''; }
  });
  const [tactic, setTactic] = useState(readTactic);
  const [dense, setDense] = useState(readDensity);

  const tactics = [...new Set(items.map(item => item.alert.tactic).filter(Boolean))].sort();
  const filtered = items.filter(item => {
    const alertSeverity = normalizeSeverity(item.alert.severity);
    if (severity && alertSeverity !== severity) return false;
    if (source !== 'all' && sourceType(item.alert) !== source) return false;
    if (ip && !String(item.alert.source_ip || '').toLowerCase().includes(ip.toLowerCase())) return false;
    if (tactic === '__unmapped_ml' ? sourceType(item.alert) !== 'ml' : tactic && item.alert.tactic !== tactic) return false;
    return true;
  }).slice(0, 200);

  function changeDensity(value) {
    setDense(value);
    try {
      window.localStorage.setItem('secvanta-live-feed-density', value ? 'dense' : 'comfortable');
    } catch {
      // The density preference remains usable for this page session.
    }
  }

  return <div className="live-feed-page">
    <header className="live-page-header">
      <div><p className="live-eyebrow">DETECTION ENGINE</p><h1>Live Feed</h1>
        <p>Live-session detections · up to 200 rows</p></div>
      <div className="live-controls">
        {paused && newCount > 0 && <span className="live-new-count" role="status">{newCount} new</span>}
        <button type="button" className="live-button secondary" onClick={onTogglePause}>{paused ? 'Resume' : 'Pause'}</button>
      </div>
    </header>
    {error && <div className="live-error" role="alert">{error}<button type="button" onClick={onRetry}>Retry</button></div>}
    <section className="live-panel" aria-label="Live feed filters">
      <div className="live-feed-filters">
        <label>Severity<select aria-label="Filter severity" value={severity} onChange={event => setSeverity(event.target.value)}>
          <option value="">All severities</option>
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map(value => <option key={value}>{value}</option>)}
        </select></label>
        <label>Source<select aria-label="Filter source" value={source} onChange={event => setSource(event.target.value)}>
          <option value="all">All sources</option><option value="rule">Rule</option><option value="ml">ML anomaly</option>
        </select></label>
        <label>IP<input aria-label="Filter IP" value={ip} onChange={event => setIp(event.target.value)} placeholder="Filter by IP" /></label>
        <label>Tactic<select aria-label="Filter tactic" value={tactic} onChange={event => setTactic(event.target.value)}>
          <option value="">All tactics</option>
          {items.some(item => sourceType(item.alert) === 'ml') && <option value="__unmapped_ml">Unmapped (ML)</option>}
          {tactics.map(value => <option key={value}>{value}</option>)}
        </select></label>
        <div className="live-density-switch" role="group" aria-label="Row density">
          <button type="button" aria-pressed={!dense} onClick={() => changeDensity(false)}>Comfortable</button>
          <button type="button" aria-pressed={dense} onClick={() => changeDensity(true)}>Dense</button>
        </div>
      </div>
    </section>
    <section className="live-panel" aria-label="Detection results" aria-busy={loading}>
      <div className="live-feed-results-heading"><span>{filtered.length} visible · maximum 200</span>
        {paused && <span>Updates paused; collection continues.</span>}</div>
      {loading && !items.length ? <LiveSkeleton label="Loading Live Feed" />
        : filtered.length
        ? <div className="live-feed-list">{filtered.map(item => <FeedRow
          key={item.id} item={item} dense={dense} isNew={newIds.includes(item.id)} onOpenIncident={onOpenIncident}
        />)}</div>
        : <div className="live-empty">{error ? 'Live Feed could not be refreshed.' : 'Waiting for logs - run the simulator or point a source at a file.'}</div>}
    </section>
  </div>;
}
