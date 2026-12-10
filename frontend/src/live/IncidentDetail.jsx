import { useState } from 'react';
import SeverityBadge from './SeverityBadge.jsx';
import { formatIntel } from './intel.js';
import useDialogAccessibility from './useDialogAccessibility.js';
import AnomalyFeatures from './AnomalyFeatures.jsx';

const STATUSES = ['New', 'Open', 'Investigating', 'Resolved', 'False Positive'];
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

function isMl(alert) {
  const source = `${alert.source || ''} ${alert.detection_source || ''}`.toLowerCase();
  return source.includes('ml') || source.includes('anomaly');
}

function timestampValue(value) {
  if (!value) return null;
  const parsed = Date.parse(`${value.replace(' ', 'T')}Z`);
  return Number.isFinite(parsed) ? parsed : null;
}

function durationLabel(milliseconds) {
  const seconds = Math.round(milliseconds / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? `${minutes}m` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function AttackTimeline({ alerts }) {
  const ruleAlerts = alerts.filter(alert => !isMl(alert));
  const mlAlerts = alerts.filter(isMl);
  const tactics = [...new Set(ruleAlerts.map(alert => alert.tactic).filter(Boolean))];
  const lanes = [...tactics, 'Raw events', ...(mlAlerts.length ? ['ML anomalies'] : [])];
  const markers = [];

  ruleAlerts.forEach((alert, index) => {
    const time = timestampValue(alert.event_timestamp || alert.timestamp);
    if (time !== null) markers.push({ time, lane: alert.tactic || 'Raw events', key: `rule-${alert.id || index}`, kind: 'Rule alert' });
    (alert.evidence || []).forEach((evidence, evidenceIndex) => {
      const eventTime = timestampValue(evidence.timestamp || alert.event_timestamp || alert.timestamp);
      if (eventTime !== null) markers.push({ time: eventTime, lane: 'Raw events', key: `event-${alert.id || index}-${evidenceIndex}`, kind: 'Raw event' });
    });
  });
  mlAlerts.forEach((alert, index) => {
    const time = timestampValue(alert.event_timestamp || alert.timestamp);
    if (time !== null) markers.push({ time, lane: 'ML anomalies', key: `ml-${alert.id || index}`, kind: 'ML anomaly' });
  });
  const times = markers.map(marker => marker.time);
  const min = times.length ? Math.min(...times) : 0;
  const max = times.length ? Math.max(...times) : min + 1;
  const x = time => 160 + ((time - min) / Math.max(1, max - min)) * 620;
  const firstMl = Math.min(...mlAlerts.map(alert => timestampValue(alert.event_timestamp || alert.timestamp) ?? Infinity));
  const firstRule = Math.min(...ruleAlerts.map(alert => timestampValue(alert.event_timestamp || alert.timestamp) ?? Infinity));
  const mlGap = firstMl < firstRule && Number.isFinite(firstRule)
    ? `ML-before-rule gap ${durationLabel(firstRule - firstMl)}` : null;
  const rowHeight = 42;
  const height = Math.max(1, lanes.length) * rowHeight + 20;

  return <section className="live-detail-card" aria-labelledby="attack-timeline-title">
    <header className="live-detail-card-heading">
      <div><h3 id="attack-timeline-title">Attack timeline</h3><p>Rule tactics and source events</p></div>
      {mlGap && <span className="live-ml-gap">{mlGap}</span>}
    </header>
    {markers.length ? <svg className="live-attack-timeline" viewBox={`0 0 800 ${height}`} role="img"
      aria-label={`Attack timeline with ${markers.length} event markers`}>
      {lanes.map((lane, index) => {
        const y = 22 + index * rowHeight;
        return <g key={lane}>
          <text x="8" y={y + 4}>{lane}</text>
          <line x1="155" x2="785" y1={y} y2={y} />
        </g>;
      })}
      {markers.map(marker => {
        const lane = lanes.indexOf(marker.lane);
        const y = 22 + Math.max(0, lane) * rowHeight;
        return <circle key={marker.key} cx={x(marker.time)} cy={y} r="5" className={marker.kind === 'ML anomaly' ? 'ml' : ''}>
          <title>{marker.kind} · {new Date(marker.time).toISOString()}</title>
        </circle>;
      })}
    </svg> : <p className="live-empty">No timestamped alerts are available for this timeline.</p>}
  </section>;
}

function EvidenceList({ alerts }) {
  const [showAll, setShowAll] = useState(false);
  const evidence = alerts.flatMap(alert => (alert.evidence || []).filter(entry =>
    typeof entry.raw_log === 'string' && entry.raw_log.length > 0).map((entry, index) => ({
    alert, entry, key: `${alert.id}-${entry.file_path || ''}-${entry.file_line_number || index}`,
  })));
  const visible = showAll ? evidence : evidence.slice(0, 5);

  return <section className="live-detail-card" aria-labelledby="evidence-title">
    <header className="live-detail-card-heading">
      <div><h3 id="evidence-title">Evidence</h3><p>{evidence.length} source line{evidence.length === 1 ? '' : 's'}</p></div>
      {evidence.length > 5 && <button type="button" className="live-text-button" onClick={() => setShowAll(value => !value)}>
        {showAll ? 'Show less' : 'Show all'}
      </button>}
    </header>
    {visible.length ? visible.map(({ alert, entry, key }) => {
      const raw = typeof entry.raw_log === 'string' ? entry.raw_log : '';
      const fragment = typeof entry.matched_fragment === 'string' ? entry.matched_fragment : '';
      const chunks = fragment && raw.includes(fragment) ? raw.split(fragment) : [raw];
      return <article className="live-detail-evidence" key={key}>
        <small>{entry.source || alert.alert_type} · {entry.file_path || 'Source file unavailable'}
          {entry.file_line_number ? ` · Line ${entry.file_line_number}` : ''}</small>
        {alert.alert_type === 'ai_prompt_injection' && <span className="live-source-chip">Targets AI tooling</span>}
        <pre>{chunks.map((chunk, index) => <span key={`${index}-${chunk}`}>
          {chunk}{index < chunks.length - 1 && <mark>{fragment}</mark>}
        </span>)}</pre>
      </article>;
    }) : <p className="live-empty">No raw evidence was recorded for this incident.</p>}
  </section>;
}

export default function IncidentDetail({
  incident,
  analysis,
  apiFetch,
  error,
  onClose,
  onStatus,
  onSeverity,
  onNote,
  onAnalyze,
  onReport,
  aiAuto,
  mlThreshold,
}) {
  const dialogRef = useDialogAccessibility(onClose);
  const [lookupErrors, setLookupErrors] = useState({});
  const [lookupBusy, setLookupBusy] = useState({});
  const [intelResults, setIntelResults] = useState(incident.threat_intel || {});
  const alerts = incident.alerts || [];
  const mlAlerts = alerts.filter(isMl);
  const ruleAlerts = alerts.filter(alert => !isMl(alert));
  const entities = incident.entities || {};
  const sourceRanges = new Map();
  for (const alert of alerts) {
    for (const evidence of alert.evidence || []) {
      if (!evidence.file_path || !evidence.file_line_number) continue;
      const current = sourceRanges.get(evidence.file_path) || {
        first: evidence.file_line_number, last: evidence.file_line_number,
      };
      current.first = Math.min(current.first, evidence.file_line_number);
      current.last = Math.max(current.last, evidence.file_line_number);
      sourceRanges.set(evidence.file_path, current);
    }
  }
  const savedAnalyses = [
    ...(analysis ? [{ id: 'current-analysis', result: analysis }] : []),
    ...(incident.analyses || []),
  ];
  const hasProviderAnalysis = savedAnalyses.some(item => ['gemini', 'groq'].includes((item.result || item).provider));
  const latestAnalysis = savedAnalyses.length ? (savedAnalyses[0].result || savedAnalyses[0]) : null;

  async function lookup(ip) {
    setLookupBusy(previous => ({ ...previous, [ip]: true }));
    setLookupErrors(previous => ({ ...previous, [ip]: '' }));
    try {
      const response = await apiFetch(`/intel/${encodeURIComponent(ip)}`);
      const result = await response.json();
      setIntelResults(previous => ({ ...previous, [ip]: result }));
    } catch (error) {
      setLookupErrors(previous => ({ ...previous, [ip]: error.message }));
    } finally {
      setLookupBusy(previous => ({ ...previous, [ip]: false }));
    }
  }

  return <div className="drawer-backdrop live-incident-backdrop" onClick={onClose}>
    <aside className="drawer live-incident-drawer" role="dialog" aria-modal="true" aria-labelledby="live-incident-title"
      ref={dialogRef} onClick={event => event.stopPropagation()}>
      <header className="live-detail-header">
        <div><p className="live-eyebrow">Live Monitoring / Incidents</p>
          <h2 id="live-incident-title">{incident.title}</h2>
          <small>{incident.id} · First seen {incident.first_seen} · Last seen {incident.last_seen}</small>
          <div className="live-detail-header-chips">
            <SeverityBadge severity={incident.severity} />
            <span className={`live-status-chip ${incident.status.toLowerCase().replaceAll(' ', '-')}`}>{incident.status}</span>
            <span>{ruleAlerts.length} rule alerts · {mlAlerts.length} ML anomalies</span>
          </div>
        </div>
        <div className="live-detail-header-actions">
          <button type="button" className="live-icon-button" data-dialog-initial-focus onClick={onClose}
            aria-label="Close incident">×</button>
          <button type="button" className="live-button" onClick={() => onStatus('Resolved')}
            disabled={incident.status === 'Resolved'}>Mark resolved</button>
        </div>
      </header>
      <div className="live-detail-scroll">
        {error && <div className="live-error" role="alert">{error}</div>}
        {alerts.some(alert => alert.alert_type === 'ai_prompt_injection') && <div className="live-source-warning" role="status">
          Contains text aimed at AI tools. {Number.isInteger(latestAnalysis?.withheld_line_count)
            ? `${latestAnalysis.withheld_line_count} lines were withheld from AI analysis.`
            : 'A withheld-line count is not available for this analysis.'}
        </div>}
        <section className="live-risk-card" aria-label="Rule-calculated risk score">
          <div><p>RISK SCORE</p><strong>{incident.risk_score}<small>/100</small></strong></div>
          <div className="live-risk-factors">
            {Object.entries(incident.risk_factors || {}).filter(([key]) => key !== 'formula').map(([key, value]) =>
              <span key={key}>{key.replaceAll('_', ' ')} <b>{value}</b></span>)}
          </div>
          <small>Calculated by rules, not by AI</small>
          {incident.risk_factors?.formula && <p className="live-formula">{incident.risk_factors.formula}</p>}
        </section>

        <section className="live-detail-card" aria-labelledby="entities-title">
          <header className="live-detail-card-heading"><div><h3 id="entities-title">Entities</h3><p>Observed in linked evidence</p></div></header>
          <div className="live-entity-details">
            <div><b>IP addresses</b>{entities.ips?.length ? entities.ips.map(ip => {
              const result = intelResults[ip];
              return <div className="live-ip-lookup" key={ip}>
                <code>{ip}</code><span>{formatIntel(result)}</span>
                <button type="button" className="live-text-button" disabled={lookupBusy[ip]} onClick={() => lookup(ip)}>
                  {lookupBusy[ip] ? 'Looking up…' : 'Look up in threat intel'}
                </button>
                {lookupErrors[ip] && <small role="alert">{lookupErrors[ip]}</small>}
              </div>;
            }) : <span>—</span>}</div>
            <div><b>Targeted accounts</b><span>{entities.users?.join(', ') || '—'}</span></div>
            <div><b>Hosts</b><span>{entities.hosts?.join(', ') || '—'}</span></div>
            <div><b>Paths</b><span>{entities.paths?.join(', ') || '—'}</span></div>
            <div><b>Source files and lines</b>{sourceRanges.size
              ? [...sourceRanges].map(([path, range]) => <span key={path}>{path} · Lines {range.first}{range.last !== range.first && `–${range.last}`}</span>)
              : <span>Source location unavailable</span>}</div>
          </div>
        </section>

        <section className="live-detail-card" aria-labelledby="investigation-title">
          <header className="live-detail-card-heading"><div><h3 id="investigation-title">Investigation</h3><p>Analyst workflow</p></div></header>
          <div className="live-investigation-controls">
            <label>Status<select value={incident.status} onChange={event => onStatus(event.target.value)}>
              {STATUSES.map(value => <option key={value}>{value}</option>)}
            </select></label>
            <label>Severity<select value={incident.severity} onChange={event => onSeverity(event.target.value)}>
              {SEVERITIES.map(value => <option key={value}>{value}</option>)}
            </select></label>
          </div>
          {incident.status === 'False Positive' && <p className="live-evidence-note">
            False-positive reason: {incident.false_positive_reason || 'No reason recorded'}
          </p>}
          {(incident.notes || []).map(note => <p className="live-note" key={note.id}>
            {note.note}<small>{note.author} · {note.created_at}</small>
          </p>)}
          <form className="live-note-form" onSubmit={onNote}>
            <label htmlFor="live-investigation-note">Investigation note</label>
            <textarea id="live-investigation-note" name="note" rows="3" maxLength="4000" required
              placeholder="Add investigation notes…" />
            <button type="submit" className="live-button">Save note</button>
          </form>
        </section>

        <AttackTimeline alerts={alerts} />

        <section className="live-detail-card" aria-labelledby="mitre-title">
          <header className="live-detail-card-heading"><div><h3 id="mitre-title">MITRE ATT&CK</h3><p>Confirmed by rules</p></div></header>
          {incident.mitre?.length ? incident.mitre.map((entry, index) => <p className="live-mitre-entry" key={`${entry[0]}-${index}`}>
            <b>{entry[0]}</b> · {entry[1]} · {entry[2]}
          </p>) : <p className="live-evidence-note">No confirmed tactic mapping.</p>}
        </section>

        <EvidenceList alerts={alerts} />

        {mlAlerts.length > 0 && <section className="live-detail-card" aria-labelledby="ml-explanation-title">
          <header className="live-detail-card-heading"><div><h3 id="ml-explanation-title">Why the ML model flagged this</h3></div></header>
          {mlAlerts.map((alert, index) => <div className="live-ml-explanation" key={alert.id || index}>
            {(alert.evidence || []).filter(entry => entry.score != null || entry.top_features?.length)
              .map((entry, entryIndex) => <AnomalyFeatures key={entryIndex} score={entry.score}
                features={entry.top_features || []} threshold={mlThreshold} />)}
            {!(alert.evidence || []).some(entry => entry.score != null || entry.top_features?.length)
              && <p>Model explanation data is not available for this alert.</p>}
          </div>)}
        </section>}

        <section className="live-detail-card" aria-labelledby="triage-title">
          <header className="live-detail-card-heading"><div><h3 id="triage-title">
            {savedAnalyses.length && !hasProviderAnalysis ? 'Rule-based fallback' : 'Triage results'}
          </h3><p>{savedAnalyses.length ? 'Analysis results' : 'No analysis is available for this incident.'}</p></div>
            {onAnalyze && <button type="button" className="live-button secondary" onClick={onAnalyze}>Analyze incident</button>}
          </header>
          <p>Automatic triage: {aiAuto == null ? 'status unavailable' : aiAuto ? 'On' : 'Off'}</p>
          {savedAnalyses.map(item => {
            const result = item.result || item;
            const fallback = result.provider === 'fallback' || result.source === 'rule_based';
            const label = fallback ? 'Rule-based fallback' : result.label || result.provider || 'Provider unavailable';
            return <div className="live-triage-result" key={item.id}>
              <p><b>{label}</b>
                {result.confidence != null && ` · Confidence ${result.confidence}`}</p>
              {result.summary && <p>{result.summary}</p>}
              {result.disagreement_notice && <p role="status">{result.disagreement_notice}</p>}
              {result.attack_interpretation && <p><b>Interpretation:</b> {result.attack_interpretation}</p>}
              {result.investigation_steps?.length > 0 && <ul>{result.investigation_steps.map((step, index) => <li key={index}>{step}</li>)}</ul>}
              {!fallback && <>
                <h4>AI-suggested, unconfirmed</h4>
                {result.mitre_suggestions?.length
                  ? result.mitre_suggestions.map((item, index) => <p key={index}>{item.technique_id} · {item.technique}: {item.reason}</p>)
                  : <p>No AI-suggested mappings.</p>}
              </>}
            </div>;
          })}
        </section>
      </div>
      <footer className="live-detail-footer">
        {['pdf', 'json', 'csv'].map(format => <button type="button" className="live-button secondary" key={format}
          onClick={() => onReport(format)}>{format.toUpperCase()}</button>)}
      </footer>
    </aside>
  </div>;
}
