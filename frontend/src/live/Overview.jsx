import { useEffect, useRef, useState } from 'react';
import KpiDialog from '../KpiDialog.jsx';
import { EventRateChart, Sparkline } from './charts.jsx';
import { SEVERITIES, SEVERITY_GLYPHS } from './SeverityBadge.jsx';
import { alertLabel } from '../alertLabels.js';

const TACTICS = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence',
  'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery',
  'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact',
];
function sum(values) {
  return values.reduce((total, value) => total + value, 0);
}

function compareWindows(values) {
  if (values.length < 60) return 'Waiting for a full comparison window';
  const previous = sum(values.slice(0, 30));
  const current = sum(values.slice(30));
  if (!previous && !current) return 'No change vs previous 30m';
  if (!previous) return 'New activity vs previous 30m';
  const change = Math.round(((current - previous) / previous) * 100);
  return `${change > 0 ? '+' : ''}${change}% vs previous 30m`;
}

function normalizeMinute(value) {
  if (!value) return '';
  return value.slice(0, 16);
}

function openStatus(incident) {
  return !['Resolved', 'False Positive'].includes(incident.status);
}

function recentAlerts(items, anchor) {
  if (!anchor) return [];
  const start = new Date(`${anchor.replace(' ', 'T')}Z`).getTime() - 60 * 60 * 1000;
  const end = new Date(`${anchor.replace(' ', 'T')}Z`).getTime();
  return items.filter(item => {
    const timestamp = item.alert?.event_timestamp || item.alert?.timestamp;
    if (!timestamp) return false;
    const time = new Date(`${timestamp.replace(' ', 'T')}Z`).getTime();
    return Number.isFinite(time) && time >= start && time <= end;
  });
}

function MetricTile({ label, value, detail, values, minutes, change, tone, onSelectMinute, onOpen }) {
  const [display, setDisplay] = useState(value);
  const [rising, setRising] = useState(false);
  const previous = useRef(value);
  const pointerFrame = useRef(null);
  const pointer = useRef(null);
  useEffect(() => () => cancelAnimationFrame(pointerFrame.current), []);
  useEffect(() => {
    const oldValue = previous.current;
    previous.current = value;
    const start = Number.parseFloat(oldValue);
    const end = Number.parseFloat(value);
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (!Number.isFinite(start) || !Number.isFinite(end) || start === end || reduced) {
      setDisplay(value);
      return;
    }
    if (label === 'Alerts' && end > start) setRising(true);
    const suffix = String(value).replace(/^-?\d+(?:\.\d+)?/, '');
    const decimals = String(value).match(/\.(\d+)/)?.[1].length || 0;
    let frame;
    let started;
    const tick = time => {
      started ??= time;
      const progress = Math.min(1, (time - started) / 400);
      setDisplay(`${(start + (end - start) * progress).toFixed(decimals)}${suffix}`);
      if (progress < 1) frame = requestAnimationFrame(tick);
      else { setDisplay(value); setRising(false); }
    };
    frame = requestAnimationFrame(tick);
    return () => { cancelAnimationFrame(frame); setRising(false); };
  }, [value, label]);
  const glow = event => {
    const element = event.currentTarget;
    const { clientX, clientY } = event;
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;
    pointer.current = { clientX, clientY };
    if (pointerFrame.current !== null) return;
    pointerFrame.current = requestAnimationFrame(() => {
      pointerFrame.current = null;
      const bounds = element.getBoundingClientRect();
      element.style.setProperty('--mx', `${pointer.current.clientX - bounds.left}px`);
      element.style.setProperty('--my', `${pointer.current.clientY - bounds.top}px`);
    });
  };
  return <article className={`live-metric ${tone || ''}${rising ? ' live-metric-rising' : ''}`} onPointerMove={glow}>
    <div><span className="live-metric-label">{label}</span><strong>{display}</strong><small>{detail}</small>
      {onOpen && <button type="button" className="live-metric-open" onClick={onOpen} aria-label={`Open ${label.toLowerCase()}`}>View</button>}</div>
    <div className="live-metric-trend">
      <Sparkline values={values} minutes={minutes} onSelectMinute={onSelectMinute} label={`${label} recent trend`} />
      <span>{change}</span>
    </div>
  </article>;
}

function SeverityPanel({ alerts, breakdown, onSelect }) {
  const counts = breakdown?.severity || Object.fromEntries(SEVERITIES.map(severity => [
    severity,
    alerts.filter(item => item.alert.severity === severity).length,
  ]));
  const total = sum(Object.values(counts));
  const rule = breakdown?.rule ?? alerts.filter(item => item.alert.detection_source !== 'ml').length;
  const ml = breakdown?.ml ?? alerts.filter(item => item.alert.detection_source === 'ml').length;

  return <section className="live-panel" aria-labelledby="severity-title">
    <header className="live-panel-heading"><div><p>DETECTION BREAKDOWN</p><h2 id="severity-title">Alerts by severity</h2></div>
      <span>{rule} rule alerts · 60 min</span></header>
    <div className="live-severity-stack" aria-label={`${total} alerts by severity`}>
      {SEVERITIES.map(severity => (counts[severity] || 0) > 0 && <button type="button"
        key={severity}
        className={`severity-${severity.toLowerCase()} live-tooltip-target`}
        style={{ width: `${counts[severity] / Math.max(1, total) * 100}%` }}
        title={`${severity}: ${counts[severity]} (${Math.round(counts[severity] / total * 100)}%)`}
        data-tooltip={`${severity}: ${counts[severity]} (${Math.round(counts[severity] / total * 100)}%)`}
        aria-label={`${severity}: ${counts[severity]} alerts, ${Math.round(counts[severity] / total * 100)}%`}
        onClick={() => onSelect(severity)}
      />)}
    </div>
    <ul className="live-severity-list">
      {SEVERITIES.map(severity => <li key={severity}>
        <span className={`live-severity-icon severity-${severity.toLowerCase()}`} aria-hidden="true">{SEVERITY_GLYPHS[severity]}</span>
        <span>{severity}</span><strong>{counts[severity] || 0}</strong>
        <small>{total ? `${Math.round((counts[severity] || 0) / total * 100)}%` : '0%'}</small>
      </li>)}
    </ul>
    <footer className="live-panel-footer">Rule alerts {rule} <span>ML anomalies {ml}</span></footer>
  </section>;
}

function TacticStrip({ alerts, breakdown, onFilter }) {
  const counts = new Map();
  if (breakdown?.tactics) {
    for (const [tactic, count] of Object.entries(breakdown.tactics)) counts.set(tactic.toLowerCase(), count);
  } else {
    for (const item of alerts) {
      const tactic = item.alert.tactic?.trim();
      if (tactic) counts.set(tactic.toLowerCase(), (counts.get(tactic.toLowerCase()) || 0) + 1);
    }
  }
  const ml = breakdown?.ml ?? alerts.filter(item => item.alert.detection_source === 'ml').length;
  const max = Math.max(1, ...counts.values());

  return <section className="live-panel live-tactics" aria-labelledby="tactics-title">
    <header className="live-panel-heading"><div><p>ATT&CK COVERAGE</p><h2 id="tactics-title">MITRE tactics</h2></div>
      <span>Rule-confirmed alerts</span></header>
    <div className="live-tactic-grid">
      {TACTICS.map(tactic => {
        const count = counts.get(tactic.toLowerCase()) || 0;
        const total = [...counts.values()].reduce((accumulator, value) => accumulator + value, 0);
        return <button
          type="button"
          key={tactic}
          className={`live-tactic live-tooltip-target${count ? '' : ' empty'}`}
          style={{ '--tactic-intensity': count / max * 0.25 }}
          onClick={() => onFilter(tactic)}
          title={`${count} alerts (${total ? Math.round(count / total * 100) : 0}%)`}
          data-tooltip={`${count} alerts (${total ? Math.round(count / total * 100) : 0}%)`}
          aria-label={`Filter Live Feed by ${tactic}: ${count} alerts`}
        >
          <span>{tactic}</span><strong>{count}</strong>
        </button>;
      })}
      {ml > 0 && <button type="button" className="live-tactic" onClick={() => onFilter('__unmapped_ml')}
        aria-label={`Filter Live Feed by Unmapped (ML): ${ml} alerts`}><span>Unmapped (ML)</span><strong>{ml}</strong></button>}
    </div>
  </section>;
}

function AlertPreview({ item, onOpenIncident }) {
  const alert = item.alert;
  const severity = SEVERITIES.includes(alert.severity) ? alert.severity : 'INFO';
  return <button type="button" className="live-preview-row" onClick={() => item.incident && onOpenIncident(item.incident.id)}>
    <span className={`live-severity-icon severity-${severity.toLowerCase()}`} aria-hidden="true">{SEVERITY_GLYPHS[severity]}</span>
    <span className={`live-severity-label severity-${severity.toLowerCase()}`}>{severity}</span>
    <span className="live-preview-copy"><b>{alertLabel(alert.alert_type)}</b><small>{alert.description}</small></span>
    <span className="live-preview-ip">{alert.source_ip || '—'}</span>
  </button>;
}

export default function Overview({
  status,
  items,
  incidents,
  series,
  entities,
  entityMinutes,
  onEntityMinutes,
  observations,
  onOpenIncident,
  onNavigateFeed,
  onPause,
  paused,
  busy,
  onToggle,
  loading,
  error,
  onRetry,
  mlStatus,
  aiStatus,
}) {
  const [dialog, setDialog] = useState(null);
  const points = series?.points || [];
  const recent = recentAlerts(items, series?.anchor);
  const alertValues = points.map(point => point.alerts);
  const lineValues = points.map(point => point.lines);
  const openIncidents = incidents.filter(openStatus);
  const severitySplit = Object.fromEntries(SEVERITIES.slice(0, 4).map(severity => [
    severity,
    openIncidents.filter(incident => incident.severity === severity).length,
  ]));
  const latestIncidents = new Map();
  for (const item of items) {
    if (item.incident && !latestIncidents.has(item.incident.id)) {
      latestIncidents.set(item.incident.id, item.incident);
    }
  }
  const incidentValues = points.map(point => {
    const minute = normalizeMinute(point.minute);
    return [...latestIncidents.values()].filter(incident =>
      normalizeMinute(incident.created_at || incident.first_seen) === minute).length;
  });
  const lagValues = observations.map(item => item.lag);
  const linesPerSecond = Number(status?.lines_per_second) || 0;
  const lag = Number(status?.lag_bytes) || 0;
  const sources = status?.files || [];
  const healthy = sources.length > 0 && lag === 0 && !status?.possible_gap && sources.every(file => !file.missing);
  const lagHealth = !status ? 'Waiting for status'
    : !sources.length ? 'No sources configured' : healthy ? 'Healthy' : 'Degraded';
  const lastUpdated = observations.at(-1)?.at;
  const sinceUpdate = lastUpdated ? Math.max(0, Math.floor((Date.now() - lastUpdated) / 1000)) : null;
  const updateLabel = sinceUpdate === null || sinceUpdate < 5 ? 'updated just now'
    : sinceUpdate < 60 ? `updated ${sinceUpdate}s ago` : `updated ${Math.floor(sinceUpdate / 60)}m ago`;
  const tacticsHandler = tactic => {
    try {
      window.localStorage.setItem('secvanta-live-tactic-filter', tactic);
    } catch {
      // The feed can still be opened when storage is disabled.
    }
    onNavigateFeed();
  };
  const topIps = entities?.ips || [];
  const maxIpCount = Math.max(1, ...topIps.map(item => item.count));
  const rateLive = Boolean(status?.running && linesPerSecond > 0);
  const minutes = points.map(point => point.minute);
  const selectMinute = minute => setDialog({ kind: 'findings', minute });

  return <div className="live-overview">
    <header className="live-page-header">
      <div><p className="live-eyebrow">CONTINUOUS DETECTION</p><h1>Live Overview</h1>
        <p>Last 60 minutes · {updateLabel}</p></div>
      <div className="live-controls">
        <span className={`live-state${rateLive ? ' flowing' : ' stalled'}`} role="status">
          <i aria-hidden="true" />{rateLive ? `LIVE · ${linesPerSecond.toFixed(1)} lines/s` : 'Stalled'}
        </span>
        <button type="button" className="live-button secondary" onClick={onPause}>{paused ? 'Resume' : 'Pause'}</button>
        <button type="button" className="live-button" disabled={busy || !status} onClick={onToggle}>
          {busy ? 'Working…' : status?.running ? 'Stop' : 'Start'}
        </button>
      </div>
    </header>
    {error && <div className="live-error" role="alert">{error}<button type="button" onClick={onRetry}>Retry</button></div>}
    {loading && <div className="live-skeleton" role="status" aria-busy="true" aria-label="Loading live data"><i /><i /><i /><i /></div>}

    <section className="live-metric-grid" aria-label="Live metrics">
      <MetricTile label="Alerts" value={points.length ? sum(alertValues) : '—'} detail="Last 60 minutes"
        values={alertValues} minutes={minutes} onSelectMinute={selectMinute} onOpen={() => setDialog({ kind: 'findings' })} change={compareWindows(alertValues)} />
      <MetricTile label="Open incidents" value={loading ? '—' : openIncidents.length}
        detail={`Critical ${severitySplit.CRITICAL} · High ${severitySplit.HIGH} · Medium ${severitySplit.MEDIUM} · Low ${severitySplit.LOW}`}
        values={incidentValues} minutes={minutes} onSelectMinute={selectMinute} onOpen={() => setDialog({ kind: 'incidents' })} change="Current open cases" tone="violet" />
      <MetricTile label="Lines per second" value={status ? linesPerSecond.toFixed(1) : '—'}
        detail="Current ingestion rate" values={lineValues} minutes={minutes} onSelectMinute={selectMinute} change={compareWindows(lineValues)} tone="teal" />
      <MetricTile label="Ingestion lag" value={status ? `${lag} B` : '—'}
        detail={lagHealth} values={lagValues} minutes={observations.map(item => new Date(item.at).toISOString().slice(0, 16).replace('T', ' '))} onSelectMinute={selectMinute} change="Observed this session"
        tone={healthy ? 'teal' : 'amber'} />
    </section>

    <section className="live-panel live-phase-status" aria-label="Model and triage status">
      <p>Model: {mlStatus?.model?.replaceAll('_', ' ') ?? 'Unavailable'} · Warm-up: {mlStatus
        ? `${mlStatus.ready_entities ?? 0}/${mlStatus.tracked_entities ?? 0} entities ready`
        : 'Unavailable'}</p>
      <p>Analysis: {aiStatus ? (aiStatus.configured ? `${aiStatus.provider} configured` : 'Rule-based fallback') : 'Unavailable'}</p>
      {aiStatus?.configured && aiStatus.last_provider === 'fallback' && <p>Latest analysis: Rule-based fallback</p>}
      {mlStatus?.demo_seeded && <p>Demo: synthetic baseline loaded</p>}
    </section>

    <div className="live-overview-grid">
      <section className="live-panel live-chart-panel" aria-labelledby="event-rate-title">
        <header className="live-panel-heading"><div><p>TELEMETRY</p><h2 id="event-rate-title">Event rate</h2></div><span>Last 60 minutes</span></header>
        <EventRateChart points={points} items={items} onSelectMinute={selectMinute} />
      </section>
      <SeverityPanel alerts={recent} breakdown={series?.breakdown} onSelect={severity => setDialog({ kind: 'findings', severity })} />
    </div>

    <TacticStrip alerts={recent} breakdown={series?.breakdown} onFilter={tacticsHandler} />

    <div className="live-overview-grid">
      <section className="live-panel" aria-labelledby="feed-preview-title">
        <header className="live-panel-heading"><div><p>DETECTION ENGINE</p><h2 id="feed-preview-title">Live feed preview</h2></div>
          <button type="button" className="live-text-button" onClick={onNavigateFeed}>View all</button></header>
        {recent.length
          ? <div className="live-preview-list">{recent.slice(0, 6).map(item => <AlertPreview
            item={item} key={item.id} onOpenIncident={onOpenIncident}
          />)}</div>
          : <div className="live-empty">Waiting for logs - run the simulator or point a source at a file.</div>}
      </section>
      <section className="live-panel" aria-labelledby="top-entities-title">
        <header className="live-panel-heading"><div><p>OBSERVED ACTIVITY</p><h2 id="top-entities-title">Top entities</h2></div>
          <div className="live-range-switch" role="group" aria-label="Entity time window">
            {[5, 15, 60].map(minutes => <button
              type="button" key={minutes} aria-pressed={entityMinutes === minutes}
              onClick={() => onEntityMinutes(minutes)}
            >{minutes}m</button>)}
          </div>
        </header>
        {topIps.length ? <div className="live-entity-list">
          {topIps.slice(0, 5).map(entity => <button type="button" className="live-entity-row live-tooltip-target" key={entity.value}
            title={`${entity.count} events (${Math.round(entity.count / Math.max(1, sum(topIps.map(item => item.count))) * 100)}% of listed IP events)`}
            data-tooltip={`${entity.count} events (${Math.round(entity.count / Math.max(1, sum(topIps.map(item => item.count))) * 100)}% of listed IP events)`}
            onClick={() => { try { window.localStorage.setItem('secvanta-live-ip-filter', entity.value); } catch {} onNavigateFeed(); }}>
            <span className="live-entity-value">{entity.value}</span>
            <span className="live-entity-track" aria-label={`${entity.count} observed events`}>
              <i style={{ width: `${entity.count / maxIpCount * 100}%` }} />
            </span>
            <b>{entity.count}</b>
          </button>)}
          {!!entities?.users?.length && <div className="live-user-chips">
            <h3>Busiest users</h3>{entities.users.slice(0, 5).map(user =>
              <span className="live-user-chip" key={user.value}>{user.value} <b>{user.count}</b></span>)}
          </div>}
        </div> : <div className="live-empty">No entity activity in this window yet.</div>}
        <p className="live-data-note">Bars show observed event volume, not threat risk.</p>
      </section>
    </div>
    {dialog && <KpiDialog key={`${dialog.kind}-${dialog.minute || ''}-${dialog.severity || ''}`} kind={dialog.kind}
      localRecords={dialog.kind === 'findings' ? items.map(item => item.alert) : incidents} minute={dialog.minute}
      initialSeverity={dialog.severity} onClose={() => setDialog(null)} />}
  </div>;
}
