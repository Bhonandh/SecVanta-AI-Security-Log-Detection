import { useState } from 'react';
import AnomalyFeatures from './AnomalyFeatures.jsx';
import LiveSkeleton from './LiveSkeleton.jsx';

export default function AiAnomalies({ mlStatus, aiStatus, anomalies = [], anomaliesAvailable = true, loading, error, onRetry,
  onToggleAuto, onSeed, busy, onOpenIncident }) {
  const [ip, setIp] = useState('');
  const [source, setSource] = useState('ssh_login');

  return <div className="live-ai-placeholder">
    <header className="live-page-header">
      <div><p className="live-eyebrow">MODEL INSIGHTS</p><h1>AI &amp; Anomalies</h1>
        <p>Behavioral alerts and automatic incident triage.</p></div>
    </header>
    {error && <div className="live-error" role="alert">{error}<button type="button" onClick={onRetry}>Retry</button></div>}
    {loading && !mlStatus && <LiveSkeleton label="Loading model status" />}
    <section className="live-panel live-phase-status" aria-label="Model status">
      <header className="live-panel-heading"><div><p>ANOMALY DETECTION</p><h2>Model status</h2></div></header>
      {mlStatus ? <>
        <p>Model: {mlStatus.model?.replaceAll('_', ' ') || 'Unavailable'}</p>
        <p>Warm-up: {mlStatus.ready_entities ?? 0} of {mlStatus.tracked_entities ?? 0} tracked entities ready
          {' · '}{mlStatus.baseline_buckets ?? 0} baseline buckets · {mlStatus.warmup_required ?? '—'} required per entity</p>
        {mlStatus.demo_seeded && <p role="status">Demo: synthetic baseline loaded</p>}
      </> : <p className="live-empty">Model status unavailable.</p>}
      {mlStatus?.demo_mode && <form className="live-demo-seed" onSubmit={event => {
        event.preventDefault();
        onSeed({ source_ip: ip.trim(), source });
      }}>
        <label>Demo entity IP<input required value={ip} onChange={event => setIp(event.target.value)} placeholder="Enter an IP address" /></label>
        <label>Demo source<select value={source} onChange={event => setSource(event.target.value)}>
          <option value="ssh_login">SSH</option><option value="apache_access">Apache</option>
        </select></label>
        <button type="submit" className="live-button" disabled={busy}>Seed baseline</button>
      </form>}
    </section>
    <section className="live-panel live-phase-status" aria-label="Automatic triage">
      <header className="live-panel-heading"><div><p>INCIDENT ANALYSIS</p><h2>Automatic triage</h2></div>
        <button type="button" role="switch" aria-label="Automatic triage"
          aria-checked={Boolean(aiStatus?.ai_auto)} disabled={!aiStatus || busy}
          className="live-button secondary" onClick={() => onToggleAuto(!aiStatus.ai_auto)}>
          {aiStatus?.ai_auto ? 'On' : 'Off'}
        </button></header>
      {aiStatus ? <>
        <p>{aiStatus.configured ? `${aiStatus.provider} configured` : 'Rule-based fallback'}</p>
        {aiStatus.configured && aiStatus.last_provider === 'fallback' && <p>Latest analysis: Rule-based fallback</p>}
        <p>Queue: {aiStatus.queue_depth ?? '—'} · Analyses in last hour: {aiStatus.analyses_last_hour ?? '—'}
          {' · '}Fallbacks (all time): {aiStatus.fallback_count ?? '—'}</p>
        <p>Last analysis: {aiStatus.last_analysis_time || 'None recorded'}</p>
        {aiStatus.last_error && <p role="alert">Worker error: {aiStatus.last_error}</p>}
      </> : <p className="live-empty">Triage status unavailable.</p>}
    </section>
    <section className="live-panel live-phase-status" aria-label="Recent ML anomalies">
      <header className="live-panel-heading"><div><p>BEHAVIORAL DETECTIONS</p><h2>Recent anomalies</h2></div></header>
      {!anomaliesAvailable ? <p className="live-empty">{loading ? 'Loading anomalies…' : 'Anomaly data unavailable.'}</p>
        : anomalies.length ? anomalies.map(item => <article key={item.id} className="live-anomaly-item">
        <p><code>{item.source_ip}</code> · {item.source || 'Unknown source'} · {item.timestamp}</p>
        <AnomalyFeatures score={item.score} features={item.top_features || []} threshold={mlStatus?.threshold} />
        {item.incident_id && <button type="button" className="live-text-button"
          onClick={() => onOpenIncident(item.incident_id)}>Open incident</button>}
      </article>) : <p className="live-empty">No ML anomalies recorded in this live session.</p>}
    </section>
  </div>;
}
