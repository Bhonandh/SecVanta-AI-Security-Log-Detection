import { useEffect, useState } from 'react';
import LiveSkeleton from './LiveSkeleton.jsx';

function configuredFiles(status) {
  return (status?.files || []).map(file => ({ path: file.path, source: file.source }));
}

export default function LiveSettings({ status, mlStatus, aiStatus, onSave, onToggle, busy, saving, error, onRetry }) {
  const [files, setFiles] = useState(() => configuredFiles(status));
  const [dirty, setDirty] = useState(false);
  const [saved, setSaved] = useState(false);
  const running = Boolean(status?.running);
  const notificationStatus = status?.notifications;
  const lastDelivery = notificationStatus?.last_delivery;
  const deliverySummary = lastDelivery
    ? `Last delivery: ${lastDelivery.status}${lastDelivery.status_code
      ? ` · HTTP ${lastDelivery.status_code}` : lastDelivery.error_class
        ? ` · ${lastDelivery.error_class}` : ''} · ${lastDelivery.attempt_count} ${
      lastDelivery.attempt_count === 1 ? 'attempt' : 'attempts'}`
    : 'Last delivery: None recorded';

  useEffect(() => {
    if (!dirty) setFiles(configuredFiles(status));
  }, [dirty, status?.files]);

  function updateFile(index, changes) {
    setFiles(previous => previous.map((file, itemIndex) => itemIndex === index ? { ...file, ...changes } : file));
    setDirty(true);
    setSaved(false);
  }

  async function submit(event) {
    event.preventDefault();
    const result = await onSave(files.map(file => ({ path: file.path.trim(), source: file.source })));
    if (result) {
      setFiles(result);
      setDirty(false);
      setSaved(true);
    }
  }

  return <div className="live-settings-page">
    <header className="live-page-header">
      <div><p className="live-eyebrow">WORKSPACE CONFIGURATION</p><h1>Settings</h1>
        <p>Configure allowlisted log files and control live ingestion.</p></div>
      <button type="button" className="live-button" disabled={busy || !status}
        onClick={onToggle}>{busy ? 'Working…' : running ? 'Stop monitoring' : 'Start monitoring'}</button>
    </header>
    {error && <div className="live-error" role="alert">{error}<button type="button" onClick={onRetry}>Retry</button></div>}
    {!status ? <LiveSkeleton label="Loading live settings" /> : <form className="live-panel live-settings-form" onSubmit={submit}>
      <header className="live-panel-heading"><div><p>LIVE INPUTS</p><h2>Log files</h2></div>
        <span>{running ? 'Stop monitoring before editing' : `${files.length} configured`}</span></header>
      <div className="live-settings-files">
        {files.map((file, index) => <div className="live-settings-file" key={index}>
          <label>Relative file path<input required maxLength="1024" value={file.path}
            disabled={running} placeholder="logs/auth.log" onChange={event => updateFile(index, { path: event.target.value })} /></label>
          <label>Parser<select value={file.source} disabled={running}
            onChange={event => updateFile(index, { source: event.target.value })}>
            <option value="auto">Auto-detect</option><option value="ssh">SSH</option><option value="apache">Apache</option>
          </select></label>
          <button type="button" className="live-text-button" disabled={running}
            aria-label={`Remove ${file.path || `source ${index + 1}`}`} onClick={() => {
              setFiles(previous => previous.filter((_, itemIndex) => itemIndex !== index));
              setDirty(true);
              setSaved(false);
            }}>Remove</button>
        </div>)}
        {!files.length && <p className="live-empty">No sources configured yet.</p>}
        <div className="live-settings-actions">
          <button type="button" className="live-button secondary" disabled={running || files.length >= 32}
            onClick={() => {
              setFiles(previous => [...previous, { path: '', source: 'auto' }]);
              setDirty(true);
              setSaved(false);
            }}>Add source</button>
          <button type="submit" className="live-button" disabled={running || saving}>
            {saving ? 'Saving…' : 'Save configuration'}
          </button>
          {saved && <span role="status">Configuration saved.</span>}
        </div>
      </div>
      <p className="live-data-note">Paths are relative to the configured live log directory. The server validates every path and parser.</p>
    </form>}
    <section className="live-panel live-ai-config">
      <header className="live-panel-heading"><div><p>MODEL CONFIGURATION</p><h2>ML and AI configuration</h2></div>
        <span>Read-only</span></header>
      {mlStatus && aiStatus ? <>
        <p>Model: {mlStatus.model?.replaceAll('_', ' ') || 'Unavailable'} · Threshold: {mlStatus.threshold ?? '—'}
          {' · '}Warm-up: {mlStatus.warmup_required ?? '—'} buckets per entity</p>
        <p>Provider: {aiStatus.provider || 'Unavailable'} · {aiStatus.configured ? 'Configured' : 'Rule-based fallback'}
          {' · '}Automatic triage: {aiStatus.ai_auto ? 'On' : 'Off'}</p>
        <p>Debounce: {aiStatus.debounce_seconds ?? '—'}s · Limit: {aiStatus.max_per_minute ?? '—'}/min
          {' · '}Queue cap: {aiStatus.max_queue ?? '—'} · Socket timeout: {aiStatus.socket_timeout_seconds ?? '—'}s</p>
        {mlStatus.demo_seeded && <p>Demo: synthetic baseline loaded</p>}
      </> : <p>Model and provider configuration unavailable.</p>}
    </section>
    <section className="live-panel live-storage-config">
      <header className="live-panel-heading"><div><p>SYSTEM STORAGE</p><h2>Database and retention</h2></div>
        <span>Read-only status</span></header>
      {status?.storage ? <>
        <p>Database size: {Number(status.storage.database_size_bytes || 0).toLocaleString()} bytes</p>
        <p>Retention: {status.storage.retention_days > 0
          ? `${status.storage.retention_days} days` : 'Off'}</p>
        <p>Last cleanup: {status.storage.last_run_at || 'Never'}</p>
        <ul>
          <li>Logs: {status.storage.row_counts?.logs ?? 0}</li>
          <li>Alerts: {status.storage.row_counts?.alerts ?? 0}</li>
          <li>Incidents: {status.storage.row_counts?.incidents ?? 0}</li>
          <li>Analysis batches: {status.storage.row_counts?.analysis_batches ?? 0}</li>
          <li>Analysis events: {status.storage.row_counts?.analysis_events ?? 0}</li>
          <li>Analysis lines: {status.storage.row_counts?.analysis_lines ?? 0}</li>
          <li>Live ingestion events: {status.storage.row_counts?.live_ingestion_events ?? 0}</li>
          <li>ML baseline buckets: {status.storage.row_counts?.ml_baseline_buckets ?? 0}</li>
          <li>ML pending events: {status.storage.row_counts?.ml_pending_events ?? 0}</li>
        </ul>
      </> : <p>Storage status unavailable.</p>}
    </section>
    <section className="live-panel live-webhook-status">
      <header className="live-panel-heading"><div><p>OUTBOUND DELIVERY</p><h2>Incident notifications</h2></div>
        <span>Read-only status</span></header>
      {notificationStatus ? <>
        <p>{notificationStatus.configured
          ? `Configured (${notificationStatus.host || 'host unavailable'})`
          : 'Not configured'}</p>
        <p>{deliverySummary}</p>
        {lastDelivery?.updated_at && <p>Last delivery time: {lastDelivery.updated_at}</p>}
        <p>Sent: {notificationStatus.counters?.sent ?? 0}
          {' · '}Failed: {notificationStatus.counters?.failed ?? 0}
          {' · '}Dropped: {notificationStatus.counters?.dropped ?? 0}
          {' · '}Queued: {notificationStatus.counters?.queued ?? 0}</p>
      </> : <p>Notification status unavailable.</p>}
    </section>
  </div>;
}
