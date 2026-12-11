import LiveSkeleton from './LiveSkeleton.jsx';

function IngestionEvents({ events }) {
  return <div className="live-source-events" aria-label="Recent ingestion events">
    <h3>Ingestion events</h3>
    {events.length ? <ol>{events.slice().reverse().map(event => <li key={event.id}>
      <time>{event.created_at}</time><b>{event.kind.replaceAll('_', ' ')}</b>
      {event.possible_gap ? <span className="live-gap-warning">Possible gap</span> : null}
      <p>{event.detail}</p>
    </li>)}</ol> : <p className="live-empty">No ingestion events recorded.</p>}
  </div>;
}

export default function Sources({ status, mlStatus, loading, error, onRetry, onNavigateSettings }) {
  const files = status?.files || [];
  const events = status?.ingestion_events || [];

  return <div className="live-sources-page">
    <header className="live-page-header">
      <div><p className="live-eyebrow">INGESTION HEALTH</p><h1>Sources</h1>
        <p>File tailing, checkpoints, and ingestion transitions.</p></div>
      <button type="button" className="live-button secondary" onClick={onNavigateSettings}>Configure sources</button>
    </header>
    {error && <div className="live-error" role="alert">{error}<button type="button" onClick={onRetry}>Retry</button></div>}
    {loading && !files.length && <LiveSkeleton label="Loading source status" />}
    {files.length ? <div className="live-source-list">{files.map(file => {
      const fileEvents = events.filter(event => event.path === file.path);
      return <article className="live-panel live-source-card" key={file.path}>
        <header className="live-panel-heading">
          <div><p>{file.source}</p><h2>{file.path}</h2></div>
          <span className={`live-source-state${file.missing ? ' missing' : ''}`}>
            {file.missing ? 'Missing' : status?.running ? 'Tailing' : 'Stopped'}
          </span>
        </header>
        <dl className="live-source-stats">
          <div><dt>Checkpoint offset</dt><dd>{file.offset ?? 0} bytes</dd></div>
          <div><dt>Lines processed</dt><dd>{file.lines_processed ?? file.file_line_number ?? 0}</dd></div>
          <div><dt>Unprocessed lag</dt><dd>{file.lag_bytes ?? 0} bytes</dd></div>
          <div><dt>Parse errors</dt><dd>{file.parse_errors ?? '—'}</dd></div>
          <div><dt>Rotations</dt><dd>{file.rotations ?? 0}</dd></div>
          <div><dt>Truncations</dt><dd>{file.truncations ?? 0}</dd></div>
          <div><dt>Oversized lines quarantined</dt><dd>{file.oversized_lines ?? 0} quarantined</dd></div>
          <div><dt>Possible gap</dt><dd>{file.possible_gap ? 'Yes — review needed' : 'No recorded gap'}</dd></div>
        </dl>
        {file.missing && <p className="live-source-warning" role="status">Configured file is not currently available.</p>}
        <IngestionEvents events={fileEvents} />
      </article>;
    })}</div> : !loading && <section className="live-panel">
      <p className="live-empty">No log sources configured. Configure a source to begin live monitoring.</p>
      <div className="live-empty-action"><button type="button" className="live-button" onClick={onNavigateSettings}>Configure sources</button></div>
    </section>}
    {status?.last_error && <div className="live-error" role="alert">{status.last_error}</div>}
    <p className="live-data-note">Future-dated events across all sources: {mlStatus?.future_dated_events ?? 'unavailable'}</p>
    <p className="live-data-note">Showing the latest {events.length} ingestion events available from the live status service.</p>
  </div>;
}
