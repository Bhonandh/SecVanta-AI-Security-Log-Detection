import { useEffect, useRef, useState } from 'react';
import { FindingRow, IncidentCard } from './FeedCards.jsx';
import './live.css';

const MAX_FEED_ITEMS = 200;

export default function LiveMonitoring({ apiFetch, openIncident }) {
  const [status, setStatus] = useState(null);
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const cursor = useRef(0);

  useEffect(() => {
    let active = true;
    let timer;
    async function poll() {
      try {
        const [statusResponse, feedResponse] = await Promise.all([
          apiFetch('/live/status'), apiFetch(`/live/feed?since=${cursor.current}`),
        ]);
        const [nextStatus, feed] = await Promise.all([statusResponse.json(), feedResponse.json()]);
        if (!active) return;
        setStatus(nextStatus);
        cursor.current = feed.next_id;
        if (feed.items.length) setItems(previous => [...feed.items.reverse(), ...previous].slice(0, MAX_FEED_ITEMS));
        setError('');
      } catch (e) {
        if (active) setError(e.message);
      } finally {
        if (active) {
          setLoading(false);
          timer = window.setTimeout(poll, 2000);
        }
      }
    }
    poll();
    return () => { active = false; window.clearTimeout(timer); };
  }, [apiFetch]);

  async function toggle() {
    setBusy(true);
    setError('');
    try {
      const response = await apiFetch(status.running ? '/live/stop' : '/live/start', { method: 'POST' });
      setStatus(await response.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  return <div className="live-monitoring">
    <header className="topbar"><div><p className="eyebrow">CONTINUOUS DETECTION</p><h1>Live Monitoring</h1></div>
      {status && <button className="button primary" disabled={busy} onClick={toggle}>{busy ? 'Working…' : status.running ? 'Stop monitoring' : 'Start monitoring'}</button>}
    </header>
    {error && <div className="error-box" role="alert">{error}</div>}
    {loading && <p className="muted">Loading live monitoring…</p>}
    {status && <>
      {status.last_error && <div className="error-box" role="alert">{status.last_error}</div>}
      <section className="panel section-panel" aria-label="Live status">
        <div className="panel-heading"><h2>Live status</h2><span className={`status-pill ${status.running ? 'good' : 'warn'}`}>{status.running ? 'Running' : 'Stopped'}</span></div>
        <div className="live-status">
          <div><small>Lines processed</small><b>{status.lines_processed}</b></div>
          <div><small>Lines/sec</small><b>{status.lines_per_second.toFixed(1)}</b></div>
          <div><small>Last event time</small><b>{status.last_event_time || 'No events yet'}</b></div>
          <div><small>Parse errors</small><b>{status.parse_errors}</b></div>
          <div><small>Alerts created</small><b>{status.alerts_created}</b></div>
          <div><small>Lag</small><b>{status.lag_bytes} bytes</b></div>
          <div><small>Rotations detected</small><b>{status.rotations_detected ?? 0}</b></div>
          <div><small>Truncations detected</small><b>{status.truncations_detected ?? 0}</b></div>
        </div>
        <div className="live-files"><h3>Watched files</h3>
          {status.files.length ? status.files.map(file => <p key={file.path}><b>{file.path}</b> · {file.source} · {file.missing ? 'Missing' : `Offset ${file.offset}`} · Lag {file.lag_bytes} bytes</p>) : <p className="muted">No files configured. Configure files through the live API.</p>}
        </div>
      </section>
      <section className="panel section-panel" aria-label="Ingestion events">
        <div className="panel-heading"><h2>Ingestion events</h2></div>
        {status.possible_gap && <p className="live-gap" role="status">Possible gap detected; review ingestion events.</p>}
        {status.ingestion_events?.length ? <ul className="live-events">{[...status.ingestion_events].reverse().map(event => <li key={event.id}>
          <b>{event.kind === 'rotation' ? 'Rotation detected' : event.kind === 'truncation' ? 'Truncation detected' : 'Possible gap'}</b>
          {' · '}{event.path}{event.kind === 'rotation' && ` · ${event.lines_drained} lines drained`}
          {event.possible_gap && event.kind !== 'possible_gap' && ' · Possible gap'}
          {' · '}{event.detail} · {event.created_at}
        </li>)}</ul> : <p className="live-events muted">No ingestion events yet.</p>}
      </section>
      <section className="panel section-panel" aria-label="Live feed">
        <div className="panel-heading"><div><p className="eyebrow">DETECTION ENGINE</p><h2>Live feed</h2></div></div>
        {items.length ? <div className="finding-list">{items.map(item => <article className="live-feed-item" key={item.id}>
          <FindingRow alert={item.alert} openIncident={openIncident} />
          {item.incident && <div className="live-incident"><IncidentCard incident={item.incident} openIncident={openIncident} />
            <small>MITRE: {item.incident.mitre?.map(entry => entry[0]).join(', ') || 'Unmapped'}</small></div>}
          {!!item.alert.evidence?.length && <details className="live-evidence"><summary>Evidence</summary>
            {item.alert.evidence.map((evidence, index) => <div key={index}>
              <small>{evidence.file_path ? `File ${evidence.file_path} · Line ${evidence.file_line_number}` : 'File unavailable'}</small>
              <pre>{evidence.raw_log}</pre>
            </div>)}
          </details>}
        </article>)}</div> : <div className="empty-state"><p>No live findings or incidents yet.</p></div>}
      </section>
    </>}
  </div>;
}
