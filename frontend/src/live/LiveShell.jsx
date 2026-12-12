import { useEffect, useState } from 'react';
import Icon from '../Icons.jsx';
import './tokens.css';

const VIEWS = [
  { id: 'live-overview', label: 'Overview', icon: 'overview' },
  { id: 'live-feed', label: 'Live Feed', icon: 'activity' },
  { id: 'live-incidents', label: 'Incidents', icon: 'incidents' },
  { id: 'live-sources', label: 'Sources', icon: 'sources' },
  { id: 'live-entities', label: 'Top Entities', icon: 'entities' },
  { id: 'live-ai', label: 'AI & Anomalies', icon: 'anomalies' },
  { id: 'live-settings', label: 'Settings', icon: 'settings' },
];

function isView(value) {
  return VIEWS.some(view => view.id === value);
}

function initialView() {
  const hash = window.location.hash.slice(1);
  if (isView(hash)) return hash;
  try {
    const saved = window.localStorage.getItem('secvanta-live-view');
    if (isView(saved)) return saved;
  } catch {
    // Browser storage may be disabled.
  }
  return 'live-overview';
}

export default function LiveShell({
  status,
  feedCount = 0,
  incidentCount = 0,
  model,
  onModeChange,
  onSignOut,
  children,
}) {
  const [view, setView] = useState(initialView);

  useEffect(() => {
    const syncHash = () => {
      const hash = window.location.hash.slice(1);
      if (isView(hash)) {
        setView(hash);
      } else {
        window.history.replaceState(null, '', `#${view}`);
      }
    };
    window.addEventListener('hashchange', syncHash);
    if (!isView(window.location.hash.slice(1))) {
      window.history.replaceState(null, '', `#${view}`);
    }
    return () => window.removeEventListener('hashchange', syncHash);
  }, [view]);

  useEffect(() => {
    try {
      window.localStorage.setItem('secvanta-live-view', view);
    } catch {
      // Browser storage may be disabled.
    }
  }, [view]);

  const files = status?.files || [];
  const lag = status?.lag_bytes ?? 0;

  return <div className="live-app">
    <div className="live-shell">
      <aside className="live-sidebar" aria-label="Live navigation">
        <div className="live-brand">
          <div className="live-brand-mark" aria-hidden="true">V</div>
          <div><b>SecVanta</b><small>DETECT. ANALYZE. RESPOND.</small></div>
        </div>
        <div className="live-mode-switch" role="group" aria-label="Monitoring mode">
          <button type="button" aria-pressed="false" onClick={() => onModeChange('manual')}>Manual Analysis</button>
          <button type="button" aria-pressed="true" onClick={() => onModeChange('live')}>Live Monitoring</button>
        </div>
        <nav aria-label="Live views">
          <p className="live-nav-label">Live workspace</p>
          <div className="live-nav">
            {VIEWS.map(item => {
              const badge = item.id === 'live-feed' && feedCount > 0 ? feedCount
                : item.id === 'live-incidents' && incidentCount > 0 ? incidentCount
                  : item.id === 'live-ai' ? (model?.replaceAll('_', ' ') || null) : null;
              return <a
                className="live-nav-item"
                href={`#${item.id}`}
                key={item.id}
                aria-label={item.label}
                aria-current={view === item.id ? 'page' : undefined}
                onClick={() => setView(item.id)}
              >
                <span className="live-nav-icon"><Icon name={item.icon} /></span>
                <span>{item.label}</span>
                {badge !== null && <span className={`live-nav-badge${item.phase ? ' phase' : ''}`}>{badge}</span>}
              </a>;
            })}
          </div>
        </nav>
        <section className="live-sidebar-status" aria-label="Ingestion status">
          <h2>Live status</h2>
          <p><span>Files tailed</span><strong>{files.length}</strong></p>
          <p><span>Lag</span><strong>{lag} bytes</strong></p>
          {status?.possible_gap && <p className="live-gap-warning" role="status">Possible ingestion gap</p>}
        </section>
        <button type="button" className="live-signout" onClick={onSignOut}>Sign out</button>
      </aside>
      <main className="live-main">{typeof children === 'function' ? children(view) : children}</main>
    </div>
  </div>;
}
