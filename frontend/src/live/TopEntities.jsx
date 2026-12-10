import { useState } from 'react';
import IpIntelDialog from './IpIntelDialog.jsx';
import LiveSkeleton from './LiveSkeleton.jsx';
import AnomalyFeatures from './AnomalyFeatures.jsx';

function EntityList({ title, items, onSelectIp }) {
  return <section className="live-panel" aria-label={title}>
    <header className="live-panel-heading"><div><p>OBSERVED ACTIVITY</p><h2>{title}</h2></div>
      <span>{items.length} values</span></header>
    {items.length ? <ol className="live-top-entity-list">{items.map(item => <li key={item.value}>
      {onSelectIp
        ? <div><button type="button" className="live-top-entity-ip" onClick={() => onSelectIp(item.value)}>
          <code>{item.value}</code><span>{item.count} events</span><b>Intel</b>
        </button>{item.latest_score?.score != null ? <details><summary>Latest anomaly score · {item.latest_score.score}</summary>
          <p>{item.latest_score.source} · {item.latest_score.timestamp}</p>
          <AnomalyFeatures score={item.latest_score.score} features={item.latest_score.top_features || []} />
        </details> : <small>{item.latest_score ? 'Latest bucket not scored: warming up' : 'No scored bucket recorded'}</small>}</div>
        : <><code>{item.value}</code><span>{item.count} events</span></>}
    </li>)}</ol> : <p className="live-empty">No {title.toLowerCase()} observed in this window yet.</p>}
  </section>;
}

export default function TopEntities({ entities, minutes, onMinutes, apiFetch, loading, error, onRetry }) {
  const [selectedIp, setSelectedIp] = useState('');
  const ips = entities?.ips || [];
  const users = entities?.users || [];
  const paths = entities?.paths || [];

  return <div className="live-entities-page">
    <header className="live-page-header">
      <div><p className="live-eyebrow">OBSERVED ACTIVITY</p><h1>Top Entities</h1>
        <p>Top 10 observed values anchored to the latest ingested event.</p></div>
      <div className="live-range-switch" role="group" aria-label="Entity time window">
        {[5, 15, 60].map(value => <button key={value} type="button" aria-pressed={minutes === value}
          onClick={() => onMinutes(value)}>{value}m</button>)}
      </div>
    </header>
    {error && <div className="live-error" role="alert">{error}<button type="button" onClick={onRetry}>Retry</button></div>}
    {loading && !entities && <LiveSkeleton label="Loading top entities" />}
    <p className="live-entity-anchor">Window: {entities?.anchor || 'Waiting for ingested events'}</p>
    <div className="live-entity-columns">
      <EntityList title="IP addresses" items={ips} onSelectIp={setSelectedIp} />
      <EntityList title="Users" items={users} />
      <EntityList title="Paths" items={paths} />
    </div>
    <p className="live-data-note">Counts represent observed event volume, not threat risk. IP reputation is checked only after an explicit lookup.</p>
    {selectedIp && <IpIntelDialog key={selectedIp} ip={selectedIp} apiFetch={apiFetch} onClose={() => setSelectedIp('')} />}
  </div>;
}
