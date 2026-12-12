import { useState } from 'react';
import { IncidentCard } from '../FeedCards.jsx';
import LiveSkeleton from './LiveSkeleton.jsx';

const STATUSES = ['New', 'Open', 'Investigating', 'Resolved', 'False Positive'];

export default function LiveIncidents({
  liveIncidents,
  allIncidents,
  scope,
  onScopeChange,
  onOpenIncident,
  onExport,
  loading,
  error,
  onRetry,
}) {
  const [status, setStatus] = useState('');
  const source = scope === 'live' ? liveIncidents : allIncidents;
  const incidents = source.filter(incident => !status || incident.status === status);

  return <div className="live-incidents-page">
    <header className="live-page-header">
      <div><p className="live-eyebrow">CORRELATED INVESTIGATIONS</p><h1>Incidents</h1>
        <p>{scope === 'live' ? 'Incidents linked to alerts from this live batch.' : 'All saved incidents.'}</p></div>
      <div className="live-controls">
        <div className="live-scope-switch" role="group" aria-label="Incident scope">
          <button type="button" aria-pressed={scope === 'live'} onClick={() => onScopeChange('live')}>This live session</button>
          <button type="button" aria-pressed={scope === 'all'} onClick={() => onScopeChange('all')}>All time</button>
        </div>
      </div>
    </header>
    {error && <div className="live-error" role="alert">{error}<button type="button" onClick={onRetry}>Retry</button></div>}
    <section className="live-panel" aria-label="Incident filters and exports">
      <div className="live-incidents-toolbar">
        <label>Status<select aria-label="Filter incident status" value={status} onChange={event => setStatus(event.target.value)}>
          <option value="">All statuses</option>
          {STATUSES.map(value => <option key={value}>{value}</option>)}
        </select></label>
        <span>{incidents.length} incident{incidents.length === 1 ? '' : 's'}</span>
        <div className="live-export-buttons" aria-label="Export incident list">
          {['json', 'csv', 'pdf'].map(format => <button
            type="button" className="live-button secondary" key={format}
            onClick={() => onExport(format, scope, status)}
          >{format.toUpperCase()}</button>)}
        </div>
      </div>
    </section>
    <section className="live-panel" aria-label="Incident results" aria-busy={loading}>
      {loading && !source.length
        ? <LiveSkeleton label="Loading incidents" />
        : incidents.length
          ? <div className="live-incident-grid">{incidents.map(incident =>
            <IncidentCard key={incident.id} incident={incident} openIncident={onOpenIncident} live
              tooltip={`${incidents.filter(item => item.severity === incident.severity).length} ${incident.severity} incidents (${Math.round(incidents.filter(item => item.severity === incident.severity).length / incidents.length * 100)}% of displayed incidents)`} />)}</div>
          : <div className="live-empty">{scope === 'live'
            ? 'No incidents in this live session yet.' : 'No incidents found.'}</div>}
    </section>
  </div>;
}
