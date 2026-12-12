import { alertLabel } from './alertLabels.js';

export function FindingRow({ alert, openIncident }) {
  return <button className="finding-row" onClick={() => alert.incident_id && openIncident(alert.incident_id)}><span className={`severity-mark ${alert.severity.toLowerCase()}`}/><div className="finding-main"><b>{alertLabel(alert.alert_type)}</b><span>{alert.description}</span><small>{alert.source_ip} · {alert.timestamp} · {alert.mitre_id || 'Unmapped'}</small></div><span className={`severity-text ${alert.severity.toLowerCase()}`}>{alert.severity}</span></button>;
}

export function IncidentCard({ incident, openIncident, live = false, tooltip }) {
  return <button className={`incident-card${live ? ' live-incident-card live-tooltip-target' : ''}`} onClick={() => openIncident(incident.id)} title={tooltip} data-tooltip={tooltip}>
    <div className="incident-card-top">
      {live
        ? <span className={`live-severity-chip severity-${incident.severity.toLowerCase()}`}><span aria-hidden="true">
          {incident.severity === 'CRITICAL' ? '◆' : incident.severity === 'HIGH' ? '▲' : incident.severity === 'MEDIUM' ? '●' : '○'}
        </span>{incident.severity}</span>
        : <span className={`severity-text ${incident.severity.toLowerCase()}`}>{incident.severity}</span>}
      <span className="risk-score">RISK {incident.risk_score}</span>
    </div>
    <b>{incident.title}</b><span>{incident.id} · {incident.status}</span>
    <small>{incident.entities?.ips?.join(', ') || 'No IP entity'} · Updated {incident.updated_at}</small>
    <div className="risk-track"><i style={{ width: `${incident.risk_score}%` }}/></div>
  </button>;
}
