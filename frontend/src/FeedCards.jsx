export function FindingRow({ alert, openIncident }) {
  return <button className="finding-row" onClick={() => alert.incident_id && openIncident(alert.incident_id)}><span className={`severity-mark ${alert.severity.toLowerCase()}`}/><div className="finding-main"><b>{alert.alert_type.replaceAll('_', ' ')}</b><span>{alert.description}</span><small>{alert.source_ip} · {alert.timestamp} · {alert.mitre_id || 'Unmapped'}</small></div><span className={`severity-text ${alert.severity.toLowerCase()}`}>{alert.severity}</span></button>;
}

export function IncidentCard({ incident, openIncident }) {
  return <button className="incident-card" onClick={() => openIncident(incident.id)}><div className="incident-card-top"><span className={`severity-text ${incident.severity.toLowerCase()}`}>{incident.severity}</span><span className="risk-score">RISK {incident.risk_score}</span></div><b>{incident.title}</b><span>{incident.id} · {incident.status}</span><small>{incident.entities?.ips?.join(', ') || 'No IP entity'} · Updated {incident.updated_at}</small><div className="risk-track"><i style={{ width: `${incident.risk_score}%` }}/></div></button>;
}
