export default function AnomalyFeatures({ score, features = [], threshold }) {
  return <div className="live-ml-features">
    {score != null && <p>Anomaly score <strong>{Number(score).toFixed(2)}</strong>
      {threshold != null && <> · threshold {threshold}</>}</p>}
    {features.length ? <ul>{features.map((feature, index) => <li key={`${feature.feature}-${index}`}>
      <b>{feature.feature?.replaceAll('_', ' ') || 'Feature'}</b>
      {' · value '}{feature.value ?? '—'}{' · baseline '}{feature.baseline ?? '—'}
      {feature.explanation && <span> · {feature.explanation}</span>}
      {Number.isFinite(feature.value) && Number.isFinite(feature.baseline) && <div className="live-feature-bars"
        aria-label={`Value ${feature.value}; baseline ${feature.baseline}`}>
        <i style={{ width: `${Math.abs(feature.value) / Math.max(Math.abs(feature.value), Math.abs(feature.baseline), 1) * 100}%` }} />
        <i className="baseline" style={{ width: `${Math.abs(feature.baseline) / Math.max(Math.abs(feature.value), Math.abs(feature.baseline), 1) * 100}%` }} />
      </div>}
    </li>)}</ul> : <p className="live-evidence-note">No contributing features recorded.</p>}
  </div>;
}
