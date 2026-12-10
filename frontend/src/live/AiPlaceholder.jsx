const PANELS = [
  ['Model status', 'Connected model and current anomaly-detection state'],
  ['Anomaly score', 'Observed score compared with the configured threshold'],
  ['Contributing features', 'Signals the model used to explain an anomaly'],
  ['Baseline comparison', 'Behavior compared with a learned historical baseline'],
  ['Rule vs. model outcomes', 'Separate rule-confirmed alerts from model-only anomalies'],
  ['AI triage', 'Analyst-facing summaries and investigation suggestions'],
];

export default function AiPlaceholder() {
  return <div className="live-ai-placeholder">
    <header className="live-page-header">
      <div><p className="live-eyebrow">MODEL INSIGHTS</p><h1>AI &amp; Anomalies</h1>
        <p>Coming in Phase 2</p></div>
      <span className="live-nav-badge phase">Phase 2</span>
    </header>
    <section className="live-panel" aria-labelledby="phase-two-title">
      <header className="live-panel-heading"><div><p>PLANNED CAPABILITIES</p><h2 id="phase-two-title">Model-backed detection</h2></div></header>
      <p className="live-phase-note">This view is a placeholder until model data is available. No sample scores, anomalies, or AI-generated recommendations are shown.</p>
      <ul className="live-phase-panels">{PANELS.map(([title, description]) =>
        <li key={title}><b>{title}</b><span>{description}</span></li>)}</ul>
    </section>
  </div>;
}
