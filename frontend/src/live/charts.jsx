function chartPoints(values, width, height, padding = 2) {
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  return values.map((value, index) => ({
    x: padding + index * step,
    y: height - padding - (value / max) * (height - padding * 2),
  }));
}

export function Sparkline({ values, label }) {
  if (!values?.length) return <span className="live-spark-empty">No history yet</span>;
  const points = chartPoints(values, 96, 24, 2);
  const path = points.map((point, index) => `${index ? 'L' : 'M'}${point.x},${point.y}`).join(' ');
  return <svg className="live-sparkline" viewBox="0 0 100 26" role="img" aria-label={label}>
    <path d={path} />
  </svg>;
}

export function EventRateChart({ points }) {
  if (!points?.length) {
    return <div className="live-chart-empty">Waiting for logs - run the simulator or point a source at a file.</div>;
  }
  const values = points.map(point => point.lines);
  const coords = chartPoints(values, 780, 160, 4);
  const areaPath = `M${coords[0].x},156 ${coords.map(point => `L${point.x},${point.y}`).join(' ')} L${coords.at(-1).x},156 Z`;
  const linePath = coords.map((point, index) => `${index ? 'L' : 'M'}${point.x},${point.y}`).join(' ');
  const detections = points
    .map((point, index) => ({ ...point, index }))
    .filter(point => point.alerts > 0)
    .slice(-4);
  const alertCoords = chartPoints(values, 780, 160, 4);

  return <div className="live-rate-chart">
    <svg viewBox="0 0 800 190" role="img" aria-label="Lines processed per minute over the last 60 minutes">
      {[38, 78, 118, 158].map(y => <line key={y} x1="0" x2="790" y1={y} y2={y} className="live-chart-grid" />)}
      <path d={areaPath} className="live-chart-area" />
      <path d={linePath} className="live-chart-line" />
      {detections.map((point, index) => {
        const coordinate = alertCoords[point.index];
        const marker = index + 1;
        return <g key={point.minute}>
          <circle cx={coordinate.x} cy={coordinate.y} r="9" className="live-chart-marker" />
          <text x={coordinate.x} y={coordinate.y + 3} textAnchor="middle">{marker}</text>
        </g>;
      })}
    </svg>
    <div className="live-chart-axis"><span>60 minutes ago</span><span>Now</span></div>
    <div className="live-chart-legend"><span><i className="line" />Log lines / min</span><span><i className="marker" />Latest detections</span></div>
  </div>;
}
