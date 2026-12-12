import { useEffect, useRef, useState } from 'react';
import { alertLabel } from '../alertLabels.js';

function chartPoints(values, width, height, padding = 2) {
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  return values.map((value, index) => ({
    x: padding + index * step,
    y: height - padding - (value / max) * (height - padding * 2),
  }));
}

function useChartInteraction(length, onSelect) {
  const [active, setActive] = useState(null);
  const frame = useRef(null);
  const pending = useRef(null);
  const focused = useRef(false);
  const touch = useRef(null);
  useEffect(() => () => cancelAnimationFrame(frame.current), []);
  const indexAt = (element, clientX) => {
    const rect = element.getBoundingClientRect();
    return Math.max(0, Math.min(length - 1, Math.round(((clientX - rect.left) / (rect.width || 1)) * (length - 1))));
  };
  return {
    active: active === null ? null : Math.min(active, length - 1),
    handlers: {
      onFocus: () => { focused.current = true; setActive(previous => previous ?? 0); },
      onBlur: () => { focused.current = false; setActive(null); },
      onPointerLeave: () => {
        if (frame.current !== null) cancelAnimationFrame(frame.current);
        frame.current = null;
        if (!focused.current && !touch.current) setActive(null);
      },
      onPointerDown: event => {
        if (event.pointerType === 'touch') {
          const index = indexAt(event.currentTarget, event.clientX);
          touch.current = { index, open: touch.current?.index === index };
          setActive(index);
        }
      },
      onPointerMove: event => {
        pending.current = { element: event.currentTarget, clientX: event.clientX };
        if (frame.current !== null) return;
        frame.current = requestAnimationFrame(() => {
          frame.current = null;
          setActive(indexAt(pending.current.element, pending.current.clientX));
        });
      },
      onClick: event => {
        if (touch.current) {
          if (touch.current.open) { onSelect?.(touch.current.index); touch.current = null; }
          return;
        }
        if (frame.current !== null) cancelAnimationFrame(frame.current);
        frame.current = null;
        const index = indexAt(event.currentTarget, event.clientX);
        setActive(index);
        onSelect?.(index);
      },
      onKeyDown: event => {
        let next = active ?? 0;
        if (event.key === 'ArrowRight' || event.key === 'ArrowUp') next = Math.min(length - 1, next + 1);
        else if (event.key === 'ArrowLeft' || event.key === 'ArrowDown') next = Math.max(0, next - 1);
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = length - 1;
        else if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect?.(next); return; }
        else return;
        event.preventDefault();
        setActive(next);
      },
    },
  };
}

export function Sparkline({ values = [], minutes = [], label, onSelectMinute }) {
  const { active, handlers } = useChartInteraction(values.length, index => {
    if (minutes[index]) onSelectMinute?.(minutes[index]);
  });
  if (!values.length) return <span className="live-spark-empty">No history yet</span>;
  const points = chartPoints(values, 96, 24, 2);
  const path = points.map((point, index) => `${index ? 'L' : 'M'}${point.x},${point.y}`).join(' ');
  const text = active === null ? '' : `${minutes[active] || 'Time unavailable'}: ${values[active]}`;
  return <div className="live-interactive-spark">
    <svg className="live-sparkline" viewBox="0 0 100 26" role="slider" tabIndex="0" aria-label={label}
      aria-valuemin="0" aria-valuemax={values.length - 1} aria-valuenow={active ?? 0} aria-valuetext={text || undefined} {...handlers}>
      <path d={path} pathLength="1" />
      {active !== null && <circle cx={points[active].x} cy={points[active].y} r="2" className="live-chart-dot" />}
    </svg>
    {active !== null && <div className="live-chart-tooltip" role="tooltip">{text}</div>}
    <span className="live-visually-hidden" aria-live="polite">{text}</span>
  </div>;
}

export function EventRateChart({ points = [], items = [], onSelectMinute }) {
  const { active, handlers } = useChartInteraction(points.length, index => onSelectMinute?.(points[index]?.minute));
  if (!points.length) return <div className="live-chart-empty">Waiting for logs - run the simulator or point a source at a file.</div>;
  const values = points.map(point => point.lines);
  const coords = chartPoints(values, 780, 160, 4);
  const areaPath = `M${coords[0].x},156 ${coords.map(point => `L${point.x},${point.y}`).join(' ')} L${coords.at(-1).x},156 Z`;
  const linePath = coords.map((point, index) => `${index ? 'L' : 'M'}${point.x},${point.y}`).join(' ');
  const detections = points.map((point, index) => ({ ...point, index })).filter(point => point.alerts > 0).slice(-4);
  const point = active === null ? null : points[active];
  const newest = point && items.map(item => item.alert).filter(alert =>
    (alert.event_timestamp || alert.timestamp || '').replace('T', ' ').slice(0, 16) === point.minute.replace('T', ' ').slice(0, 16)
  ).sort((first, second) => (second.event_timestamp || second.timestamp || '').localeCompare(first.event_timestamp || first.timestamp || ''))[0];
  const text = point ? `${point.minute}: ${point.lines} lines, ${point.alerts} alerts${point.alerts ? `; newest in recent feed: ${newest ? alertLabel(newest.alert_type) : 'unavailable'}` : ''}` : '';

  return <div className="live-rate-chart">
    <div className="live-chart-interactive">
      <svg viewBox="0 0 800 190" role="slider" tabIndex="0" aria-label="Lines processed per minute over the last 60 minutes"
        aria-valuemin="0" aria-valuemax={points.length - 1} aria-valuenow={active ?? 0} aria-valuetext={text || undefined} {...handlers}>
        {[38, 78, 118, 158].map(y => <line key={y} x1="0" x2="790" y1={y} y2={y} className="live-chart-grid" />)}
        <path d={areaPath} className="live-chart-area" />
        <path d={linePath} className="live-chart-line" />
        {detections.map((detection, index) => <g key={detection.minute}>
          <circle cx={coords[detection.index].x} cy={coords[detection.index].y} r="9" className="live-chart-marker" />
          <text x={coords[detection.index].x} y={coords[detection.index].y + 3} textAnchor="middle">{index + 1}</text>
        </g>)}
        {point && <><line x1={coords[active].x} x2={coords[active].x} y1="4" y2="160" className="live-chart-crosshair" />
          <circle cx={coords[active].x} cy={coords[active].y} r="5" className="live-chart-dot" /></>}
      </svg>
      {point && <div className="live-chart-tooltip" role="tooltip">{text}</div>}
      <span className="live-visually-hidden" aria-live="polite">{text}</span>
    </div>
    <div className="live-chart-axis"><span>60 minutes ago</span><span>Now</span></div>
    <div className="live-chart-legend"><span><i className="line" />Log lines / min</span><span><i className="marker" />Latest detections</span></div>
  </div>;
}
