// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { EventRateChart, Sparkline } from './charts.jsx';
import Overview from './Overview.jsx';
import LiveFeed from './LiveFeed.jsx';

const points = [
  { minute: '2026-01-02 12:00', lines: 5, alerts: 0 },
  { minute: '2026-01-02 12:01', lines: 12, alerts: 2 },
];

afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it('shows minute details on focus, keyboard, and pointer and opens the selected minute', async () => {
  const onSelectMinute = vi.fn();
  render(<EventRateChart points={points} items={[{ alert: { event_timestamp: '2026-01-02 12:01:04', alert_type: 'brute_force' } }]} onSelectMinute={onSelectMinute} />);
  const chart = screen.getByRole('slider', { name: /lines processed/i });
  fireEvent.focus(chart);
  expect(screen.getByRole('tooltip').textContent).toContain('5 lines');
  fireEvent.keyDown(chart, { key: 'ArrowRight' });
  expect(screen.getByRole('tooltip').textContent).toContain('12 lines');
  expect(screen.getByRole('tooltip').textContent).toContain('brute force');
  fireEvent.keyDown(chart, { key: 'ArrowLeft' });
  expect(screen.getByRole('tooltip').textContent).toContain('5 lines');
  fireEvent.keyDown(chart, { key: 'ArrowRight' });
  fireEvent.keyDown(chart, { key: 'Enter' });
  expect(onSelectMinute).toHaveBeenCalledWith(points[1].minute);
  vi.spyOn(chart, 'getBoundingClientRect').mockReturnValue({ left: 0, width: 800 });
  fireEvent.pointerMove(chart, { clientX: 0 });
  await waitFor(() => expect(screen.getByRole('tooltip').textContent).toContain('5 lines'));
  fireEvent.click(chart, { clientX: 800 });
  expect(onSelectMinute).toHaveBeenLastCalledWith(points[1].minute);
});

it('exposes sparkline values and minutes to keyboard users', () => {
  const onSelectMinute = vi.fn();
  render(<Sparkline values={[5, 12]} minutes={points.map(point => point.minute)} label="Trend" onSelectMinute={onSelectMinute} />);
  const chart = screen.getByRole('slider', { name: 'Trend' });
  fireEvent.focus(chart);
  expect(screen.getByRole('tooltip').textContent).toContain('5');
  fireEvent.keyDown(chart, { key: 'End' });
  expect(screen.getByRole('tooltip').textContent).toContain('12:01');
  fireEvent.keyDown(chart, { key: 'Enter' });
  expect(onSelectMinute).toHaveBeenCalledWith(points[1].minute);
});

function overviewProps(series, items = []) {
  return {
    status: { files: [], running: false }, items, incidents: [], series,
    entities: { ips: [] }, entityMinutes: 5, observations: [],
    onEntityMinutes: vi.fn(), onOpenIncident: vi.fn(), onNavigateFeed: vi.fn(),
    onPause: vi.fn(), onToggle: vi.fn(), onRetry: vi.fn(),
  };
}

it('opens the existing dialog filtered by minute without fetching', () => {
  const items = [
    { id: 1, alert: { id: 1, alert_type: 'brute_force', severity: 'HIGH', event_timestamp: '2026-01-02 12:00:10', source_ip: '192.0.2.1', evidence: [] } },
    { id: 2, alert: { id: 2, alert_type: 'xss_attempt', severity: 'MEDIUM', event_timestamp: '2026-01-02 12:01:10', source_ip: '192.0.2.2', evidence: [] } },
  ];
  render(<Overview {...overviewProps({ points }, items)} />);
  const chart = screen.getByRole('slider', { name: /lines processed/i });
  fireEvent.focus(chart);
  fireEvent.keyDown(chart, { key: 'End' });
  fireEvent.keyDown(chart, { key: 'Enter' });
  const dialog = screen.getByRole('dialog');
  expect(within(dialog).getByText(/Minute: 2026-01-02 12:01/)).toBeTruthy();
  expect(within(dialog).getByText('xss attempt')).toBeTruthy();
  expect(within(dialog).queryByText('brute force')).toBeNull();
});

it('does not re-render Overview while moving over 60 points with 200 feed rows', async () => {
  const sixty = Array.from({ length: 60 }, (_, index) => ({ minute: `2026-01-02 12:${String(index).padStart(2, '0')}`, lines: index, alerts: 1 }));
  const items = Array.from({ length: 200 }, (_, index) => ({ id: index + 1, alert: {
    id: index + 1, alert_type: 'brute_force', severity: 'HIGH', source_ip: '192.0.2.1',
    event_timestamp: '2026-01-02 12:01:00', evidence: [],
  } }));
  let overviewReads = 0;
  const series = { get points() { overviewReads += 1; return sixty; }, anchor: '2026-01-02 12:59:00' };
  render(<><Overview {...overviewProps(series, items)} /><LiveFeed items={items} newIds={[]} onOpenIncident={vi.fn()} onTogglePause={vi.fn()} /></>);
  expect(screen.getAllByRole('article').length).toBeGreaterThanOrEqual(200);
  const chart = screen.getByRole('slider', { name: /lines processed/i });
  vi.spyOn(chart, 'getBoundingClientRect').mockReturnValue({ left: 0, width: 800 });
  const before = overviewReads;
  fireEvent.pointerMove(chart, { clientX: 400 });
  await waitFor(() => expect(screen.getByRole('tooltip')).toBeTruthy());
  expect(overviewReads).toBe(before);
});

it('updates numbers immediately when reduced motion is requested', () => {
  vi.stubGlobal('matchMedia', vi.fn(() => ({ matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })));
  const props = overviewProps({ points: [points[0]] });
  const { rerender } = render(<Overview {...props} />);
  rerender(<Overview {...props} series={{ points: [points[1]] }} />);
  const tile = screen.getByRole('button', { name: 'Open alerts' }).closest('.live-metric');
  expect(within(tile).getByText('2')).toBeTruthy();
  expect(tile.className).not.toContain('live-metric-rising');
});