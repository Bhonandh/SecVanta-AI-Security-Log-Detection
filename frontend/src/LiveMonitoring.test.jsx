// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import App from './App.jsx';
import LiveMonitoring from './LiveMonitoring.jsx';

const status = {
  running: false, files: [], lines_processed: 0, lines_per_second: 0,
  last_event_time: null, parse_errors: 0, alerts_created: 0, lag_bytes: 0, last_error: null,
};

function installFetch() {
  vi.stubGlobal('fetch', vi.fn(async url => {
    const path = new URL(url, 'http://localhost').pathname;
    let data = [];
    if (path === '/api/stats') data = { total_logs: 0, total_alerts: 0, critical_alerts: 0, open_incidents: 0 };
    if (path === '/api/dashboard/event-counts') data = {};
    if (path === '/api/live/status') data = status;
    if (path === '/api/live/feed') data = { items: [], next_id: 0 };
    return { ok: true, json: async () => data };
  }));
}

async function login() {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText('Username'), 'analyst');
  await user.type(screen.getByLabelText('Password'), 'password');
  await user.click(screen.getByRole('button', { name: 'Connect securely' }));
  await screen.findByRole('group', { name: 'Monitoring mode' });
  return user;
}

afterEach(() => {
  cleanup();
  localStorage.clear();
  window.history.replaceState(null, '', '/');
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it('switches modes, preserves the manual draft, and restores the selected mode', async () => {
  installFetch();
  render(<App />);
  const user = await login();
  expect(screen.getByRole('button', { name: 'Manual Analysis' }).getAttribute('aria-pressed')).toBe('true');
  await user.type(screen.getByLabelText('Paste log records'), 'draft');
  await user.click(screen.getByRole('button', { name: 'Live Monitoring' }));
  expect(await screen.findByRole('heading', { name: 'Live status' })).toBeTruthy();
  expect(localStorage.getItem('secvanta-mode')).toBe('live');
  await user.click(screen.getByRole('button', { name: 'Manual Analysis' }));
  expect(screen.getByLabelText('Paste log records').value).toBe('draft');
  await user.click(screen.getByRole('button', { name: 'Live Monitoring' }));
  cleanup();
  render(<App />);
  await login();
  expect(screen.getByRole('button', { name: 'Live Monitoring' }).getAttribute('aria-pressed')).toBe('true');
});

it('falls back to manual mode when localStorage is unavailable', async () => {
  installFetch();
  vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('denied'); });
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('denied'); });
  render(<App />);
  await login();
  expect(screen.getByRole('button', { name: 'Manual Analysis' }).getAttribute('aria-pressed')).toBe('true');
});

it('shows loading, empty and error states', async () => {
  let resolveStatus;
  const apiFetch = vi.fn(path => path === '/live/status'
    ? new Promise(resolve => { resolveStatus = resolve; })
    : Promise.resolve({ json: async () => ({ items: [], next_id: 0 }) }));
  const { unmount } = render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  expect(screen.getByLabelText('Loading live data')).toBeTruthy();
  resolveStatus({ json: async () => status });
  expect(await screen.findByRole('heading', { name: 'Live status' })).toBeTruthy();
  expect((await screen.findAllByText('Waiting for logs - run the simulator or point a source at a file.')).length).toBeGreaterThan(0);
  unmount();
  render(<LiveMonitoring apiFetch={() => Promise.reject(new Error('Offline'))} openIncident={vi.fn()} />);
  expect((await screen.findByRole('alert')).textContent).toContain('Offline');
});

it('backs off after poll errors and resets the delay after success', async () => {
  vi.useFakeTimers();
  let statusCalls = 0;
  const apiFetch = vi.fn(async path => {
    if (path === '/live/status') {
      statusCalls += 1;
      if (statusCalls <= 3) throw new Error('Offline');
      return { json: async () => status };
    }
    if (path.startsWith('/live/feed')) return { json: async () => ({ items: [], next_id: 0 }) };
    if (path === '/live/series?minutes=60') return { json: async () => ({ anchor: null, points: [] }) };
    if (path.startsWith('/live/entities')) return { json: async () => ({ minutes: 5, ips: [], users: [], paths: [] }) };
    if (path.startsWith('/incidents')) return { json: async () => [] };
    if (path.startsWith('/live/anomalies')) return { json: async () => ({ items: [], next_id: 0 }) };
    return { json: async () => ({}) };
  });
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  await act(async () => {});
  expect(statusCalls).toBe(1);
  expect(screen.getByRole('alert').textContent).toContain('Offline');

  await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  expect(statusCalls).toBe(2);
  await act(async () => { await vi.advanceTimersByTimeAsync(3999); });
  expect(statusCalls).toBe(2);
  expect(screen.getByRole('alert').textContent).toContain('Offline');
  await act(async () => { await vi.advanceTimersByTimeAsync(1); });
  expect(statusCalls).toBe(3);
  await act(async () => { await vi.advanceTimersByTimeAsync(7999); });
  expect(statusCalls).toBe(3);
  await act(async () => { await vi.advanceTimersByTimeAsync(1); });
  expect(statusCalls).toBe(4);
  expect(screen.queryByRole('alert')).toBeNull();
  await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  expect(statusCalls).toBe(5);
});

it('polls live metrics and detections without interaction', async () => {
  vi.useFakeTimers();
  let feedCalls = 0;
  const alert = { id: 1, incident_id: 'INC-1', alert_type: 'brute_force', severity: 'HIGH',
    source_ip: '192.0.2.1', timestamp: '2024-01-01', mitre_id: 'T1110', description: 'SSH failures',
    evidence: [{ file_path: 'auth.log.1', file_line_number: 3, raw_log: 'failed login' }] };
  const incident = { id: 'INC-1', title: 'Brute force activity', severity: 'HIGH', risk_score: 60,
    status: 'New', created_at: '2024-01-01', updated_at: '2024-01-01',
    entities: { ips: ['192.0.2.1'] }, mitre: [['T1110', 'Brute Force', 'Credential Access']] };
  const apiFetch = vi.fn(async path => {
    if (path === '/live/status') return { json: async () => ({ ...status, running: true }) };
    if (path.startsWith('/live/feed')) {
      feedCalls += 1;
      return { json: async () => feedCalls === 1
        ? { items: [], next_id: 0 }
        : { items: [{ id: 1, alert, incident }], next_id: 1 } };
    }
    if (path === '/live/series?minutes=60') return { json: async () => ({
      anchor: '2024-01-01 00:01:00',
      points: Array.from({ length: 60 }, (_, index) => ({
        minute: `2024-01-01 00:${String(index + 1).padStart(2, '0')}:00`, lines: index, alerts: index === 59 ? 1 : 0,
      })),
    }) };
    if (path.startsWith('/incidents')) return { json: async () => [incident] };
    return { json: async () => ({ minutes: 5, ips: [], users: [], paths: [] }) };
  });
  const openIncident = vi.fn();
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={openIncident} />);
  await act(async () => {});
  await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  expect(screen.getByText('brute force')).toBeTruthy();
  expect(screen.getByText('SSH failures')).toBeTruthy();
  expect(screen.getByText('192.0.2.1')).toBeTruthy();
  expect(screen.getByText('1 rule alerts · 60 min')).toBeTruthy();
  expect(screen.getByText('Open incidents')).toBeTruthy();
  expect(apiFetch).toHaveBeenCalledWith('/live/feed?since=0');
});

it('shows a possible ingestion gap in the Live status card', async () => {
  const events = [
    { id: 1, kind: 'rotation', path: 'auth.log', lines_drained: 2, possible_gap: false,
      detail: 'Rotated file drained', created_at: '2026-01-01' },
    { id: 2, kind: 'truncation', path: 'auth.log', lines_drained: 0, possible_gap: true,
      detail: 'File was truncated or rewritten', created_at: '2026-01-02' },
    { id: 3, kind: 'possible_gap', path: 'auth.log', lines_drained: 0, possible_gap: true,
      detail: 'Rotated file missing after restart', created_at: '2026-01-03' },
  ];
  const apiFetch = vi.fn(async path => ({
    json: async () => path === '/live/status'
      ? { ...status, rotations_detected: 1, truncations_detected: 1, possible_gap: true, ingestion_events: events }
      : path === '/live/series?minutes=60' ? { anchor: null, points: [] }
        : path.startsWith('/incidents') ? [] : { items: [], next_id: 0 },
  }));
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  expect(await screen.findByText('Possible ingestion gap')).toBeTruthy();
});

it('surfaces and retries incident-open errors in the Live workspace', async () => {
  const user = userEvent.setup();
  const onRetryExternalError = vi.fn();
  const apiFetch = vi.fn(async path => ({
    json: async () => path === '/live/status' ? status
      : path.startsWith('/live/feed') ? { items: [], next_id: 0 }
        : path === '/live/series?minutes=60' ? { anchor: null, points: [] }
          : path.startsWith('/incidents') ? [] : { minutes: 5, ips: [], users: [], paths: [] },
  }));
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} externalError="Incident unavailable"
    onRetryExternalError={onRetryExternalError} />);
  await user.click(await screen.findByRole('link', { name: 'Live Feed' }));
  expect(screen.getByRole('alert').textContent).toContain('Incident unavailable');
  await user.click(screen.getByRole('button', { name: 'Retry' }));
  expect(onRetryExternalError).toHaveBeenCalledOnce();
});

it('starts and stops monitoring', async () => {
  const user = userEvent.setup();
  let running = false;
  const apiFetch = vi.fn(async (path, options = {}) => ({
    json: async () => {
      if (path === '/live/status') return { ...status, running };
      if (path.startsWith('/live/feed')) return { items: [], next_id: 0 };
      if (path === '/live/series?minutes=60') return { anchor: null, points: [] };
      if (path.startsWith('/incidents')) return [];
      if (options.method === 'POST' && path === '/live/start') running = true;
      if (options.method === 'POST' && path === '/live/stop') running = false;
      return { ...status, running };
    },
  }));
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Start', exact: true }));
  expect(await screen.findByRole('button', { name: 'Stop', exact: true })).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Stop', exact: true }));
  await waitFor(() => expect(apiFetch).toHaveBeenCalledWith('/live/stop', { method: 'POST' }));
});
