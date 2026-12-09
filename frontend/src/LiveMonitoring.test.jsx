// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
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
  expect(screen.getByText('Loading live monitoring…')).toBeTruthy();
  resolveStatus({ json: async () => status });
  expect(await screen.findByText('No live findings or incidents yet.')).toBeTruthy();
  expect(screen.getByText('No files configured. Configure files through the live API.')).toBeTruthy();
  unmount();
  render(<LiveMonitoring apiFetch={() => Promise.reject(new Error('Offline'))} openIncident={vi.fn()} />);
  expect((await screen.findByRole('alert')).textContent).toContain('Offline');
});

it('polls new findings and incidents without interaction', async () => {
  vi.useFakeTimers();
  let calls = 0;
  const alert = { id: 1, incident_id: 'INC-1', alert_type: 'brute_force', severity: 'HIGH',
    source_ip: '192.0.2.1', timestamp: '2024-01-01', mitre_id: 'T1110', description: 'SSH failures',
    evidence: [{ file_path: 'auth.log.1', file_line_number: 3, raw_log: 'failed login' }] };
  const incident = { id: 'INC-1', title: 'Brute force activity', severity: 'HIGH', risk_score: 60,
    status: 'New', updated_at: '2024-01-01', entities: { ips: ['192.0.2.1'] }, mitre: [['T1110', 'Brute Force', 'Credential Access']] };
  const apiFetch = vi.fn(async path => {
    if (path === '/live/status') return { json: async () => ({ ...status, running: true }) };
    calls += 1;
    return { json: async () => calls === 1 ? { items: [], next_id: 0 } : { items: [{ id: 1, alert, incident }], next_id: 1 } };
  });
  const openIncident = vi.fn();
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={openIncident} />);
  await act(async () => {});
  expect(screen.getByText('No live findings or incidents yet.')).toBeTruthy();
  await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  const feed = screen.getByRole('region', { name: 'Live feed' });
  expect(within(feed).getByText('brute force')).toBeTruthy();
  expect(within(feed).getByText('Brute force activity')).toBeTruthy();
  expect(within(feed).getByText('MITRE: T1110')).toBeTruthy();
  expect(within(feed).getByText('File auth.log.1 · Line 3')).toBeTruthy();
  expect(within(feed).getAllByText('HIGH')).toHaveLength(2);
  expect(apiFetch).toHaveBeenCalledWith('/live/feed?since=0');
});

it('shows one entry per ingestion event and the rotation counters', async () => {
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
      : { items: [], next_id: 0 },
  }));
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  const strip = await screen.findByRole('region', { name: 'Ingestion events' });
  expect(within(strip).getAllByRole('listitem')).toHaveLength(3);
  expect(within(strip).getByText(/2 lines drained/)).toBeTruthy();
  expect(within(strip).getByText('Truncation detected')).toBeTruthy();
  expect(within(strip).getByText('Possible gap')).toBeTruthy();
  expect(screen.getByText('Rotations detected').nextSibling.textContent).toBe('1');
  expect(screen.getByText('Truncations detected').nextSibling.textContent).toBe('1');
});

it('starts and stops monitoring', async () => {
  const user = userEvent.setup();
  const apiFetch = vi.fn(async (path, options = {}) => ({
    json: async () => path === '/live/feed?since=0' ? { items: [], next_id: 0 }
      : { ...status, running: options.method === 'POST' && path === '/live/start' },
  }));
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: 'Start monitoring' }));
  expect(await screen.findByRole('button', { name: 'Stop monitoring' })).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Stop monitoring' }));
  await waitFor(() => expect(apiFetch).toHaveBeenCalledWith('/live/stop', { method: 'POST' }));
});
