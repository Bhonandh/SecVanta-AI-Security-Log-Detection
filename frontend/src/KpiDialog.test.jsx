// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from './App.jsx';
import KpiDialog from './KpiDialog.jsx';
import { logSources } from './logSources.js';

const records = {
  events: { id: 1, timestamp: '2026-01-01', event_type: 'ssh_login', status: 'failed', source_ip: '192.0.2.1', username: 'alice', raw_log: 'Failed alice' },
  findings: { id: 2, timestamp: '2026-01-01', alert_type: 'brute_force', severity: 'HIGH', source_ip: '192.0.2.1', affected_users: ['alice'], affected_hosts: ['endpoint-1'], affected_domains: ['host.example.test'], affected_paths: [], evidence: [{ raw_log: 'Failed alice' }], incident_id: 'INC-1' },
  critical: { id: 3, timestamp: '2026-01-01', alert_type: 'exfiltration', severity: 'CRITICAL', source_ip: '192.0.2.2', affected_users: [], affected_paths: ['/secret'], evidence: [{ raw_log: 'GET /secret' }], incident_id: 'INC-2' },
  incidents: { id: 'INC-1', title: 'Brute force', status: 'Investigating', severity: 'HIGH', last_seen: '2026-01-01', entities: { ips: ['192.0.2.1'], users: ['alice'], paths: [], hosts: [] } },
};

function installFetch() {
  const fetchMock = vi.fn(async url => {
    const parsed = new URL(url, 'http://localhost');
    let data;
    if (parsed.pathname === '/api/stats') data = { total_logs: 1, total_alerts: 1, critical_alerts: 1, open_incidents: 1 };
    else if (parsed.pathname === '/api/dashboard/event-counts') data = { ssh_login: 1, dns: 502 };
    else if (parsed.pathname === '/api/dashboard/records') {
      const kind = parsed.searchParams.get('kind');
      data = { total: 1, items: [records[kind]], limit: 25, offset: 0 };
    } else if (parsed.pathname === '/api/incidents/INC-1') data = { alerts: [{ evidence: [{ raw_log: 'Failed alice' }] }] };
    else data = [];
    return { ok: true, json: async () => data };
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

async function login() {
  const user = userEvent.setup();
  render(<App />);
  await user.type(screen.getByLabelText('Username'), 'analyst');
  await user.type(screen.getByLabelText('Password'), 'password');
  await user.click(screen.getByRole('button', { name: 'Connect securely' }));
  await screen.findByRole('button', { name: /Total events: 1/ });
  return user;
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe('dashboard KPI dialogs', () => {
  it('shows every persisted source in selector order and opens its filtered dialog', async () => {
    const fetchMock = installFetch();
    const user = await login();
    const telemetry = screen.getByRole('heading', { name: 'Events by source type' }).closest('.panel');
    const items = within(telemetry).getAllByRole('button');
    expect(items.map(item => item.querySelector('span').textContent)).toEqual(logSources.map(item => item.label));
    expect(items[0].textContent).toContain('1');
    expect(items[3].textContent).toContain('502');
    expect(items[4].textContent).toContain('0');
    for (const [index, source] of logSources.entries()) {
      await user.click(items[index]);
      const dialog = screen.getByRole('dialog', { name: source.label });
      await within(dialog).findByText('1 matching records');
      expect(fetchMock.mock.calls.some(([url]) => url.includes(`source=${source.eventType}`))).toBe(true);
      expect(within(dialog).queryByLabelText('Filter event source')).toBeNull();
      await user.click(within(dialog).getByRole('button', { name: 'Close dialog' }));
    }
  });

  it('places the analysis workspace beside telemetry instead of the ingestion panels', async () => {
    installFetch();
    await login();
    const telemetry = screen.getByRole('heading', { name: 'Events by source type' }).closest('.panel');
    const workspace = screen.getByRole('heading', { name: 'Log Analysis Results' }).closest('#analysis-workspace');
    expect(telemetry.parentElement.className).toBe('grid-two');
    expect([...telemetry.parentElement.children]).toEqual([workspace, telemetry]);
    expect(screen.queryByText('Import security logs')).toBeNull();
    expect(screen.getAllByRole('heading', { name: 'Log Analysis Results' })).toHaveLength(1);
    expect(within(workspace).getByRole('button', { name: 'New Analysis' })).toBeTruthy();
    expect(within(workspace).getByRole('heading', { name: 'Analysis History' })).toBeTruthy();
    expect(within(workspace).getByLabelText('Log source')).toBeTruthy();
    expect(within(workspace).getByLabelText('Paste log records')).toBeTruthy();
    expect(within(workspace).getByLabelText('Or upload a file')).toBeTruthy();
    expect(within(workspace).getByRole('button', { name: 'Analyze' })).toBeTruthy();
  });

  it.each([
    ['Total events', 'events', 'ssh login'],
    ['Active findings', 'findings', 'brute force'],
    ['Critical findings', 'critical', 'exfiltration'],
    ['Open incidents', 'incidents', 'Brute force'],
  ])('opens %s in place with real details', async (title, kind, name) => {
    const fetchMock = installFetch();
    const user = await login();
    await user.click(screen.getByRole('button', { name: new RegExp(`${title}: 1`) }));
    const dialog = screen.getByRole('dialog', { name: title });
    expect(screen.getByRole('button', { name: /Total events: 1/ })).toBeTruthy();
    await user.click(await within(dialog).findByText(name));
    expect(within(dialog).getAllByText(/192\.0\.2\./).length).toBeGreaterThan(0);
    expect((await within(dialog).findAllByText(kind === 'critical' ? 'GET /secret' : 'Failed alice')).length).toBeGreaterThan(0);
    if (kind === 'findings') {
      expect(within(dialog).getAllByText(/endpoint-1/).length).toBeGreaterThan(0);
      expect(within(dialog).getByText('host.example.test')).toBeTruthy();
    }
    expect(fetchMock.mock.calls.some(([url]) => url.includes(`kind=${kind}`))).toBe(true);
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('searches and filters, and closes from the backdrop', async () => {
    const fetchMock = installFetch();
    const user = await login();
    await user.click(screen.getByRole('button', { name: /Total events: 1/ }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText('Search records'), 'alice');
    await user.selectOptions(within(dialog).getByLabelText('Filter event source'), 'ssh_login');
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => url.includes('search=alice') && url.includes('source=ssh_login'))).toBe(true));
    await user.pointer({ target: dialog.parentElement, keys: '[MouseLeft]' });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('paginates records and closes with the close button', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const apiFetch = vi.fn(async path => {
      const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
      return { json: async () => ({ total: 26, items: [{ ...records.events, id: offset + 1 }], offset, limit: 25 }) };
    });
    render(<KpiDialog kind="events" apiFetch={apiFetch} onClose={onClose} />);
    await screen.findByText('26 matching records');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(apiFetch.mock.calls.some(([path]) => path.includes('offset=25'))).toBe(true));
    expect(await screen.findByText('Page 2')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Close dialog' }));
    expect(onClose).toHaveBeenCalledOnce();
  });

  it('reports loading, empty and error states', async () => {
    let resolve;
    const apiFetch = vi.fn(() => new Promise(done => { resolve = done; }));
    const { rerender } = render(<KpiDialog kind="events" apiFetch={apiFetch} onClose={() => {}} />);
    expect(screen.getByText('Loading records…')).toBeTruthy();
    resolve({ json: async () => ({ total: 0, items: [] }) });
    expect(await screen.findByText('No records match these filters.')).toBeTruthy();
    rerender(<KpiDialog kind="events" apiFetch={() => Promise.reject(new Error('Offline'))} onClose={() => {}} />);
    expect((await screen.findByRole('alert')).textContent).toContain('Offline');
  });
});
