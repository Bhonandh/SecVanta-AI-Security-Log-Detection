// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import AiPlaceholder from './AiPlaceholder.jsx';
import LiveSettings from './LiveSettings.jsx';
import LiveIncidents from './Incidents.jsx';
import Sources from './Sources.jsx';
import TopEntities from './TopEntities.jsx';

afterEach(cleanup);

it('opens IP intel on demand and shows provider configuration honestly', async () => {
  const apiFetch = vi.fn(async () => ({
    json: async () => ({
      source: 'unavailable',
      malicious: null,
      provenance: { providers: {
        virustotal: { status: 'not_configured' },
        abuseipdb: { status: 'not_configured' },
      } },
    }),
  }));
  const onMinutes = vi.fn();
  const user = userEvent.setup();
  render(<TopEntities entities={{
    anchor: '2026-01-02 12:00:00',
    ips: [{ value: '8.8.8.8', count: 4 }],
    users: [{ value: 'alice', count: 3 }],
    paths: [{ value: '/login', count: 2 }],
  }} minutes={5} onMinutes={onMinutes} apiFetch={apiFetch} loading={false} />);

  expect(apiFetch).not.toHaveBeenCalled();
  await user.click(screen.getByRole('button', { name: /8\.8\.8\.8/ }));
  expect(screen.getByRole('dialog', { name: 'IP reputation' })).toBeTruthy();
  expect(document.activeElement.getAttribute('aria-label')).toBe('Close IP intelligence');
  expect(apiFetch).not.toHaveBeenCalled();
  await user.click(screen.getByRole('button', { name: 'Look up threat intelligence' }));
  expect(await screen.findByText('Not configured')).toBeTruthy();
  expect(apiFetch).toHaveBeenCalledWith('/intel/8.8.8.8');
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  await waitFor(() => expect(document.activeElement.textContent).toContain('8.8.8.8'));
  await user.click(screen.getByRole('button', { name: '15m' }));
  expect(onMinutes).toHaveBeenCalledWith(15);
});

it('shows per-file ingestion health and source events', () => {
  render(<Sources status={{
    running: true,
    files: [{
      path: 'auth.log', source: 'ssh', missing: false, offset: 1024, file_line_number: 8,
      lines_processed: 8, lag_bytes: 12, parse_errors: 1, rotations: 2,
      truncations: 1, possible_gap: true,
    }],
    ingestion_events: [{
      id: 1, path: 'auth.log', kind: 'truncation', detail: 'File was truncated',
      possible_gap: true, created_at: '2026-01-02 12:00:00',
    }],
  }} loading={false} />);

  expect(screen.getByText('auth.log')).toBeTruthy();
  expect(screen.getByText('1024 bytes')).toBeTruthy();
  expect(screen.getByText('File was truncated')).toBeTruthy();
  expect(screen.getByText('2')).toBeTruthy();
  expect(screen.getAllByText('1', { exact: true })).toHaveLength(2);
  expect(screen.getByText('Yes — review needed')).toBeTruthy();
});

it('shows the oversized-line quarantine count for a source', () => {
  render(<Sources status={{
    running: true,
    files: [{
      path: 'oversized.log', source: 'ssh', missing: false, offset: 262145,
      file_line_number: 0, lines_processed: 0, oversized_lines: 2,
    }],
  }} loading={false} />);

  expect(screen.getByText('Oversized lines quarantined')).toBeTruthy();
  expect(screen.getByText('2 quarantined')).toBeTruthy();
});

it('saves validated live-source inputs without exposing AI settings as editable', async () => {
  const onSave = vi.fn(async files => files);
  const user = userEvent.setup();
  render(<LiveSettings status={{ running: false, files: [] }} onSave={onSave} onToggle={vi.fn()}
    busy={false} saving={false} />);

  await user.click(screen.getByRole('button', { name: 'Add source' }));
  await user.type(screen.getByLabelText('Relative file path'), 'logs/auth.log');
  await user.selectOptions(screen.getByLabelText('Parser'), 'ssh');
  await user.click(screen.getByRole('button', { name: 'Save configuration' }));

  expect(onSave).toHaveBeenCalledWith([{ path: 'logs/auth.log', source: 'ssh' }]);
  expect(await screen.findByText('Configuration saved.')).toBeTruthy();
  expect(screen.getByText('Model and provider configuration unavailable.')).toBeTruthy();
  expect(screen.getByText('Read-only')).toBeTruthy();
});

it('shows unavailable and empty model states without fabricated outputs', () => {
  render(<AiPlaceholder />);
  expect(screen.getByText('Model status unavailable.')).toBeTruthy();
  expect(screen.getByText('Triage status unavailable.')).toBeTruthy();
  expect(screen.getByText('No ML anomalies recorded in this live session.')).toBeTruthy();
  expect(screen.queryByText(/anomaly score: \d+/i)).toBeNull();
});

it('exports the selected incident scope and status filter', async () => {
  const onExport = vi.fn();
  const user = userEvent.setup();
  render(<LiveIncidents liveIncidents={[]} allIncidents={[]} scope="all" onScopeChange={vi.fn()}
    onOpenIncident={vi.fn()} onExport={onExport} loading={false} />);

  await user.selectOptions(screen.getByLabelText('Filter incident status'), 'Resolved');
  await user.click(screen.getByRole('button', { name: 'CSV' }));
  expect(onExport).toHaveBeenCalledWith('csv', 'all', 'Resolved');
});
