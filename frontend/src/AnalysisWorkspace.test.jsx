// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import AnalysisWorkspace from './AnalysisWorkspace.jsx';
import { logSources } from './logSources.js';

afterEach(cleanup);

it('submits, reopens and deletes persisted analysis with exact evidence', async () => {
  const user = userEvent.setup();
  const finding = {
    id: 2, alert_type: 'edr_malware', severity: 'CRITICAL', confidence: 'MEDIUM',
    source_ip: '192.0.2.1', description: 'Reported malware', timestamp: '2024-01-01',
    affected_ips: ['192.0.2.1'], affected_users: ['alice'], affected_paths: [],
    mitre_id: 'T1204.002', remediation: ['Investigate'],
    incident_id: 'INC-1', incident_relation: 'new', incident_severity: 'HIGH',
    incident_status: 'Investigating',
    incident_snapshot: { id: 'INC-1', severity: 'CRITICAL', status: 'New', risk_score: 80, summary: 'Original summary', entities: { ips: ['192.0.2.1'] } },
    evidence: [{ event_id: 1, source_batch_id: 'previous-batch', raw_log: 'original log line', event_type: 'edr' }],
  };
  const batch = {
    id: 'batch-1', source: 'edr', name: 'Report', created_at: '2024-01-01',
    lines_read: 1, ingested: 1, duplicates: 0, ignored: 0, errors: [],
    alerts_created: 1, alerts: [finding], unmatched_events: [],
    input_text: 'original log line',
    source_counts: { edr: { lines: 1, ingested: 1, duplicates: 0, errors: 0, ignored: 0 } },
    line_results: [{ line_number: 1, source: 'edr', format: 'json', status: 'ingested', raw_line: 'original log line', log_id: 1 }],
  };
  let saved = false;
  let batchName = 'Report';
  const apiFetch = vi.fn(async (path, options = {}) => {
    if (path === '/analysis?limit=500') return { json: async () => saved ? [batch] : [] };
    if (path === '/analysis?source=edr') { saved = true; return { json: async () => batch }; }
    if (path.includes('/export/')) return { blob: async () => new Blob(['report']) };
    if (options.method === 'PATCH') { batchName = JSON.parse(options.body).name; batch.name = batchName; return { json: async () => batch }; }
    if (options.method === 'DELETE') { saved = false; return { json: async () => ({ ok: true }) }; }
    return { json: async () => batch };
  });
  vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:report');
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  const openIncident = vi.fn();
  render(<AnalysisWorkspace apiFetch={apiFetch} openIncident={openIncident} refresh={vi.fn()} />);
  expect([...screen.getByLabelText('Log source').options].map(option => option.textContent)).toEqual([
    ...logSources.map(item => item.label), 'Mixed Analysis',
  ]);
  await user.selectOptions(screen.getByLabelText('Log source'), 'edr');
  await user.type(screen.getByLabelText('Paste log records'), 'original log line');
  await user.click(screen.getByRole('button', { name: 'Analyze' }));
  await user.click(await screen.findByText('edr malware'));
  expect(screen.getAllByText('original log line', { selector: 'pre' })).toHaveLength(2);
  expect(screen.getByText('Line 1 — EDR · json · ingested')).toBeTruthy();
  expect(screen.getByText(/Incident at analysis:.*CRITICAL.*New.*80/)).toBeTruthy();
  expect(screen.getByText(/Current new incident/).textContent).toContain('Investigating');
  expect(screen.getByText(/Source batch previous-batch/)).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'INC-1' }));
  expect(openIncident).toHaveBeenCalledWith('INC-1');
  for (const format of ['PDF', 'JSON', 'CSV']) {
    await user.click(screen.getByRole('button', { name: `Download ${format}` }));
    expect(apiFetch).toHaveBeenCalledWith(`/analysis/batch-1/export/${format.toLowerCase()}`);
  }
  await user.click(screen.getByRole('button', { name: 'Close analysis report' }));
  await user.click(screen.getByRole('button', { name: 'New Analysis' }));
  expect(screen.queryByText('Submission Summary')).toBeNull();
  const history = screen.getByRole('complementary', { name: '' });
  await user.click(within(history).getByText('Report'));
  expect(await screen.findByText('Submission Summary')).toBeTruthy();
  expect(screen.getByRole('heading', { name: 'Report' })).toBeTruthy();
  vi.spyOn(window, 'prompt').mockReturnValue('Renamed report');
  await user.click(screen.getByRole('button', { name: 'Rename' }));
  expect(apiFetch).toHaveBeenCalledWith('/analysis/batch-1', expect.objectContaining({ method: 'PATCH' }));
  expect(screen.getByRole('heading', { name: 'Renamed report' })).toBeTruthy();
  vi.spyOn(window, 'confirm').mockReturnValue(true);
  await user.click(screen.getByRole('button', { name: 'Delete' }));
  expect(screen.queryByText('Submission Summary')).toBeNull();
  vi.restoreAllMocks();
});
