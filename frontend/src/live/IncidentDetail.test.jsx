// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import IncidentDetail from './IncidentDetail.jsx';

afterEach(cleanup);

it('keeps threat-intelligence lookups click-only and reports private addresses', async () => {
  const apiFetch = vi.fn(async () => ({
    json: async () => ({
      source: 'private/reserved',
      provenance: { status: 'private_or_reserved' },
    }),
  }));
  const incident = {
    id: 'INC-LIVE-1',
    title: 'Brute force activity',
    status: 'New',
    severity: 'HIGH',
    risk_score: 60,
    risk_factors: { severity: 25, formula: 'severity + frequency' },
    entities: { ips: ['10.0.0.8'], users: ['admin'], hosts: ['sensor-1'], paths: ['/login'] },
    mitre: [['T1110', 'Brute Force', 'Credential Access']],
    alerts: [
      {
        id: 1, alert_type: 'brute_force', severity: 'HIGH', tactic: 'Credential Access',
        event_timestamp: '2026-01-02 12:00:00',
        evidence: [{ raw_log: 'Failed login from 10.0.0.8', matched_fragment: 'Failed login', file_path: 'auth.log', file_line_number: 14 }],
      },
      {
        id: 2, alert_type: 'anomaly', severity: 'MEDIUM', source: 'ml',
        event_timestamp: '2026-01-02 11:59:00', evidence: [],
      },
    ],
    notes: [],
  };
  const noop = vi.fn();
  render(<IncidentDetail incident={incident} apiFetch={apiFetch} onClose={noop} onStatus={noop}
    onSeverity={noop} onNote={noop} onAnalyze={noop} onReport={noop} />);

  expect(apiFetch).not.toHaveBeenCalled();
  expect(screen.getByText('1 rule alerts · 1 ML anomalies')).toBeTruthy();
  expect(screen.getByText('Calculated by rules, not by AI')).toBeTruthy();
  expect(screen.getByText('Why the ML model flagged this')).toBeTruthy();
  expect(screen.getByText(/ML-before-rule gap/)).toBeTruthy();
  expect(screen.getByText('Failed login')).toBeTruthy();

  await userEvent.setup().click(screen.getByRole('button', { name: 'Look up in threat intel' }));
  expect(apiFetch).toHaveBeenCalledTimes(1);
  expect(apiFetch).toHaveBeenCalledWith('/intel/10.0.0.8');
  expect(await screen.findByText('Private/reserved address')).toBeTruthy();
});

it('traps keyboard focus and closes with Escape, restoring the opener focus', async () => {
  const trigger = document.createElement('button');
  trigger.textContent = 'Open incident';
  document.body.appendChild(trigger);
  trigger.focus();
  const user = userEvent.setup();
  const onClose = vi.fn();
  const incident = {
    id: 'INC-FOCUS', title: 'Focus test', status: 'New', severity: 'LOW', risk_score: 0,
    entities: {}, alerts: [], notes: [], mitre: [], risk_factors: {},
  };
  const { unmount } = render(<IncidentDetail incident={incident} apiFetch={vi.fn()} onClose={onClose} onStatus={vi.fn()}
    onSeverity={vi.fn()} onNote={vi.fn()} onAnalyze={vi.fn()} onReport={vi.fn()} />);

  expect(document.activeElement.getAttribute('aria-label')).toBe('Close incident');
  await user.keyboard('{Shift>}{Tab}{/Shift}');
  expect(document.activeElement.textContent).toBe('CSV');
  await user.keyboard('{Escape}');
  expect(onClose).toHaveBeenCalledOnce();
  unmount();
  await waitFor(() => expect(document.activeElement).toBe(trigger));
  trigger.remove();
});
