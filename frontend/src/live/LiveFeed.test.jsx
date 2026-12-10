// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import LiveFeed from './LiveFeed.jsx';

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.restoreAllMocks();
});

function alertItem(id, overrides = {}) {
  return {
    id,
    alert: {
      id,
      severity: 'HIGH',
      alert_type: 'brute_force',
      description: 'Repeated SSH failures',
      source_ip: '192.0.2.10',
      timestamp: '2026-01-02 12:00:00',
      tactic: 'Credential Access',
      evidence: [],
      ...overrides,
    },
    incident: { id: `INC-${id}` },
  };
}

it('filters by severity, source, IP, and tactic', async () => {
  const user = userEvent.setup();
  const items = [
    alertItem(1),
    alertItem(2, { severity: 'CRITICAL', source_ip: '198.51.100.5', tactic: 'Initial Access' }),
    alertItem(3, { severity: 'CRITICAL', source: 'ml_anomaly', source_ip: '203.0.113.1' }),
  ];
  const { container } = render(<LiveFeed items={items} paused={false} newCount={0} newIds={[]} onTogglePause={vi.fn()} onOpenIncident={vi.fn()} />);

  await user.selectOptions(screen.getByLabelText('Filter severity'), 'CRITICAL');
  expect(screen.getAllByText('Repeated SSH failures')).toHaveLength(2);
  expect(screen.queryByText('192.0.2.10')).toBeNull();
  await user.selectOptions(screen.getByLabelText('Filter source'), 'ml');
  expect(screen.getByText('Repeated SSH failures')).toBeTruthy();
  expect(container.querySelector('.live-source-chip').textContent).toBe('ML anomaly');
  await user.clear(screen.getByLabelText('Filter IP'));
  await user.selectOptions(screen.getByLabelText('Filter severity'), '');
  await user.selectOptions(screen.getByLabelText('Filter source'), 'all');
  await user.selectOptions(screen.getByLabelText('Filter tactic'), 'Initial Access');
  expect(screen.getByText('198.51.100.5')).toBeTruthy();
  expect(screen.queryByText('192.0.2.10')).toBeNull();
});

it('shows paused new-count and renders HTML-looking usernames and evidence as text', async () => {
  const user = userEvent.setup();
  const dangerousLookingName = '<img src=x onerror=alert(1)>';
  const item = alertItem(1, {
    affected_users: [dangerousLookingName],
    evidence: [{
      file_path: 'auth.log',
      file_line_number: 14,
      matched_fragment: 'Failed password',
      raw_log: `Failed password for ${dangerousLookingName} from 192.0.2.10`,
    }],
  });
  const onTogglePause = vi.fn();
  const { container } = render(<LiveFeed items={[item]} paused newCount={3} newIds={[1]} onTogglePause={onTogglePause} onOpenIncident={vi.fn()} />);

  expect(screen.getByRole('status').textContent).toBe('3 new');
  expect(container.querySelector('.live-severity-chip > span[aria-hidden="true"]').textContent).toBe('▲');
  expect(container.querySelector('.live-severity-chip').textContent).toContain('HIGH');
  await user.click(screen.getByText('Evidence (1)'));
  expect(screen.getByText(`Targeted accounts: ${dangerousLookingName}`)).toBeTruthy();
  expect(screen.getByText('File auth.log · Line 14')).toBeTruthy();
  expect(screen.getByText('Failed password')).toBeTruthy();
  expect(document.querySelector('img')).toBeNull();
  expect(screen.getByRole('button', { name: 'Resume' })).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Resume' }));
  expect(onTogglePause).toHaveBeenCalledOnce();
});

it('limits rendered detections to 200 rows and opens an incident from its row', async () => {
  const user = userEvent.setup();
  const onOpenIncident = vi.fn();
  const items = Array.from({ length: 205 }, (_, index) => alertItem(index + 1));
  render(<LiveFeed items={items} paused={false} newCount={0} newIds={[]} onTogglePause={vi.fn()} onOpenIncident={onOpenIncident} />);

  const rows = screen.getByRole('region', { name: 'Detection results' });
  expect(within(rows).getAllByRole('article')).toHaveLength(200);
  await user.click(within(rows).getAllByRole('button', { name: /brute force/ })[0]);
  expect(onOpenIncident).toHaveBeenCalledWith('INC-1');
});

it('provides an accessible loading skeleton and retry action', async () => {
  const user = userEvent.setup();
  const onRetry = vi.fn();
  const props = {
    items: [], paused: false, newCount: 0, newIds: [], onTogglePause: vi.fn(),
    onOpenIncident: vi.fn(), onRetry,
  };
  const { rerender } = render(<LiveFeed {...props} loading />);

  expect(screen.getByRole('status', { name: 'Loading Live Feed' })).toBeTruthy();
  rerender(<LiveFeed {...props} loading={false} error="Feed unavailable" />);
  expect(screen.getByRole('alert').textContent).toContain('Feed unavailable');
  await user.click(screen.getByRole('button', { name: 'Retry' }));
  expect(onRetry).toHaveBeenCalledOnce();
});
