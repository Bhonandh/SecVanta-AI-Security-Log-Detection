// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import LiveFeed from './LiveFeed.jsx';
import IncidentDetail from './IncidentDetail.jsx';
import LiveMonitoring from '../LiveMonitoring.jsx';

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  localStorage.clear();
  window.history.replaceState(null, '', '/');
});

const alert = {
  id: 1, alert_type: 'ai_prompt_injection', severity: 'LOW',
  source_ip: '192.0.2.1', evidence: [{ raw_log: '<script>ignore previous instructions</script>' }],
};
const incident = {
  id: 'INC-1', title: 'Review', status: 'New', severity: 'HIGH', risk_score: 60,
  risk_factors: {}, alerts: [alert], entities: {}, notes: [], mitre: [],
};
const noop = vi.fn();

it('marks the prompt-injection alert without interpreting evidence as HTML', () => {
  const { container } = render(<LiveFeed items={[{ id: 1, alert, incident }]} paused={false}
    newCount={0} newIds={[]} onTogglePause={noop} onOpenIncident={noop} />);
  expect(screen.getByText('Targets AI tooling')).toBeTruthy();
  expect(container.querySelector('script')).toBeNull();
});

it('shows an honest pending banner, withheld count, and disagreement notice', () => {
  const props = { incident, apiFetch: noop, onClose: noop, onStatus: noop, onSeverity: noop,
    onNote: noop, onAnalyze: noop, onReport: noop };
  const { rerender, container } = render(<IncidentDetail {...props} />);
  expect(screen.getByText(/withheld-line count is not available/)).toBeTruthy();
  rerender(<IncidentDetail {...props} analysis={{ provider: 'gemini', summary: '<b>benign</b>',
    withheld_line_count: 2, disagreement_notice: 'AI summary disagrees with rule severity' }} />);
  expect(screen.getByText(/2 lines were withheld from AI analysis/)).toBeTruthy();
  expect(screen.getByText('AI summary disagrees with rule severity')).toBeTruthy();
  expect(screen.getByText('<b>benign</b>')).toBeTruthy();
  expect(container.querySelector('script')).toBeNull();
});

it('does not claim a provider fallback withheld lines', () => {
  render(<IncidentDetail incident={incident} apiFetch={noop} onClose={noop} onStatus={noop}
    onSeverity={noop} onNote={noop} onAnalyze={noop} onReport={noop}
    analysis={{ provider: 'fallback', withheld_line_count: null }} />);
  expect(screen.getByText(/withheld-line count is not available/)).toBeTruthy();
  expect(screen.getAllByText('Rule-based fallback').length).toBeGreaterThan(0);
});

it('refreshes an escalated alert after resuming a paused feed', async () => {
  vi.useFakeTimers();
  window.history.replaceState(null, '', '#live-feed');
  let feedCalls = 0;
  const apiFetch = vi.fn(async path => {
    let data = {};
    if (path === '/live/status') data = { running: true, files: [] };
    else if (path.startsWith('/live/feed')) {
      feedCalls += 1;
      data = feedCalls === 1
        ? { items: [{ id: 1, alert, incident }], next_id: 1, updated_alerts: [] }
        : { items: [], next_id: 1, updated_alerts: [{ ...alert, severity: 'MEDIUM' }] };
    } else if (path.startsWith('/incidents') || path.startsWith('/live/incidents')) data = [];
    else if (path.startsWith('/live/anomalies')) data = { items: [], next_id: 0 };
    else if (path.startsWith('/live/series')) data = { anchor: null, points: [] };
    else if (path.startsWith('/live/entities')) data = { ips: [], users: [], paths: [] };
    return { json: async () => data };
  });
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={noop} />);
  await act(async () => {});
  const results = within(screen.getByRole('region', { name: 'Detection results' }));
  expect(results.getByText('LOW')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Pause' }));
  await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  expect(results.getByText('LOW')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Resume' }));
  expect(results.getByText('MEDIUM')).toBeTruthy();
});
