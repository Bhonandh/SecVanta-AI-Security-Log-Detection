// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import AiAnomalies from './AiPlaceholder.jsx';
import IncidentDetail from './IncidentDetail.jsx';
import LiveFeed from './LiveFeed.jsx';
import LiveSettings from './LiveSettings.jsx';
import Overview from './Overview.jsx';
import Sources from './Sources.jsx';
import TopEntities from './TopEntities.jsx';

afterEach(cleanup);

const feature = { feature: 'event_count', value: 10, baseline: 1, explanation: '10x above baseline' };
const ml = {
  id: 2, detection_source: 'ml', alert_type: 'ml_anomaly', severity: 'MEDIUM',
  source_ip: '192.0.2.10', event_timestamp: '2026-01-02 12:00:00',
  evidence: [{ score: 9, top_features: [feature] }],
};
const rule = { id: 1, detection_source: 'rule', alert_type: 'brute_force', severity: 'HIGH',
  source_ip: '192.0.2.10', tactic: 'Credential Access', evidence: [] };
const mlStatus = { model: 'mad_fallback', ready_entities: 1, tracked_entities: 2, baseline_buckets: 20,
  warmup_required: 20, threshold: 6, future_dated_events: 3, demo_mode: true, demo_seeded: true };
const aiStatus = { provider: 'gemini', configured: false, ai_auto: false, queue_depth: 1,
  fallback_count: 2, analyses_last_hour: 1, debounce_seconds: 2, max_per_minute: 6,
  max_queue: 1000, socket_timeout_seconds: 8 };

it('shows actual AI and ML status, switch, demo controls, and anomaly evidence', async () => {
  const onToggleAuto = vi.fn();
  const onSeed = vi.fn();
  const user = userEvent.setup();
  const { rerender } = render(<AiAnomalies mlStatus={mlStatus} aiStatus={aiStatus}
    anomalies={[{ id: 2, source_ip: ml.source_ip, source: 'ssh_login', score: 9,
      timestamp: ml.event_timestamp, top_features: [feature] }]} onToggleAuto={onToggleAuto} onSeed={onSeed} />);
  expect(screen.getByText('Rule-based fallback')).toBeTruthy();
  expect(screen.getByText('Demo: synthetic baseline loaded')).toBeTruthy();
  expect(screen.getByText(/1 of 2 tracked entities ready/)).toBeTruthy();
  expect(screen.getByText(/value 10 · baseline 1/)).toBeTruthy();
  await user.click(screen.getByRole('switch', { name: 'Automatic triage' }));
  expect(onToggleAuto).toHaveBeenCalledWith(true);
  await user.type(screen.getByLabelText('Demo entity IP'), '192.0.2.10');
  await user.selectOptions(screen.getByLabelText('Demo source'), 'apache_access');
  await user.click(screen.getByRole('button', { name: 'Seed baseline' }));
  expect(onSeed).toHaveBeenCalledWith({ source_ip: '192.0.2.10', source: 'apache_access' });
  rerender(<AiAnomalies mlStatus={{ ...mlStatus, demo_mode: false }} aiStatus={aiStatus} onToggleAuto={onToggleAuto} />);
  expect(screen.queryByRole('button', { name: 'Seed baseline' })).toBeNull();
  expect(screen.getByText('Demo: synthetic baseline loaded')).toBeTruthy();
  rerender(<AiAnomalies mlStatus={mlStatus} aiStatus={{ ...aiStatus, configured: true, last_provider: 'fallback' }}
    onToggleAuto={onToggleAuto} onSeed={onSeed} />);
  expect(screen.getByText('Latest analysis: Rule-based fallback')).toBeTruthy();
});

it('distinguishes an anomaly retrieval failure from an empty result', () => {
  render(<AiAnomalies mlStatus={mlStatus} aiStatus={aiStatus} anomaliesAvailable={false}
    error="Anomalies unavailable" onRetry={vi.fn()} />);
  expect(screen.getByText('Anomaly data unavailable.')).toBeTruthy();
  expect(screen.queryByText('No ML anomalies recorded in this live session.')).toBeNull();
  expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
});

it('filters live feed by source and shows stored ML evidence', async () => {
  const user = userEvent.setup();
  render(<LiveFeed items={[{ id: 1, alert: rule }, { id: 2, alert: ml }]}
    paused={false} newCount={0} newIds={[]} onTogglePause={vi.fn()} onOpenIncident={vi.fn()} />);
  const results = screen.getByRole('region', { name: 'Detection results' });
  expect(within(results).getByText('Rule')).toBeTruthy();
  expect(within(results).getByText('ML anomaly')).toBeTruthy();
  await user.selectOptions(screen.getByLabelText('Filter source'), 'ml');
  expect(screen.queryByText('brute force')).toBeNull();
  await user.click(screen.getByText('Evidence (1)'));
  expect(screen.getByText(/value 10 · baseline 1/)).toBeTruthy();
});

it('shows complete overview counts and filters the unmapped ML tile', async () => {
  const onNavigateFeed = vi.fn();
  render(<Overview status={{ files: [] }} items={[]} incidents={[]} observations={[]}
    series={{ points: [], breakdown: { rule: 4, ml: 2, severity: { HIGH: 4, MEDIUM: 2 }, tactics: {} } }}
    entities={{ ips: [] }} entityMinutes={5} onEntityMinutes={vi.fn()} onOpenIncident={vi.fn()}
    onNavigateFeed={onNavigateFeed} onPause={vi.fn()} onToggle={vi.fn()} mlStatus={mlStatus} aiStatus={aiStatus} />);
  expect(screen.getByText(/Rule alerts 4/)).toBeTruthy();
  expect(screen.getByText(/ML anomalies 2/)).toBeTruthy();
  expect(screen.getByText(/Warm-up: 1\/2 entities ready/)).toBeTruthy();
  await userEvent.setup().click(screen.getByRole('button', { name: /Filter Live Feed by Unmapped/ }));
  expect(onNavigateFeed).toHaveBeenCalledOnce();
  expect(localStorage.getItem('secvanta-live-tactic-filter')).toBe('__unmapped_ml');
  localStorage.clear();
});

it('shows real anomaly explanation, risk bonus, and separate mappings in incident detail', () => {
  const incident = {
    id: 'INC-1', title: 'Incident', status: 'New', severity: 'HIGH', risk_score: 75,
    risk_factors: { severity_base: 60, ml_rule_overlap_bonus: 10, formula: 'base + ML/rule overlap bonus' },
    entities: {}, alerts: [rule, ml], notes: [], mitre: [['T1110', 'Brute Force', 'Credential Access']],
    analyses: [{ id: 1, result: { provider: 'gemini', label: 'Gemini', summary: 'Review',
      mitre_suggestions: [{ technique_id: 'T1190', technique: 'Exploit', reason: 'Possible' }] } }],
  };
  const noop = vi.fn();
  render(<IncidentDetail incident={incident} apiFetch={noop} onClose={noop} onStatus={noop}
    onSeverity={noop} onNote={noop} onAnalyze={noop} onReport={noop} mlThreshold={6} aiAuto />);
  expect(screen.getByText('ML anomalies')).toBeTruthy();
  expect(screen.getByText(/ml rule overlap bonus/)).toBeTruthy();
  expect(screen.getByText(/threshold 6/)).toBeTruthy();
  expect(screen.getByText(/value 10 · baseline 1/)).toBeTruthy();
  expect(screen.getByText('Confirmed by rules')).toBeTruthy();
  expect(screen.getByText('AI-suggested, unconfirmed')).toBeTruthy();
  expect(screen.getByText(/T1190 · Exploit: Possible/)).toBeTruthy();
});

it('shows latest scored bucket per entity with drill-down', async () => {
  render(<TopEntities entities={{ ips: [{ value: ml.source_ip, count: 3,
    latest_score: { source: 'ssh_login', timestamp: ml.event_timestamp, score: 9, top_features: [feature] } },
  { value: '192.0.2.11', count: 1, latest_score: { score: 0, top_features: [] } },
  { value: '192.0.2.12', count: 1, latest_score: { score: null, top_features: [] } }], users: [], paths: [] }}
    minutes={5} onMinutes={vi.fn()} apiFetch={vi.fn()} loading={false} />);
  await userEvent.setup().click(screen.getByText('Latest anomaly score · 9'));
  expect(screen.getByText(/value 10 · baseline 1/)).toBeTruthy();
  expect(screen.getByText('Latest anomaly score · 0')).toBeTruthy();
  expect(screen.getByText('Latest bucket not scored: warming up')).toBeTruthy();
});

it('labels future events as global and settings as read-only', () => {
  render(<><Sources status={{ files: [], ingestion_events: [] }} mlStatus={mlStatus} />
    <LiveSettings status={{ files: [], running: false }} mlStatus={mlStatus} aiStatus={aiStatus} /></>);
  expect(screen.getByText('Future-dated events across all sources: 3')).toBeTruthy();
  expect(screen.getByText('Read-only')).toBeTruthy();
  const panel = screen.getByRole('heading', { name: 'ML and AI configuration' }).closest('section');
  expect(within(panel).getByText(/mad fallback/)).toBeTruthy();
  expect(within(panel).getByText(/Socket timeout: 8s/)).toBeTruthy();
  expect(within(panel).queryByRole('switch')).toBeNull();
});
