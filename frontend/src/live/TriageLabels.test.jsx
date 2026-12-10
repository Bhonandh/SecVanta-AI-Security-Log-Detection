// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import IncidentDetail from './IncidentDetail.jsx';

afterEach(cleanup);

function show(result) {
  const incident = {
    id: 'INC-TRIAGE', title: 'Triage', status: 'New', severity: 'LOW', risk_score: 20,
    entities: {}, alerts: [], notes: [], mitre: [], risk_factors: {},
    analyses: [{ id: 1, result }],
  };
  const noop = vi.fn();
  render(<IncidentDetail incident={incident} apiFetch={noop} onClose={noop} onStatus={noop}
    onSeverity={noop} onNote={noop} onAnalyze={noop} onReport={noop} />);
}

it('labels saved fallback as rule-based, not AI-suggested', () => {
  show({ provider: 'fallback', summary: 'Review evidence', mitre_suggestions: [] });
  expect(screen.getAllByText('Rule-based fallback').length).toBeGreaterThan(0);
  expect(screen.queryByText('AI-suggested, unconfirmed')).toBeNull();
  expect(screen.queryByText('AI triage')).toBeNull();
});

it('labels provider results and keeps suggestions unconfirmed', () => {
  show({ provider: 'groq', label: 'Groq', summary: 'Review evidence',
    mitre_suggestions: [{ technique_id: 'T1190', technique: 'Exploit', reason: 'Possible' }] });
  expect(screen.getByText('Groq')).toBeTruthy();
  expect(screen.getByText('AI-suggested, unconfirmed')).toBeTruthy();
  expect(screen.getByText(/T1190 · Exploit: Possible/)).toBeTruthy();
});
