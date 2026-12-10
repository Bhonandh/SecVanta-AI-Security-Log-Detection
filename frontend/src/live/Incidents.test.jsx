// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import LiveMonitoring from '../LiveMonitoring.jsx';

afterEach(() => {
  cleanup();
  localStorage.clear();
});

it('switches incident scope between the live batch and all saved incidents', async () => {
  const liveIncident = {
    id: 'INC-LIVE', title: 'Live session incident', severity: 'HIGH', risk_score: 60,
    status: 'New', updated_at: '2026-01-02', entities: { ips: ['192.0.2.1'] },
  };
  const oldIncident = {
    id: 'INC-OLD', title: 'Earlier incident', severity: 'MEDIUM', risk_score: 30,
    status: 'Resolved', updated_at: '2025-12-01', entities: { ips: [] },
  };
  const apiFetch = vi.fn(async path => ({
    json: async () => {
      if (path === '/live/status') return { running: false, files: [], lag_bytes: 0 };
      if (path.startsWith('/live/feed')) return { items: [], next_id: 0 };
      if (path === '/live/series?minutes=60') return { anchor: null, points: [] };
      if (path === '/live/incidents?limit=1000') return [liveIncident];
      if (path === '/incidents?limit=200') return [liveIncident, oldIncident];
      return { minutes: 5, anchor: null, ips: [], users: [], paths: [] };
    },
  }));
  const user = userEvent.setup();
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  await user.click(await screen.findByRole('link', { name: 'Incidents' }));

  expect(await screen.findByText('Live session incident')).toBeTruthy();
  expect(screen.queryByText('Earlier incident')).toBeNull();
  await user.click(screen.getByRole('button', { name: 'All time' }));
  expect(await screen.findByText('Earlier incident')).toBeTruthy();
  expect(screen.getByText('Live session incident')).toBeTruthy();
});
