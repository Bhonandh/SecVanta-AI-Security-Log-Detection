// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import LiveMonitoring from './LiveMonitoring.jsx';

afterEach(() => {
  cleanup();
  localStorage.clear();
  window.history.replaceState(null, '', '/');
});

it('sends the switch and operator-selected demo seed through the shared live poll', async () => {
  window.location.hash = '#live-ai';
  let auto = false;
  let seeded = false;
  const apiFetch = vi.fn(async (path, options = {}) => {
    let data;
    if (path === '/live/status') data = { running: false, files: [], lag_bytes: 0 };
    else if (path.startsWith('/live/feed')) data = { items: [], next_id: 0 };
    else if (path.startsWith('/live/anomalies')) data = { items: [], next_id: 0 };
    else if (path.startsWith('/live/entities')) data = { ips: [], users: [], paths: [] };
    else if (path.startsWith('/live/series')) data = { anchor: null, points: [] };
    else if (path === '/live/ml/status') data = { model: 'mad_fallback', tracked_entities: 0,
      ready_entities: 0, demo_mode: true, demo_seeded: seeded };
    else if (path === '/live/ai/status') data = { provider: 'gemini', configured: false, ai_auto: auto };
    else if (path === '/live/config') {
      auto = JSON.parse(options.body).ai_auto;
      data = { ai_auto: auto, files: [] };
    } else if (path === '/live/ml/seed-baseline') {
      seeded = true;
      data = {};
    } else data = [];
    return { json: async () => data };
  });
  const user = userEvent.setup();
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  const toggle = await screen.findByRole('switch', { name: 'Automatic triage' });
  await waitFor(() => expect(toggle.disabled).toBe(false));
  await user.click(toggle);
  await waitFor(() => expect(toggle.getAttribute('aria-checked')).toBe('true'));
  expect(apiFetch).toHaveBeenCalledWith('/live/config', {
    method: 'PUT', body: JSON.stringify({ ai_auto: true }),
  });
  await user.type(screen.getByLabelText('Demo entity IP'), '192.0.2.10');
  await user.selectOptions(screen.getByLabelText('Demo source'), 'apache_access');
  await user.click(screen.getByRole('button', { name: 'Seed baseline' }));
  expect(apiFetch).toHaveBeenCalledWith('/live/ml/seed-baseline', {
    method: 'POST', body: JSON.stringify({ source_ip: '192.0.2.10', source: 'apache_access' }),
  });
  expect(await screen.findByText('Demo: synthetic baseline loaded')).toBeTruthy();
});

it('keeps ingestion status visible when a model endpoint fails', async () => {
  const apiFetch = vi.fn(async path => {
    if (path === '/live/ml/status') throw new Error('Model unavailable');
    let data = [];
    if (path === '/live/status') data = { running: false, files: [], lag_bytes: 0 };
    if (path.startsWith('/live/feed') || path.startsWith('/live/anomalies')) data = { items: [], next_id: 0 };
    if (path.startsWith('/live/series')) data = { anchor: null, points: [] };
    if (path.startsWith('/live/entities')) data = { ips: [], users: [], paths: [] };
    return { json: async () => data };
  });
  render(<LiveMonitoring apiFetch={apiFetch} openIncident={vi.fn()} />);
  expect((await screen.findByRole('alert')).textContent).toContain('Model unavailable');
  expect(screen.getByRole('heading', { name: 'Live status' })).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
});
