// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import LiveSettings from './LiveSettings.jsx';

afterEach(cleanup);

it('shows webhook host, last result, and counters without URL or secret fields', () => {
  render(<LiveSettings status={{
    running: false,
    files: [],
    notifications: {
      configured: true,
      host: 'hooks.example.test',
      last_delivery: {
        status: 'sent',
        status_code: 204,
        error_class: null,
        attempt_count: 1,
        incident_id: 'INC-TEST-1',
        severity: 'HIGH',
      },
      counters: { sent: 3, failed: 1, dropped: 2, queued: 0 },
    },
  }} />);

  expect(screen.getByRole('heading', { name: 'Incident notifications' })).toBeTruthy();
  expect(screen.getByText('Configured (hooks.example.test)')).toBeTruthy();
  expect(screen.getByText('Last delivery: sent · HTTP 204 · 1 attempt')).toBeTruthy();
  expect(screen.getByText('Sent: 3 · Failed: 1 · Dropped: 2 · Queued: 0')).toBeTruthy();
  expect(screen.queryByText(/secret|token|services\//i)).toBeNull();
});

it('labels an unset webhook without inventing a delivery', () => {
  render(<LiveSettings status={{
    running: false,
    files: [],
    notifications: {
      configured: false,
      host: null,
      last_delivery: null,
      counters: { sent: 0, failed: 0, dropped: 0, queued: 0 },
    },
  }} />);

  expect(screen.getByText('Not configured')).toBeTruthy();
  expect(screen.getByText('Last delivery: None recorded')).toBeTruthy();
});
