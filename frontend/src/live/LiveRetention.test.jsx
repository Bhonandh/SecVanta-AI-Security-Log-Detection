// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import LiveSettings from './LiveSettings.jsx';

afterEach(cleanup);

it('shows read-only database size, row counts, and retention status', () => {
  render(<LiveSettings status={{
    running: false,
    files: [],
    storage: {
      database_size_bytes: 12345,
      retention_days: 30,
      last_run_at: '2026-12-11 12:00:00',
      row_counts: {
        logs: 12,
        alerts: 3,
        incidents: 2,
        analysis_batches: 4,
        live_ingestion_events: 5,
        ml_baseline_buckets: 20,
      },
    },
  }} />);

  expect(screen.getByRole('heading', { name: 'Database and retention' })).toBeTruthy();
  expect(screen.getByText('Database size: 12,345 bytes')).toBeTruthy();
  expect(screen.getByText('Retention: 30 days')).toBeTruthy();
  expect(screen.getByText('Last cleanup: 2026-12-11 12:00:00')).toBeTruthy();
  expect(screen.getByText('Live ingestion events: 5')).toBeTruthy();
  expect(screen.getByText('ML baseline buckets: 20')).toBeTruthy();
});
