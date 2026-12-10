// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import App from './App.jsx';

vi.mock('./AnalysisWorkspace.jsx', () => ({ default: () => null }));
vi.mock('./LiveMonitoring.jsx', () => ({ default: () => null }));
vi.mock('./KpiDialog.jsx', () => ({ default: () => null }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  localStorage.clear();
});

it('submits the local development admin password through HTTP Basic authentication', async () => {
  const user = userEvent.setup();
  const fetchMock = vi.fn(async () => ({
    ok: true,
    json: async () => [],
  }));
  vi.stubGlobal('fetch', fetchMock);
  render(<App />);

  await user.type(screen.getByLabelText('Username'), 'analyst');
  await user.type(screen.getByLabelText('Password'), 'admin');
  await user.click(screen.getByRole('button', { name: 'Connect securely' }));

  expect(await screen.findByText('API connected')).toBeTruthy();
  const [url, options] = fetchMock.mock.calls[0];
  expect(url).toBe('/api/stats');
  expect(new Headers(options.headers).get('Authorization')).toBe(`Basic ${btoa('analyst:admin')}`);
});
