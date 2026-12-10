// @vitest-environment jsdom
import React from 'react';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import LiveShell from './LiveShell.jsx';

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.restoreAllMocks();
});

it('shows only live navigation and keeps each live link in Live mode', async () => {
  const user = userEvent.setup();
  const onModeChange = vi.fn();
  render(<LiveShell status={{ files: [], lag_bytes: 0 }} onModeChange={onModeChange}>
    {view => <h1>{view}</h1>}
  </LiveShell>);

  const navigation = screen.getByRole('navigation', { name: 'Live views' });
  expect(within(navigation).getAllByRole('link')).toHaveLength(7);
  expect(screen.getByRole('link', { name: 'Overview' }).getAttribute('aria-current')).toBe('page');
  await user.click(screen.getByRole('link', { name: 'Sources' }));
  expect(await screen.findByRole('heading', { name: 'live-sources' })).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Sources' }).getAttribute('aria-current')).toBe('page');
  expect(onModeChange).not.toHaveBeenCalled();
});

it('normalizes a manual hash to the saved live view without leaving Live mode', async () => {
  window.history.replaceState(null, '', '#incidents');
  localStorage.setItem('secvanta-live-view', 'live-feed');
  const onModeChange = vi.fn();
  render(<LiveShell onModeChange={onModeChange}>{view => <h1>{view}</h1>}</LiveShell>);

  await waitFor(() => expect(window.location.hash).toBe('#live-feed'));
  expect(screen.getByRole('heading', { name: 'live-feed' })).toBeTruthy();
  expect(onModeChange).not.toHaveBeenCalled();
});

it('continues with the default view when localStorage access fails', async () => {
  vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('denied'); });
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('denied'); });
  window.history.replaceState(null, '', '/');
  render(<LiveShell>{view => <h1>{view}</h1>}</LiveShell>);

  expect(screen.getByRole('heading', { name: 'live-overview' })).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Overview' }).getAttribute('aria-current')).toBe('page');
});
