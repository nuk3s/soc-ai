// The Alerts list on a deployment with authentication off (triage-13).
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../lib/toast';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getMe: vi.fn(),
    assignAlert: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(() => new Promise(() => {})),
    getInvestigations: vi.fn(),
    getRepresentative: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
  };
});
vi.mock('../lib/notifications', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/notifications')>()),
  getDismissed: () => new Set<string>(),
  dismissNotification: vi.fn(),
  dismissMany: vi.fn(),
  formatNotificationTitle: (t: string) => t,
}));

import {
  assignAlert,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getHealth,
  getInvestigations,
  getMe,
  getNotifications,
  getRepresentative,
  getWorkspaces,
  listSavedViews,
} from '../lib/api';
import { Alerts } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';
import { queueOf } from '../test/alertQueue';

const GROUP: AlertGroup = {
  id: 'es-1',
  name: 'Malicious Behavior Detection Alert',
  kind: 'alert',
  sev: 'high',
  count: 16,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getInvestigations).mockResolvedValue([]);
  vi.mocked(getRepresentative).mockResolvedValue({ alert_id: 'rep', reason: 'x' } as never);
  vi.mocked(getAutoTriageStatus).mockResolvedValue({
    active: false,
    total: 0,
    hunted: 0,
    skipped: 0,
    failed: 0,
  } as never);
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({
    es: { ok: true, detail: '' },
    llm: { ok: true, detail: '' },
  } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

async function showGroup(group: AlertGroup) {
  vi.mocked(getAlerts).mockResolvedValue(queueOf([group]));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findByText(group.name);
}


// triage-13: with authentication off nobody owns a group. The Owner column,
// the "+" on every row, the Mine view and Save view said "you cannot" on every
// visit. They do not show. A signed-in session keeps them.
describe('the Alerts list with authentication off', () => {
  it('shows no owner control, no Mine view and no Save view', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'anonymous', role: 'admin', status: '', signed_in: false });
    await showGroup(GROUP);
    fireEvent.click(screen.getByRole('button', { name: `Show the events of ${GROUP.name}` }));
    await screen.findByTestId('alert-row-more');
    await waitFor(() => expect(screen.queryByRole('button', { name: `Assign ${GROUP.name} to me` })).toBeNull());
    expect(screen.queryByText('Owner')).toBeNull();
    expect(screen.queryByText('Mine')).toBeNull();
    expect(screen.queryByRole('button', { name: /Save view/ })).toBeNull();
    expect(screen.queryByText(/authentication off/)).toBeNull();
  });

  it('keeps them for a signed-in session (negative control)', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role: 'analyst', status: '', signed_in: true });
    await showGroup(GROUP);
    fireEvent.click(screen.getByRole('button', { name: `Show the events of ${GROUP.name}` }));
    expect(await screen.findByRole('button', { name: `Assign ${GROUP.name} to me` })).toBeTruthy();
    expect(screen.getByText('Mine')).toBeTruthy();
  });
});

// parity-r2 (review 2026-12-06). With authentication off the owner cell held
// the only release, and it did not show. The bulk Assign to me still assigned
// a group, and nothing could free it. The bulk assign does not show, and an
// owned group keeps a Release on its row.
describe('an owned group with authentication off', () => {
  it('offers Release on the row, and the press releases the group', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'anonymous', role: 'admin', status: '', signed_in: false });
    vi.mocked(assignAlert).mockResolvedValue(undefined as never);
    await showGroup({ ...GROUP, owner: 'anonymous', state: 'owned' } as AlertGroup);
    const release = await screen.findByRole('button', { name: `Release ${GROUP.name}` });
    // The row states the owner, with no session that can own a group.
    expect(screen.getByTestId('alert-owner')).toHaveTextContent(/^Owner: anonymous$/);
    fireEvent.click(release);
    await waitFor(() => expect(assignAlert).toHaveBeenCalledWith(GROUP.name, true, undefined, 'anonymous'));
  });

  it('shows no bulk Assign to me with a group selected', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'anonymous', role: 'admin', status: '', signed_in: false });
    await showGroup(GROUP);
    await waitFor(() => expect(screen.queryByRole('button', { name: `Assign ${GROUP.name} to me` })).toBeNull());
    fireEvent.click(screen.getByRole('checkbox', { name: `Select ${GROUP.name}` }));
    expect(await screen.findByRole('button', { name: 'Bulk Investigate' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Assign to me' })).toBeNull();
  });

  it('NEGATIVE CONTROL: a signed-in session keeps the bulk assign and has no row Release on a free group', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role: 'analyst', status: '', signed_in: true });
    await showGroup(GROUP);
    fireEvent.click(await screen.findByRole('checkbox', { name: `Select ${GROUP.name}` }));
    expect(await screen.findByRole('button', { name: 'Assign to me' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: `Release ${GROUP.name}` })).toBeNull();
  });
});
