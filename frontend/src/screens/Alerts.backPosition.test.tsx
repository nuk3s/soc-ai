// The keyboard position after a Back to the list (review 2026-12-06,
// triage-y1). The list opened with drawer=<id> in its address, and no row held
// the position: the next j marked row 1. The row of the drawer now holds it.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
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
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(() => new Promise(() => {})),
    getInvestigations: vi.fn(),
    getRepresentative: vi.fn(),
    startHunt: vi.fn(),
    ackGroup: vi.fn(),
    ackEvents: vi.fn(),
    escalateGroup: vi.fn(),
    assignAlert: vi.fn(),
    startAutoTriage: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    stopAutoTriage: vi.fn(),
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
    signOut: vi.fn(),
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
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

const GROUP: AlertGroup = {
  id: 'es-1',
  name: 'Ingress Tool Transfer via CURL',
  kind: 'suricata',
  sev: 'high',
  count: 16,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
};

const ROWS: AlertGroup[] = [
  { ...GROUP, id: 'es-1', name: 'Row one' },
  { ...GROUP, id: 'es-2', name: 'Row two', invId: 'inv-2' },
  { ...GROUP, id: 'es-3', name: 'Row three' },
];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf(ROWS));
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

function renderAlerts(url: string) {
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[url]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
}

const rowIds = () => screen.getAllByTestId(/^alert-row-es-/).map((el) => el.getAttribute('data-testid')!.slice('alert-row-'.length));
const focused = () =>
  rowIds().filter((id) => screen.getByTestId(`alert-row-${id}`).className.includes('ring-accent'));

describe('the keyboard position of a list that opens with a drawer', () => {
  it('sets the position to the row of the drawer, and j goes to the next row', async () => {
    renderAlerts('/alerts?drawer=inv-2');
    await screen.findByTestId('alert-row-es-2');
    await waitFor(() => expect(focused()).toEqual(['es-2']));
    // The drawer closes, and the position stays on the row of the drawer.
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Close' })).toBeNull());
    flushEffects();
    expect(focused()).toEqual(['es-2']);
    await act(async () => {
      fireEvent.keyDown(window, { key: 'j' });
    });
    const order = rowIds();
    await waitFor(() => expect(focused()).toEqual([order[order.indexOf('es-2') + 1]]));
  });

  it('NEGATIVE CONTROL: a list with no drawer holds no position, and j marks row 1', async () => {
    renderAlerts('/alerts');
    await screen.findByTestId('alert-row-es-2');
    flushEffects();
    expect(focused()).toEqual([]);
    await act(async () => {
      fireEvent.keyDown(window, { key: 'j' });
    });
    await waitFor(() => expect(focused()).toEqual([rowIds()[0]]));
  });
});
