// Enter and o open the focused row. They start nothing (review 2026-12-06,
// triage-x1). Enter on an untriaged row posted /hunt while the shortcut help
// called the key Open. The key i is the only key that starts an investigation.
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
  ackGroup,
  escalateGroup,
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
  startHunt,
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

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([GROUP]));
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

function renderAlerts() {
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
}

async function press(key: string) {
  renderAlerts();
  await screen.findByText(GROUP.name);
  flushEffects();
  await act(async () => {
    fireEvent.keyDown(window, { key: 'j' });
  });
  await act(async () => {
    fireEvent.keyDown(window, { key });
  });
}

describe('the open key on a row with no investigation', () => {
  it.each(['Enter', 'o'])('%s opens the group in the drawer and starts nothing', async (key) => {
    await press(key);
    expect(await screen.findByTestId('group-peek-investigate')).toBeInTheDocument();
    flushEffects();
    expect(getRepresentative).not.toHaveBeenCalled();
    expect(startHunt).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: i starts the investigation', async () => {
    vi.mocked(startHunt).mockResolvedValue('inv-9' as never);
    await press('i');
    await waitFor(() => expect(getRepresentative).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(startHunt).toHaveBeenCalledWith('rep'));
  });
});

// Review of the bar 2026-12-19, finding 8: with a highlighted row, Enter on a
// control of the bulk bar opened the drawer of the row and did not press the
// control. A key on a control outside the row belongs to the control.
describe('a key on a control outside the highlighted row', () => {
  it.each(['Enter', 'o', 'a', 'e', 'i', 'x'])('%s on a button of the page leaves the row alone', async (key) => {
    renderAlerts();
    await screen.findByText(GROUP.name);
    flushEffects();
    await act(async () => {
      fireEvent.keyDown(window, { key: 'j' });
    });
    const control = screen.getByRole('button', { name: 'Hide acknowledged' });
    control.focus();
    let event: KeyboardEvent | null = null;
    await act(async () => {
      event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
      control.dispatchEvent(event);
    });
    flushEffects();
    expect(screen.queryByTestId('group-peek-investigate')).toBeNull();
    expect(getRepresentative).not.toHaveBeenCalled();
    expect(vi.mocked(ackGroup)).not.toHaveBeenCalled();
    expect(vi.mocked(escalateGroup)).not.toHaveBeenCalled();
    // The browser presses the button on Enter: the key stays unmarked.
    expect(event!.defaultPrevented).toBe(false);
  });

  it('NEGATIVE CONTROL: j still moves the highlight from a control', async () => {
    renderAlerts();
    await screen.findByText(GROUP.name);
    flushEffects();
    const control = screen.getByRole('button', { name: 'Hide acknowledged' });
    control.focus();
    await act(async () => {
      fireEvent.keyDown(control, { key: 'j' });
    });
    await act(async () => {
      fireEvent.keyDown(window, { key: 'Enter' });
    });
    expect(await screen.findByTestId('group-peek-investigate')).toBeInTheDocument();
  });
});
