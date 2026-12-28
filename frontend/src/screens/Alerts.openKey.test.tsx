// Enter and o open the focused row. They start nothing (review 2026-12-06,
// triage-x1). Enter on an untriaged row posted /hunt while the shortcut help
// called the key Open. The key i is the only key that starts an investigation.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../lib/toast';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertEvent, AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getMe: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getEvent: vi.fn(() => new Promise(() => {})),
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
  RequestTimeoutError,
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
  it.each(['Enter', 'a', 'e'])('%s on a button of the page leaves the row alone', async (key) => {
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

  // Panel 1.6.2, M5: x, o and i did nothing while a button of the page had
  // the focus, and the page did not say why. They write nothing to Security
  // Onion, and a button acts on Enter and Space only.
  it.each(['x', 'o', 'i'])('%s acts on the highlighted row from a button of the page', async (key) => {
    vi.mocked(startHunt).mockResolvedValue('inv-9' as never);
    renderAlerts();
    await screen.findByText(GROUP.name);
    flushEffects();
    await act(async () => {
      fireEvent.keyDown(window, { key: 'j' });
    });
    const control = screen.getByRole('button', { name: 'Hide acknowledged' });
    control.focus();
    await act(async () => {
      fireEvent.keyDown(control, { key });
    });
    flushEffects();
    if (key === 'x') expect(screen.getByRole('checkbox', { name: `Select ${GROUP.name}` })).toBeChecked();
    if (key === 'o') expect(await screen.findByTestId('group-peek-investigate')).toBeInTheDocument();
    if (key === 'i') await waitFor(() => expect(startHunt).toHaveBeenCalledWith('rep'));
  });

  it('j takes the focus to the row, so a and e act there', async () => {
    vi.mocked(ackGroup).mockResolvedValue({ acked: 1, failed: 0, capped: false } as never);
    renderAlerts();
    const name = await screen.findByText(GROUP.name);
    flushEffects();
    const control = screen.getByRole('button', { name: 'Hide acknowledged' });
    control.focus();
    await act(async () => {
      fireEvent.keyDown(control, { key: 'j' });
    });
    expect(document.activeElement).toBe(name.closest('[data-group-key]'));
    // The second key goes to the element that has the focus, as in a browser.
    await act(async () => {
      fireEvent.keyDown(document.activeElement!, { key: 'a' });
    });
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });

  it.each(['menu', 'dialog', 'listbox'])('a key inside an open %s leaves the rows alone', async (role) => {
    renderAlerts();
    await screen.findByText(GROUP.name);
    flushEffects();
    const popup = document.createElement('div');
    popup.setAttribute('role', role);
    const item = document.createElement('button');
    popup.appendChild(item);
    document.body.appendChild(popup);
    try {
      item.focus();
      await act(async () => {
        fireEvent.keyDown(item, { key: 'ArrowDown' });
      });
      expect(document.activeElement).toBe(item);
      await act(async () => {
        fireEvent.keyDown(window, { key: 'x' });
      });
      expect(screen.getByRole('checkbox', { name: `Select ${GROUP.name}` })).not.toBeChecked();
      // With a row highlighted, a letter key of the popup is not for the row.
      await act(async () => {
        fireEvent.keyDown(window, { key: 'j' });
      });
      item.focus();
      await act(async () => {
        fireEvent.keyDown(item, { key: 'x' });
      });
      expect(screen.getByRole('checkbox', { name: `Select ${GROUP.name}` })).not.toBeChecked();
    } finally {
      popup.remove();
    }
  });

  it('leaves a key that another layer handled', async () => {
    renderAlerts();
    const name = await screen.findByText(GROUP.name);
    flushEffects();
    const stop = (e: KeyboardEvent) => e.preventDefault();
    document.body.addEventListener('keydown', stop);
    try {
      await act(async () => {
        fireEvent.keyDown(document.body, { key: 'j' });
      });
    } finally {
      document.body.removeEventListener('keydown', stop);
    }
    expect(document.activeElement).not.toBe(name.closest('[data-group-key]'));
  });
});

// Wave review of the 1.6.2 panel: j highlighted row 1, the arrow of row 2 got
// the focus, and i started an investigation of row 1. The highlighted row can
// be out of view, so a key inside another row acts on no row.
describe('a key inside a row without the highlight', () => {
  const OTHER: AlertGroup = { ...GROUP, id: 'es-2', name: 'Example Second Detection' };

  async function highlightFirst() {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([GROUP, OTHER]));
    vi.mocked(startHunt).mockResolvedValue('inv-9' as never);
    vi.mocked(ackGroup).mockResolvedValue({ acked: 1, failed: 0, capped: false } as never);
    renderAlerts();
    await screen.findByText(OTHER.name);
    flushEffects();
    await act(async () => {
      fireEvent.keyDown(window, { key: 'j' });
    });
    expect(document.activeElement).toBe(rowOf(GROUP));
  }
  const rowOf = (g: AlertGroup) => screen.getByText(g.name).closest('[data-group-key]') as HTMLElement;
  const arrowOf = (g: AlertGroup) => screen.getByRole('button', { name: `Show the events of ${g.name}` });

  function expectNoRowActed() {
    expect(screen.queryByTestId('group-peek-investigate')).toBeNull();
    expect(getRepresentative).not.toHaveBeenCalled();
    expect(startHunt).not.toHaveBeenCalled();
    expect(ackGroup).not.toHaveBeenCalled();
    expect(escalateGroup).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).toBeNull();
    for (const g of [GROUP, OTHER]) {
      expect(screen.getByRole('checkbox', { name: `Select ${g.name}` })).not.toBeChecked();
    }
  }

  it.each(['x', 'o', 'i', 'a', 'e', 'Enter'])('%s on the arrow of another row acts on no row', async (key) => {
    await highlightFirst();
    const arrow = arrowOf(OTHER);
    arrow.focus();
    const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
    await act(async () => {
      arrow.dispatchEvent(event);
    });
    flushEffects();
    expectNoRowActed();
    expect(event.defaultPrevented).toBe(false);
  });

  // A press of the mouse on a row gives the row the focus and leaves the
  // highlight where it is.
  it.each(['x', 'o', 'i', 'a', 'e', 'Enter'])('%s on the body of another row acts on no row', async (key) => {
    await highlightFirst();
    rowOf(OTHER).focus();
    await act(async () => {
      fireEvent.keyDown(rowOf(OTHER), { key });
    });
    flushEffects();
    expectNoRowActed();
  });

  it('NEGATIVE CONTROL: i on the arrow of the highlighted row investigates that row', async () => {
    await highlightFirst();
    arrowOf(GROUP).focus();
    await act(async () => {
      fireEvent.keyDown(arrowOf(GROUP), { key: 'i' });
    });
    await waitFor(() => expect(getRepresentative).toHaveBeenCalledTimes(1));
    expect(JSON.stringify(vi.mocked(getRepresentative).mock.calls[0])).toContain(GROUP.name);
  });

  it('NEGATIVE CONTROL: j from the arrow of another row still moves the highlight', async () => {
    await highlightFirst();
    arrowOf(OTHER).focus();
    await act(async () => {
      fireEvent.keyDown(arrowOf(OTHER), { key: 'j' });
    });
    expect(document.activeElement).toBe(rowOf(OTHER));
    await act(async () => {
      fireEvent.keyDown(document.activeElement!, { key: 'i' });
    });
    await waitFor(() => expect(getRepresentative).toHaveBeenCalledTimes(1));
    expect(JSON.stringify(vi.mocked(getRepresentative).mock.calls[0])).toContain(OTHER.name);
  });
});

// Panel 1.6.2, M21: the drawer of a group with no verdict had no Acknowledge,
// and the key a did nothing there and said nothing.
describe('the key a in the drawer of a group with no verdict', () => {
  const event = (o: Partial<AlertEvent> = {}): AlertEvent => ({
    id: 'ev-1',
    src: '192.0.2.10',
    dst: '198.51.100.7',
    port: 8443,
    host: 'sensor-a',
    ts: '2026-12-20T10:00:00Z',
    ...o,
  });
  const second = { ...GROUP, id: 'es-2', name: 'Second Rule', count: 2 };

  /** The drawer of the first group, with its events on screen. */
  async function openPeek(groups: AlertGroup[] = [GROUP]) {
    vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event()]);
    vi.mocked(ackGroup).mockResolvedValue({ acked: 16, failed: 0, capped: false } as never);
    await press('o');
    await screen.findByTestId('group-peek');
    await screen.findByTestId('peek-event');
    flushEffects();
  }
  const key = async (init: KeyboardEventInit, target: Element | Window = window) => {
    await act(async () => {
      fireEvent.keyDown(target, init);
    });
    flushEffects();
  };

  it('acknowledges the group one time', async () => {
    await openPeek();
    await key({ key: 'a' });
    expect(ackGroup).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ackGroup).mock.calls[0][0].name).toBe(GROUP.name);
    // The answer reads the events again: their state changed.
    await waitFor(() => expect(getAlertGroupEvents).toHaveBeenCalledTimes(2));
  });

  it('writes nothing for a held key, and nothing for g and then a', async () => {
    await openPeek();
    await key({ key: 'a', repeat: true });
    await key({ key: 'g' });
    await key({ key: 'a' });
    expect(ackGroup).not.toHaveBeenCalled();
    // Another key ends the chord, so the next a is the key of the drawer.
    await key({ key: 'g' });
    await key({ key: 'x' });
    await key({ key: 'a' });
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });

  it('writes nothing while the first write is on its way', async () => {
    await openPeek();
    vi.mocked(ackGroup).mockReturnValue(new Promise(() => {}));
    await key({ key: 'a' });
    await key({ key: 'a' });
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });

  // A write with no answer keeps its mark until a read of the list shows it.
  // The mark held the button and the key, and no read ever shows a write that
  // failed or a write on an uncounted group.
  it.each([
    ['a counted group', 0],
    ['an uncounted group', null],
  ])('takes a second press after a write with no answer on %s', async (_, ackedCount) => {
    await openPeek([{ ...GROUP, ackedCount, escalatedCount: ackedCount }]);
    vi.mocked(ackGroup).mockRejectedValueOnce(new RequestTimeoutError(90_000));
    await key({ key: 'a' });
    expect(await screen.findByText(/^No answer yet for the acknowledge/)).toBeTruthy();
    expect(within(screen.getByTestId('group-peek')).getByTestId('group-ack-mark').getAttribute('data-state')).toBe('pending');
    expect(screen.getByTestId('group-peek-ack')).toBeEnabled();
    await key({ key: 'a' });
    expect(ackGroup).toHaveBeenCalledTimes(2);
  });

  it('holds the button and the band of each write until its own answer', async () => {
    const answers: Array<(r: unknown) => void> = [];
    await openPeek([GROUP, second]);
    vi.mocked(ackGroup).mockImplementation(() => new Promise((r) => answers.push(r as never)) as never);
    await key({ key: 'a' });
    await key({ key: 'j' });
    expect(screen.getByTestId('group-peek-title').textContent).toBe(second.name);
    expect(screen.getByTestId('group-peek-ack')).toBeEnabled();
    await key({ key: 'a' });
    expect(ackGroup).toHaveBeenCalledTimes(2);
    expect(screen.getByText('Security Onion acknowledges up to 18 alerts in 2 alert groups.')).toBeTruthy();
    await act(async () => answers[0]({ acked: 16, failed: 0, capped: false }));
    flushEffects();
    expect(screen.getByText('Security Onion acknowledges up to 2 alerts in 1 alert group.')).toBeTruthy();
    expect(screen.getByTestId('group-peek-ack')).toBeDisabled();
  });

  it('says why it writes nothing when no alert is open', async () => {
    await openPeek([{ ...GROUP, ackedCount: 16, escalatedCount: 0 }]);
    await key({ key: 'a' });
    expect(ackGroup).not.toHaveBeenCalled();
    expect(await screen.findByText(/^Every alert of this alert group is already acknowledged/)).toBeTruthy();
  });

  it('leaves the group alone while a document is open over it', async () => {
    await openPeek([GROUP, second]);
    fireEvent.click(screen.getByRole('button', { name: /2026-12-20 10:00:00/ }));
    await waitFor(() => expect(screen.getAllByRole('dialog')).toHaveLength(2));
    flushEffects();
    await key({ key: 'a' });
    await key({ key: 'j' });
    expect(ackGroup).not.toHaveBeenCalled();
    expect(screen.getByTestId('group-peek-title').textContent).toBe(GROUP.name);
    // Escape closes the document, and the drawer of the group stays.
    await key({ key: 'Escape' });
    expect(screen.getAllByRole('dialog')).toHaveLength(1);
    expect(screen.getByTestId('group-peek-title').textContent).toBe(GROUP.name);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5));
    });
    await key({ key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  // The index of this detection cannot search the flag, so no read of the list
  // shows the write, and the mark of the write stays on the group.
  it('acknowledges again after new alerts of an uncounted group arrive', async () => {
    const intervals = vi.spyOn(window, 'setInterval');
    try {
      const uncounted = { ...GROUP, ackedCount: null, escalatedCount: null };
      await openPeek([uncounted]);
      await key({ key: 'a' });
      const ack = await screen.findByTestId('group-peek-ack');
      await waitFor(() => expect(ack).toBeEnabled());
      vi.mocked(getAlerts).mockResolvedValue(queueOf([{ ...uncounted, id: 'es-9', count: 18 }]));
      const poll = intervals.mock.calls.filter((c) => c[1] === 10000).pop();
      await act(async () => {
        (poll![0] as () => void)();
      });
      await waitFor(() => expect(screen.getByTestId('group-peek-ack').textContent).toContain('18 alerts'));
      flushEffects();
      expect(screen.getByTestId('group-peek-ack')).toBeEnabled();
      await key({ key: 'a' });
      expect(ackGroup).toHaveBeenCalledTimes(2);
    } finally {
      intervals.mockRestore();
    }
  });

  it('NEGATIVE CONTROL: a writes nothing in the drawer of an investigation', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([{ ...GROUP, invId: 'inv-1', verdict: 'false_positive' }]));
    await press('o');
    await screen.findByRole('dialog');
    flushEffects();
    await key({ key: 'a' });
    expect(ackGroup).not.toHaveBeenCalled();
  });
});
