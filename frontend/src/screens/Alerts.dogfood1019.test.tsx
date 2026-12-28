// Dogfood 2026-10-19 (R2), the Alerts screen.
//
// R2-D7, R2-I1: an event acknowledge showed no result, and a timeout left a
// red toast and the selection. R2-D16: the bulk bar left the view. R2-D8,
// R2-I2: the escalate confirm promised cases that one press does not open.
// R2-D15: a second press wore a green check and named no case. R2-D18: the
// event checkbox had no name. R2-D20, R2-I8: the empty list offered a window
// that was empty too. R2-D17: times without a date or a zone.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { SelectionBarProvider, SelectionBarSlot } from '../components/SelectionBar';
import type { AlertEvent, AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getAlertsEmptyReason: vi.fn(() => new Promise(() => {})),
    getMe: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(() => new Promise(() => {})),
    getRepresentative: vi.fn(),
    startHunt: vi.fn(),
    ackGroup: vi.fn(),
    ackEvents: vi.fn(),
    escalateGroup: vi.fn(),
    assignAlert: vi.fn(),
    startAutoTriage: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    stopAutoTriage: vi.fn(),
    listSavedViews: vi.fn(),
  };
});

import {
  RequestTimeoutError,
  SO_WRITE_TIMEOUT_MS,
  WRITE_TIMEOUT_NOTE,
  ackEvents,
  ackGroup,
  escalateGroup,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getMe,
  listSavedViews,
} from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { ago } from '../lib/timeRange';
import {
  ACK_CAP,
  Alerts,
  COUNTS_UNKNOWN,
  ESCALATE_CAP,
  ackButtonOffReason,
  analystHint,
  bulkAckMessage,
  escalateConfirmText,
  pressPlan,
  utcBound,
} from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

const NAME = 'ET TOR Known Tor Exit Node Traffic group 46';

const mkGroup = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'es-1',
  name: NAME,
  kind: 'suricata',
  sev: 'high',
  count: 2,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
  ackedCount: 0,
  escalatedCount: 0,
  ...o,
});

/** An event a few hours old: the seed moves with the clock. */
const mkEvent = (id: string, dst: string, hoursAgo = 3): AlertEvent => ({
  id,
  src: '192.0.2.10',
  dst,
  host: 'sensor',
  sev: 'high',
  ts: new Date(Date.now() - hoursAgo * 3_600_000).toISOString(),
  ago: `${hoursAgo}h`,
});

let intervalSpy: { mock: { calls: unknown[][] }; mockRestore: () => void };

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup()]));
  vi.mocked(getAlertGroupEvents).mockResolvedValue([
    mkEvent('ev-1', '198.51.100.11'),
    mkEvent('ev-2', '198.51.100.12', 5),
  ]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({
    active: false,
    total: 0,
    hunted: 0,
    skipped: 0,
    failed: 0,
  } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  vi.mocked(ackEvents).mockReset();
  intervalSpy = vi.spyOn(window, 'setInterval');
});

afterEach(() => {
  intervalSpy.mockRestore();
});

function renderAlerts(path = '/alerts') {
  return render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
}

/** Expand the group and wait for its event rows. */
async function expandGroup() {
  await screen.findByText(NAME);
  fireEvent.click(screen.getByText(NAME));
  await waitFor(() =>
    expect(screen.getAllByRole('checkbox', { name: /^Select the event at / })).toHaveLength(2),
  );
}

/** The tone of the toast that holds `text`: its icon carries the tint. */
function toneOf(el: HTMLElement): 'success' | 'danger' | 'info' {
  const toast = el.closest('[role="status"]') as HTMLElement;
  if (toast.querySelector('.text-success')) return 'success';
  if (toast.querySelector('.text-danger')) return 'danger';
  return 'info';
}

const timedOut = () => new RequestTimeoutError(SO_WRITE_TIMEOUT_MS, WRITE_TIMEOUT_NOTE);

describe('the event checkbox has a name (R2-D18)', () => {
  it('names each event box after the time of its event', async () => {
    renderAlerts();
    await expandGroup();
    const boxes = screen.getAllByRole('checkbox', { name: /^Select the event at / });
    expect(boxes[0].getAttribute('aria-label')).toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/);
  });
});

describe('an event acknowledge reports its result (R2-D7, R2-I1)', () => {
  it('toasts the count it wrote and clears the selection', async () => {
    vi.mocked(ackEvents).mockResolvedValue({ acked: 2, failed: 0, total: 2, capped: false });
    renderAlerts();
    await expandGroup();
    screen.getAllByRole('checkbox', { name: /^Select the event at / }).forEach((b) => fireEvent.click(b));
    const strip = await screen.findByTestId('list-toolbar-selection');
    fireEvent.click(within(strip).getByRole('button', { name: 'Acknowledge 2 events' }));
    // Each id goes with the time of its row, so the write searches near it
    // (Fable review of round 2, lane 2).
    await waitFor(() =>
      expect(ackEvents).toHaveBeenCalledWith(['ev-1', 'ev-2'], {
        'ev-1': expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/),
        'ev-2': expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/),
      }),
    );

    const msg = await screen.findByText('Acknowledged 2 events.');
    expect(toneOf(msg)).toBe('success');
    await waitFor(() => expect(screen.queryByTestId('list-toolbar-selection')).toBeNull());
  });

  it('names the events that Security Onion already held acknowledged', async () => {
    // The server reads the state first and sends no second write (real grid, 2026-12-21).
    vi.mocked(ackEvents).mockResolvedValue({ acked: 0, failed: 0, total: 0, capped: false, already_acked: 2 });
    renderAlerts();
    await expandGroup();
    screen.getAllByRole('checkbox', { name: /^Select the event at / }).forEach((b) => fireEvent.click(b));
    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge 2 events' }));
    const msg = await screen.findByText('2 events were already acknowledged in Security Onion. soc-ai wrote nothing.');
    expect(toneOf(msg)).toBe('info');
  });

  it('says how many failed on a 200 that holds a failure, and keeps the selection', async () => {
    vi.mocked(ackEvents).mockResolvedValue({ acked: 1, failed: 1, total: 2, capped: false });
    renderAlerts();
    await expandGroup();
    screen.getAllByRole('checkbox', { name: /^Select the event at / }).forEach((b) => fireEvent.click(b));
    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge 2 events' }));

    const msg = await screen.findByText(/soc-ai acknowledged 1 of 2 events\. The acknowledge of 1 event failed\./);
    expect(toneOf(msg)).toBe('danger');
    expect(screen.getByTestId('list-toolbar-selection')).toBeTruthy();
  });

  it('on a timeout says the write can still complete, reads the list again and clears the selection', async () => {
    vi.mocked(ackEvents).mockRejectedValue(timedOut());
    renderAlerts();
    await expandGroup();
    const reads = vi.mocked(getAlerts).mock.calls.length;
    fireEvent.click(screen.getAllByRole('checkbox', { name: /^Select the event at / })[0]);
    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge 1 event' }));

    const msg = await screen.findByText(
      'No answer yet for the acknowledgement of 1 event. The request did not return in 90 s. ' +
        'The grid is slow. The change can still complete. Check the row in a minute.',
    );
    expect(toneOf(msg)).toBe('info');
    await waitFor(() => expect(screen.queryByTestId('list-toolbar-selection')).toBeNull());
    await waitFor(() => expect(vi.mocked(getAlerts).mock.calls.length).toBeGreaterThan(reads));
  });

  it('NEGATIVE CONTROL: a refusal stays red and keeps the selection', async () => {
    vi.mocked(ackEvents).mockRejectedValue(new Error('grid unavailable'));
    renderAlerts();
    await expandGroup();
    fireEvent.click(screen.getAllByRole('checkbox', { name: /^Select the event at / })[0]);
    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge 1 event' }));
    const msg = await screen.findByText('The result of the acknowledge of the selected events is not known. grid unavailable.');
    expect(toneOf(msg)).toBe('danger');
    expect(screen.getByTestId('list-toolbar-selection')).toBeTruthy();
  });

  it('acknowledges one event from its own row', async () => {
    vi.mocked(ackEvents).mockResolvedValue({ acked: 1, failed: 0, total: 1, capped: false });
    renderAlerts();
    await expandGroup();
    const rowAcks = screen.getAllByRole('button', { name: /^Acknowledge the event at / });
    expect(rowAcks).toHaveLength(2);
    fireEvent.click(rowAcks[0]);
    // The Ack of a row sends the time of its event, so the write searches
    // two days and not 365 (Fable review of round 2, lane 2).
    await waitFor(() =>
      expect(ackEvents).toHaveBeenCalledWith(['ev-1'], { 'ev-1': expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/) }),
    );
    expect(await screen.findByText('Acknowledged 1 event.')).toBeTruthy();
    // The row says it is done and takes no second press.
    const done = await screen.findByRole('button', { name: /^Acknowledged the event at / });
    expect((done as HTMLButtonElement).disabled).toBe(true);
    // No selection was made, so no bulk bar opens.
    expect(screen.queryByTestId('list-toolbar-selection')).toBeNull();
  });
});

describe('the bulk bar stays in view (R2-D16)', () => {
  // The strip stuck to the top of the page. The one bar at the bottom of the
  // window now holds the selection, so it is in view at each place of the
  // page (bulk-chat round 2).
  it('puts the selection in the bar at the bottom of the window, out of the page', async () => {
    render(
      <ToastProvider>
        <SelectionBarProvider>
          <MemoryRouter initialEntries={['/alerts']}>
            <ShellProvider>
              <main data-testid="page">
                <Alerts />
              </main>
            </ShellProvider>
          </MemoryRouter>
          <SelectionBarSlot />
        </SelectionBarProvider>
      </ToastProvider>,
    );
    await screen.findByText(NAME);
    fireEvent.click(screen.getByRole('checkbox', { name: `Select ${NAME}` }));
    const strip = await screen.findByTestId('list-toolbar-selection');
    expect(screen.getByTestId('selection-bar-slot')).toContainElement(strip);
    expect(screen.getByTestId('page')).not.toContainElement(strip);
    // NEGATIVE CONTROL: the toolbar holds no sticky strip.
    expect(screen.getByTestId('alerts-toolbar').className).not.toContain('sticky');
  });
});

describe('the escalate confirm states what one press does (R2-D8, R2-I2)', () => {
  async function openConfirm() {
    renderAlerts();
    await screen.findByText(NAME);
    return waitFor(
      () => {
        fireEvent.keyDown(window, { key: 'j' });
        fireEvent.keyDown(window, { key: 'e' });
        return screen.getByTestId('escalate-confirm');
      },
      { timeout: 5000 },
    );
  }

  it('caps the cases at the per-press cap and says a further press opens the rest', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ count: 51 })]));
    const dialog = await openConfirm();
    expect(dialog.textContent).toContain(
      `Open one Security Onion case for each pair of machines and attach 25 of the 51 alerts of ${NAME}.`,
    );
    expect(dialog.textContent).toContain('26 alerts stay for another press.');
    // The fold holds the cap and the earlier case (visual dogfood, AL-04).
    fireEvent.click(within(dialog).getByRole('button', { name: 'Details' }));
    expect(dialog.textContent).toContain('One press takes at most 25 alerts. Press Escalate again for the other alerts.');
    expect(dialog.textContent).toContain('soc-ai looks for an earlier case of each pair on the newest 500 alerts of the rule. It also looks at its cases of the last 30 days. When the case is open, the alerts go on it.');
    expect(within(dialog).getByRole('button', { name: 'Open cases for 25 alerts' })).toBeTruthy();
  });

  it('counts only the alerts still to write when Hide acknowledged is off', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([mkGroup({ count: 1531, ackedCount: 1520, escalatedCount: 4 })]),
    );
    const dialog = await openConfirm();
    expect(dialog.textContent).toContain(`Open one Security Onion case for each pair of machines and attach 11 of the 1,531 alerts of ${NAME}.`);
    expect(dialog.textContent).toContain('4 alerts are already on a case.1,516 alerts are already acknowledged.');
    expect(dialog.textContent).not.toMatch(/another press/);
    expect(within(dialog).getByRole('button', { name: 'Open cases for 11 alerts' })).toBeTruthy();
  });

  it('says a group already on a case opens no case, and offers no write', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([mkGroup({ count: 1, ackedCount: 1, escalatedCount: 1 })]),
    );
    const dialog = await openConfirm();
    expect(dialog.textContent).toContain(`The alert of ${NAME} is already on a case.soc-ai opens no case.`);
    expect(within(dialog).queryByRole('button', { name: /^Open/ })).toBeNull();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(screen.queryByTestId('escalate-confirm')).toBeNull();
    expect(escalateGroup).not.toHaveBeenCalled();
  });

  it('says "at most" where the grid cannot count the handled alerts', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([mkGroup({ count: 16, ackedCount: null, escalatedCount: null })]),
    );
    const dialog = await openConfirm();
    expect(dialog.textContent).toContain(
      `Open one Security Onion case for each pair of machines and attach at most 16 of the 16 alerts of ${NAME}.`,
    );
    fireEvent.click(within(dialog).getByRole('button', { name: 'Details' }));
    expect(dialog.textContent).toContain('soc-ai skips an alert that is already acknowledged or on a case.');
    expect(within(dialog).getByRole('button', { name: 'Open cases for at most 16 alerts' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a small open group states no count of handled alerts and no cap', () => {
    const g = mkGroup({ count: 1, verdict: 'true_positive' });
    expect(escalateConfirmText([g], pressPlan([g], [g], ESCALATE_CAP))).toEqual({
      lines: [`Open 1 Security Onion case for the alert of ${NAME}.`],
      details: [
        'soc-ai looks for an earlier case of each pair on the newest 500 alerts of the rule. It also looks at its cases of the last 30 days. When the case is open, the alerts go on it.',
      ],
    });
  });
});

describe('the acknowledge button states what one press does (R2-D8)', () => {
  it('plans per group against the server caps', () => {
    const big = mkGroup({ count: 500 });
    const small = mkGroup({ name: 'Other', count: 30, ackedCount: 10 });
    expect(pressPlan([big, small], [big, small], ACK_CAP)).toMatchObject({
      total: 530,
      press: 199 + 20,
      rest: 301,
      upTo: false,
    });
    // A group not on the page has no count to plan with.
    expect(pressPlan([{ name: 'X', kind: 'suricata' }], [big], ESCALATE_CAP)).toBeNull();
  });
});

describe('a second press says what remains (R2-D15)', () => {
  async function pressKey(key: 'a' | 'e') {
    renderAlerts();
    await screen.findByText(NAME);
    if (key === 'a') {
      await waitFor(() => {
        fireEvent.keyDown(window, { key: 'j' });
        fireEvent.keyDown(window, { key: 'a' });
        expect(ackGroup).toHaveBeenCalled();
      });
      return;
    }
    const dialog = await waitFor(
      () => {
        fireEvent.keyDown(window, { key: 'j' });
        fireEvent.keyDown(window, { key: 'e' });
        return screen.getByTestId('escalate-confirm');
      },
      { timeout: 5000 },
    );
    fireEvent.click(within(dialog).getByRole('button', { name: /^Open/ }));
  }

  it('an ack that wrote nothing names the acknowledged alerts and wears no check', async () => {
    vi.mocked(ackGroup).mockResolvedValue({
      acked: 0,
      failed: 0,
      total: 0,
      capped: false,
      already_acked: 2,
      remaining: 0,
    });
    await pressKey('a');
    const msg = await screen.findByText(`The 2 alerts of ${NAME} are already acknowledged. soc-ai wrote nothing.`);
    expect(toneOf(msg)).toBe('info');
  });

  it('an escalate that opened nothing names the case and links it', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 0,
      failed: 0,
      total: 0,
      capped: false,
      already_escalated: 1,
      already_acked: 0,
      existing_cases: [{ id: 'case-tor-1', url: 'https://so.example.test/#/case/case-tor-1' }],
    });
    await pressKey('e');
    const msg = await screen.findByText(`The alert of ${NAME} is already on case case-tor-1. soc-ai opened no case.`);
    expect(toneOf(msg)).toBe('info');
    expect(screen.getByRole('link', { name: 'Open case case-tor-1' }).getAttribute('href')).toBe(
      'https://so.example.test/#/case/case-tor-1',
    );
  });

  it('NEGATIVE CONTROL: an escalate that opened a case keeps the check', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 2, failed: 0, total: 2, capped: false });
    await pressKey('e');
    const msg = await screen.findByText(`soc-ai opened 2 cases for ${NAME}.`);
    expect(toneOf(msg)).toBe('success');
  });

});

describe('a bulk ack of several groups says which wrote nothing (R2-D15)', () => {
  const r = (o: Partial<import('../lib/api').AckGroupResult>) => ({
    acked: 0,
    failed: 0,
    total: 0,
    capped: false,
    already_acked: 0,
    remaining: 0,
    ...o,
  });
  const a = mkGroup({ name: 'A' });
  const b = mkGroup({ name: 'B' });

  it('says nothing was written when no group wrote, with no check', () => {
    expect(bulkAckMessage([{ g: a, r: r({ already_acked: 3 }) }, { g: b, r: r({ already_acked: 2 }) }], 0, 0)).toEqual([
      '5 alerts of the 2 alert groups are already acknowledged. soc-ai wrote nothing.',
      'info',
    ]);
    expect(bulkAckMessage([{ g: a, r: r({ already_acked: 1 }) }, { g: b, r: r({}) }], 0, 0)[0]).toBe(
      '1 alert of the 2 alert groups is already acknowledged. soc-ai wrote nothing.',
    );
  });

  it('keeps the groups that wrote apart from the groups that did not', () => {
    expect(bulkAckMessage([{ g: a, r: r({ acked: 4, total: 4 }) }, { g: b, r: r({ already_acked: 2 }) }], 0, 0)).toEqual([
      'Acknowledged 4 alerts across 1 alert group · 1 alert group already acknowledged',
      'success',
    ]);
  });

  it('NEGATIVE CONTROL: a failed group still reads as a failure', () => {
    const [text, tone] = bulkAckMessage([{ g: a, r: r({ acked: 4, total: 4 }) }], 1, 0);
    expect(text).toMatch(/1 alert group failed\. The failed alert groups stay selected\./);
    expect(tone).toBe('danger');
  });

  // Review 2026-12-12, round 3: the red toast of a press with a failed write
  // joined whole sentences with the old fragment tail, " · 4 alerts left.
  // Press again to continue", with no final stop.
  it('states the tail of a press with a failed write as sentences', () => {
    const [text, tone] = bulkAckMessage(
      [
        { g: a, r: r({ failed: 5, total: 5, remaining: 4, capped: true }) },
        { g: b, r: r({ acked: 3, failed: 2, total: 5, already_acked: 2 }) },
      ],
      0,
      1,
    );
    expect(tone).toBe('danger');
    expect(text).not.toContain(' · ');
    expect(text).toMatch(/1 alert group did not answer yet\. 2 alerts already acknowledged in Security Onion\. /);
    expect(text.endsWith('4 alerts left. Press again to continue.')).toBe(true);
  });
});

describe('the empty list offers the window the probe found (R2-D20, R2-I8)', () => {
  const byRange = (rows: Record<string, AlertGroup[]>) =>
    vi.mocked(getAlerts).mockImplementation((q) => Promise.resolve(queueOf(rows[q?.range ?? ''] ?? [])));

  it('offers the narrowest wider window that holds a detection, with its count', async () => {
    byRange({ '30d': [mkGroup({ name: 'ET OLD Detection' })] });
    renderAlerts('/alerts?range=24h');
    const widen = await screen.findByTestId('alerts-widen');
    expect(widen.textContent).toBe('Show the last 30 days · 1 alert group');
    fireEvent.click(widen);
    expect(await screen.findByText('ET OLD Detection')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: offers no window when no wider window holds a detection', async () => {
    byRange({});
    renderAlerts('/alerts?range=24h');
    await screen.findByText(/No open alert group in this window/);
    await waitFor(() =>
      expect(vi.mocked(getAlerts).mock.calls.some((c) => c[0]?.range === '30d')).toBe(true),
    );
    await act(async () => {});
    expect(screen.queryByTestId('alerts-widen')).toBeNull();
  });

  it('counts only the detections the filters on screen let through', async () => {
    byRange({
      '7d': [mkGroup({ name: 'ET FP Detection', verdict: 'false_positive' })],
      '30d': [
        mkGroup({ name: 'ET FP Detection', verdict: 'false_positive' }),
        mkGroup({ id: 'es-2', name: 'ET TP Detection', verdict: 'true_positive' }),
      ],
    });
    renderAlerts('/alerts?range=24h&verdict=true_positive');
    const widen = await screen.findByTestId('alerts-widen');
    expect(widen.textContent).toBe('Show the last 30 days · 1 alert group');
  });
});

// Round 3, T3: the row states the time in UTC with the label. The tooltip
// states the local time with its zone.
describe('times state the date and the zone (R2-D17)', () => {
  it('dates each event row and names the zone', async () => {
    renderAlerts();
    await expandGroup();
    // The heads of the event rows are caps labels, as the head row above
    // (triage-x15).
    expect(screen.getByTestId('event-head').className).toContain('label-caps');
    const cells = screen.getAllByTestId('event-time');
    expect(cells[0].textContent).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/);
    const title = cells[0].getAttribute('title') ?? '';
    expect(title).toMatch(/^Local time: \d{4}-\d{2}-\d{2} \d{2}:\d{2} \S+$/);
    // Round 3 part 2, P1: the relative time under it states both clocks.
    const rel = cells[0].parentElement?.querySelector('[data-time="relative"]');
    expect(rel?.getAttribute('title')).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\. Local time: .+ \S+$/);
  });

  it('states both clocks in the tooltip of the last seen time of a row', async () => {
    // Round 3 part 2, P1: the tooltip read "2026-11-18 10:08 EST" with no UTC.
    const latestTs = new Date(Date.now() - 60_000).toISOString();
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([mkGroup({ latestTs }), mkGroup({ id: 'es-2', name: 'ET Other Detection' })]),
    );
    renderAlerts();
    const cells = await screen.findAllByTestId('alert-last-seen');
    expect(cells).toHaveLength(2);
    const withTime = cells.find((c) => c.getAttribute('dateTime') === latestTs)!;
    expect(withTime.textContent).toBe('1m ago');
    expect(withTime.getAttribute('title')).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\. Local time: \d{4}-\d{2}-\d{2} \d{2}:\d{2} \S+$/);
    // Negative control: a row with no time on record names no time.
    const without = cells.find((c) => c !== withTime)!;
    expect(without.getAttribute('title')).toBeNull();
  });

  // triage-x11 (review 2026-12-06): the Alerts row printed the label of the
  // server ("93d") and the Investigations row printed ago() ("3mo ago").
  it('prints the age of the last seen time in the form of the Investigations list', async () => {
    const latestTs = new Date(Date.now() - 93 * 86_400_000).toISOString();
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([mkGroup({ latestTs, latest: '93d' }), mkGroup({ id: 'es-2', name: 'ET Other Detection', latest: '5d', latestTs: undefined })]),
    );
    renderAlerts();
    const cells = await screen.findAllByTestId('alert-last-seen');
    const withTime = cells.find((c) => c.getAttribute('dateTime') === latestTs)!;
    expect(withTime.textContent).toBe(ago(latestTs));
    expect(withTime.textContent).not.toBe('93d');
    // NEGATIVE CONTROL: a row with no time keeps the label of the server.
    expect(cells.find((c) => c !== withTime)!.textContent).toBe('5d');
  });

  it('dates both ends of a collapsed run of identical events', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      mkEvent('ev-1', '198.51.100.11', 30),
      mkEvent('ev-2', '198.51.100.11', 40),
      mkEvent('ev-3', '198.51.100.11', 50),
    ]);
    renderAlerts();
    await screen.findByText(NAME);
    fireEvent.click(screen.getByText(NAME));
    const bucket = await screen.findByTestId('event-bucket-row');
    const span = within(bucket).getByTestId('event-time').textContent ?? '';
    // The second end carries its date when the run crosses midnight.
    expect(span).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} to (\d{4}-\d{2}-\d{2} )?\d{2}:\d{2}:\d{2} UTC$/);
    const title = within(bucket).getByTestId('event-time').getAttribute('title') ?? '';
    expect(title).toMatch(/^Local time: \d{4}-\d{2}-\d{2} \d{2}:\d{2} \S+ to \d{4}-\d{2}-\d{2} \d{2}:\d{2} \S+$/);
  });
});

describe('a custom window reaches the API as UTC', () => {
  it('sends each bound with its offset, read in the browser zone', async () => {
    const from = '2026-08-25T00:00';
    const to = '2026-08-26T12:30';
    renderAlerts(`/alerts?range=custom&from=${from}&to=${to}`);
    await screen.findByText(NAME);
    const q = vi.mocked(getAlerts).mock.calls[0][0];
    expect(q?.range).toBe('custom');
    expect(q?.from).toBe(new Date(from).toISOString());
    expect(q?.to).toBe(new Date(to).toISOString());
    expect(q?.from).toMatch(/Z$/);
  });

  it('NEGATIVE CONTROL: a value that does not parse goes as it is', () => {
    expect(utcBound('not-a-time')).toBe('not-a-time');
    expect(utcBound('2026-08-25T04:00:00.000Z')).toBe('2026-08-25T04:00:00.000Z');
  });
});

describe('STE text (items 19 and 20)', () => {
  it('names the index of the detection', () => {
    expect(COUNTS_UNKNOWN).toBe(
      'Security Onion cannot count the acknowledged and escalated alerts of this alert group. ' +
        'The index of these alerts cannot search the flags. Expand the row to see what each event says.',
    );
  });
});

// ── Round 2 (V1-A3, V1-A6) ──────────────────────────────────────────────────

describe('the row names an analyst verdict a newer run hides (V1-A3)', () => {
  const hidden = {
    verdict: 'false_positive' as const,
    conf: 0.8,
    invId: 'INV-NEW',
    analystVerdict: 'true_positive',
    analystBy: 'alice',
    analystInvId: 'INV-OLD',
  };

  it('shows the analyst verdict and opens its run', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup(hidden)]));
    renderAlerts();
    const chip = await screen.findByTestId('analyst-verdict-es-1');
    expect(chip.textContent).toBe('analyst: true positive');
    expect(chip.getAttribute('title')).toBe(
      'alice set the verdict of this alert to true positive on another investigation. Open that investigation.',
    );
  });

  it('NEGATIVE CONTROL: no chip when the pill shows the analyst run', () => {
    expect(analystHint({ ...hidden, analystInvId: 'INV-NEW' }, 'INV-NEW')).toBeNull();
    expect(analystHint({ analystVerdict: null, analystBy: null, analystInvId: null }, 'INV-NEW')).toBeNull();
  });
});

describe('the acknowledge button is off when a press writes nothing (V1-A6)', () => {
  it('NEGATIVE CONTROL: a grid that cannot count keeps the button on', () => {
    const blind = mkGroup({ count: 3, ackedCount: null, escalatedCount: null });
    expect(ackButtonOffReason(pressPlan([blind], [blind], ACK_CAP))).toBeNull();
  });
});

// The acknowledge of the selected groups moved to the bulk bar (bulk plan,
// lane C). Alerts.bulk.test.tsx holds its tests: the label of the server
// plan, the cap of 2,000 alerts and the filter of the page.
