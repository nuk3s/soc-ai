// Write UX on the Alerts console (dogfood 2026-10-01: RL1, RL2, RL7, RL9).
//
// RL2: on a slow grid the client gave up at 20 s and said "Could not escalate"
// while the case landed 60 to 75 s later. The red toast stayed after the row
// was gone. RL1: a group write cleared the group box and left its expanded
// event boxes ticked, under a bar whose group buttons then did nothing. RL7:
// the escalate toast named no case. RL9: the owner avatar released a group with
// no toast and no pending state.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { utcStamp } from '../lib/timeRange';
import type { AlertEvent, AlertGroup } from '../lib/types';
import { WIDE_TABLE_QUERY } from '../lib/useMediaQuery';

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
  assignAlert,
  escalateGroup,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getMe,
  listSavedViews,
} from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';
import { openViewMenu } from '../test/viewMenu';

const mkGroup = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'es-1',
  name: 'NTLM Session Setup',
  kind: 'suricata',
  sev: 'high',
  count: 2,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
  escalatedCount: 0,
  ackedCount: 0,
  ...o,
});
const mkEvent = (id: string, dst: string): AlertEvent => ({
  id,
  src: '192.0.2.10',
  dst,
  host: 'sensor',
  ts: '2026-09-30T00:00:00Z',
});

const TIMEOUT_COPY =
  'The request did not return in 90 s. The grid is slow. The change can still complete. Check the row in a minute.';

let intervalSpy: { mock: { calls: unknown[][] }; mockRestore: () => void };

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup()]));
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({
    active: false,
    total: 0,
    hunted: 0,
    skipped: 0,
    failed: 0,
  } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  intervalSpy = vi.spyOn(window, 'setInterval');
});

afterEach(() => {
  intervalSpy.mockRestore();
});

function renderAlerts() {
  return render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
}

/** The alerts screen's 10 s poll, driven by hand. */
async function poll() {
  const call = intervalSpy.mock.calls.find((c) => c[1] === 10000);
  expect(call).toBeTruthy();
  await act(async () => {
    (call![0] as () => void)();
  });
}

async function pressEscalateKey() {
  await screen.findByText('NTLM Session Setup');
  // The key listener attaches in an effect after the rows paint. On a loaded
  // runner a key pressed in that gap reaches the listener of the previous
  // render, which sees no row, and the press does nothing. The 1.5.3 release
  // run failed here (2026-10-15). So each press repeats until its effect
  // shows: j until the confirm can open, e until the confirm is up. The list
  // holds one row, so a repeated j stays on it, and the screen ignores e
  // while the confirm is open. Every escalate asks first (dogfood
  // 2026-10-06, investigation S2).
  const confirm = await waitFor(
    () => {
      fireEvent.keyDown(window, { key: 'j' });
      fireEvent.keyDown(window, { key: 'e' });
      return screen.getByTestId('escalate-confirm');
    },
    { timeout: 5000 },
  );
  fireEvent.click(within(confirm).getByRole('button', { name: /^Open/ }));
}

const timedOut = () => new RequestTimeoutError(SO_WRITE_TIMEOUT_MS, WRITE_TIMEOUT_NOTE);

describe('a write the console stopped waiting for (RL2)', () => {
  it('says the change may still land, then clears the notice when the poll shows it landed', async () => {
    vi.mocked(escalateGroup).mockRejectedValue(timedOut());
    renderAlerts();
    await pressEscalateKey();

    const notice = await screen.findByText(new RegExp(TIMEOUT_COPY.replace(/\./g, '\\.')));
    expect(notice.textContent).toContain('NTLM Session Setup');
    expect(screen.queryByText(/Could not escalate/)).toBeNull();

    // The case landed late: hide-acknowledged drops the escalated group.
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    await poll();

    await waitFor(() => expect(screen.queryByText(/did not return in 90 s/)).toBeNull());
    expect(screen.getByText('The escalation of NTLM Session Setup is complete.')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: keeps the notice while the poll shows nothing changed', async () => {
    vi.mocked(escalateGroup).mockRejectedValue(timedOut());
    renderAlerts();
    await pressEscalateKey();
    await screen.findByText(/did not return in 90 s/);

    await poll(); // same row, same escalated count
    await act(async () => {});

    expect(screen.getByText(/did not return in 90 s/)).toBeTruthy();
    expect(screen.queryByText(/landed\./)).toBeNull();
  });

  it('NEGATIVE CONTROL: a real refusal still reads as a failure', async () => {
    vi.mocked(escalateGroup).mockRejectedValue(new Error('Security Onion refused the write.'));
    renderAlerts();
    await pressEscalateKey();
    expect(await screen.findByText(/Could not escalate NTLM Session Setup/)).toBeTruthy();
  });

  it('shows a pending line while the escalate is in flight', async () => {
    let finish: (v: unknown) => void = () => {};
    vi.mocked(escalateGroup).mockReturnValue(new Promise((r) => { finish = r; }) as never);
    renderAlerts();
    await pressEscalateKey();

    expect(await screen.findByText('Security Onion opens cases for NTLM Session Setup.')).toBeTruthy();
    await act(async () => {
      finish({ escalated: 1, failed: 0, total: 1, capped: false, cases: [] });
    });
    await waitFor(() =>
      expect(screen.queryByText('Security Onion opens cases for NTLM Session Setup.')).toBeNull(),
    );
  });
});

describe('the escalate toast names its cases (RL7)', () => {
  it('names each case id and links the case in Security Onion', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 2,
      failed: 0,
      total: 2,
      capped: false,
      cases: [
        { id: 'case-a1', url: 'https://so.example.test/#/case/case-a1' },
        { id: 'case-b2', url: null },
      ],
    });
    renderAlerts();
    await pressEscalateKey();

    const text = await screen.findByText(/soc-ai opened 2 cases for NTLM Session Setup: case-a1, case-b2\./);
    expect(text).toBeTruthy();
    const link = screen.getByRole('link', { name: 'Open case case-a1' });
    expect(link.getAttribute('href')).toBe('https://so.example.test/#/case/case-a1');
    // A case with no console URL is named, not linked.
    expect(screen.queryByRole('link', { name: 'Open case case-b2' })).toBeNull();
  });

  it('offers Escalate in the bulk bar, not only on the `e` key', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 1, failed: 0, total: 1, capped: false });
    renderAlerts();
    await screen.findByText('NTLM Session Setup');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select NTLM Session Setup' }));
    const strip = await screen.findByTestId('list-toolbar-selection');
    fireEvent.click(within(strip).getByRole('button', { name: 'Escalate to cases' }));
    // Negative control: the bulk button asks first and writes nothing yet.
    expect(escalateGroup).not.toHaveBeenCalled();
    fireEvent.click(
      within(await screen.findByTestId('escalate-confirm')).getByRole('button', { name: /^Open/ }),
    );
    await waitFor(() => expect(escalateGroup).toHaveBeenCalledTimes(1));
    expect(vi.mocked(escalateGroup).mock.calls[0][0].name).toBe('NTLM Session Setup');
  });
});

describe('a bulk escalate of more than one group', () => {
  const THREE = ['Rule one', 'Rule two', 'Rule three'];
  const one = (id: string, url: string | null = `https://so.example.test/#/case/${id}`) => ({
    escalated: 1,
    failed: 0,
    total: 1,
    capped: false,
    cases: [{ id, url }],
  });

  async function escalateThree() {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf(THREE.map((name, i) => mkGroup({ id: `es-${i}`, name, count: 1 }))),
    );
    renderAlerts();
    for (const name of THREE) fireEvent.click(await screen.findByRole('checkbox', { name: `Select ${name}` }));
    const strip = await screen.findByTestId('list-toolbar-selection');
    fireEvent.click(within(strip).getByRole('button', { name: 'Escalate to cases' }));
    fireEvent.click(
      within(await screen.findByTestId('escalate-confirm')).getByRole('button', { name: /^Open/ }),
    );
    await waitFor(() => expect(escalateGroup).toHaveBeenCalledTimes(3));
  }

  it('states the total, the detection with no case and a link for each case', async () => {
    // Walk 2026-12-22: each group sent its own toast, and the last one hid
    // the case ids of the others.
    vi.mocked(escalateGroup).mockImplementation((g) =>
      Promise.resolve(
        g.name === 'Rule two'
          ? { escalated: 0, failed: 1, total: 1, capped: false, failed_cause: 'grid' as const }
          : one(g.name === 'Rule one' ? 'case-1' : 'case-3'),
      ),
    );
    await escalateThree();
    // Each group takes no more alerts than the confirm stated for it.
    expect(vi.mocked(escalateGroup).mock.calls.map((c) => c[3])).toEqual([1, 1, 1]);
    const text = await screen.findByText(/soc-ai opened 2 cases for 2 alert groups\./);
    expect(text.textContent).toContain(
      'soc-ai opened 2 cases for 2 alert groups. soc-ai opened no case for Rule two. ' +
        'The escalation of 1 alert failed. Security Onion did not accept the escalation. ' +
        'Open Status to see the state of Security Onion.',
    );
    expect(screen.getByRole('link', { name: 'Open case case-1' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Open case case-3' })).toBeTruthy();
  });

  it('names a request that failed, and a case with no link', async () => {
    vi.mocked(escalateGroup).mockImplementation((g) =>
      g.name === 'Rule two' ? Promise.reject(new Error('The request failed.')) : Promise.resolve(one(`c-${g.name.slice(5)}`, null)),
    );
    await escalateThree();
    const text = await screen.findByText(/soc-ai opened 2 cases for 2 alert groups\./);
    expect(text.textContent).toBe(
      'soc-ai opened 2 cases for 2 alert groups. Security Onion holds cases c-one, c-three. ' +
        'Could not escalate Rule two. The request failed.',
    );
  });

  it('states three clean cases in one sentence', async () => {
    vi.mocked(escalateGroup).mockImplementation((g) => Promise.resolve(one(`c-${g.name.slice(5)}`)));
    await escalateThree();
    expect(await screen.findByText('soc-ai opened 3 cases for 3 alert groups.')).toBeTruthy();
    expect(screen.getAllByRole('link', { name: /^Open case c-/ })).toHaveLength(3);
  });
});

describe('a group write clears the event boxes the group ticked (RL1)', () => {
  it('leaves no ticked event and no dead group button after Assign to me', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      mkEvent('ev-1', '198.51.100.11'),
      mkEvent('ev-2', '198.51.100.12'),
    ]);
    vi.mocked(assignAlert).mockResolvedValue({ rule_name: 'NTLM Session Setup', owner: 'me' });
    renderAlerts();
    await screen.findByText('NTLM Session Setup');
    fireEvent.click(screen.getByText('NTLM Session Setup')); // expand
    await waitFor(() => expect(screen.getAllByRole('checkbox').length).toBeGreaterThan(2));

    fireEvent.click(screen.getByRole('checkbox', { name: 'Select NTLM Session Setup' }));
    const strip = await screen.findByTestId('list-toolbar-selection');
    fireEvent.click(within(strip).getByRole('button', { name: 'Assign to me' }));
    await waitFor(() => expect(assignAlert).toHaveBeenCalled());

    await waitFor(() => expect(screen.queryByTestId('list-toolbar-selection')).toBeNull());
    const ticked = screen
      .getAllByRole('checkbox')
      .filter((b) => b.getAttribute('aria-checked') === 'true' || (b as HTMLInputElement).checked);
    expect(ticked).toHaveLength(0);
  });

  it('offers no group action when only events are selected', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([mkEvent('ev-1', '198.51.100.11')]);
    renderAlerts();
    await screen.findByText('NTLM Session Setup');
    fireEvent.click(screen.getByText('NTLM Session Setup'));
    await waitFor(() => expect(screen.getAllByRole('checkbox').length).toBeGreaterThan(2));
    const boxes = screen.getAllByRole('checkbox');
    fireEvent.click(boxes[boxes.length - 1]); // one event, no group

    const strip = await screen.findByTestId('list-toolbar-selection');
    // The event action stays. It acts on the selected events.
    expect(within(strip).getByRole('button', { name: 'Acknowledge 1 event' })).toBeTruthy();
    expect(within(strip).queryByRole('button', { name: 'Assign to me' })).toBeNull();
    expect(within(strip).queryByRole('button', { name: /^Acknowledge$/ })).toBeNull();
    expect(within(strip).queryByRole('button', { name: 'Escalate to cases' })).toBeNull();
  });
});

// The acknowledge of the selected groups moved to the bulk bar (bulk plan,
// lane C). Alerts.bulk.test.tsx holds its tests.
describe('the Alerts page states an open pause of automatic acknowledge', () => {
  const MIN = 60_000;
  const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

  it('shows one line with the words of the jobs row and a link to Status', async () => {
    const since = iso(10 * MIN);
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      active: false,
      total: 0,
      hunted: 0,
      skipped: 0,
      failed: 0,
      inherited_refused: { ack_paused: 10 },
      ack_paused_since: since,
      ack_paused_until: iso(MIN),
      ack_pause_cause: 'grid',
    } as never);
    renderAlerts();
    const line = await screen.findByTestId('alerts-ack-paused');
    expect(line.textContent).toContain(
      `soc-ai paused automatic acknowledge at ${utcStamp(since)}. Security Onion did not accept an acknowledge or did not answer it. ` +
        '10 alerts wait for automatic acknowledge.',
    );
    expect(within(line).getByRole('link', { name: /Open Status/ }).getAttribute('href')).toBe('/operate');
  });

  it('NEGATIVE CONTROL: no open pause, no line', async () => {
    renderAlerts();
    await screen.findByText('NTLM Session Setup');
    await waitFor(() => expect(getAutoTriageStatus).toHaveBeenCalled());
    expect(screen.queryByTestId('alerts-ack-paused')).toBeNull();
  });
});

describe('the owner of a group', () => {
  const open = async (name: string) =>
    fireEvent.click(await screen.findByRole('button', { name: `Show the events of ${name}` }));

  // Panel 1.6.2, U1: the column showed "AN" for analyst1 and for analyst2, and
  // an empty circle for a group with no owner.
  it('states the whole name on the row, so two owners read apart', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([
        mkGroup({ owner: 'analyst1', state: 'owned' }),
        mkGroup({ id: 'es-2', name: 'Rule B', owner: 'analyst2', state: 'in_review' }),
        mkGroup({ id: 'es-3', name: 'Rule C', owner: 'token:ci', state: 'done' }),
        mkGroup({ id: 'es-4', name: 'Rule D' }),
      ]),
    );
    renderAlerts();
    await screen.findByText('Rule D');
    const ownerOf = (id: string) => within(screen.getByTestId(`alert-row-${id}`)).queryByTestId('alert-owner');
    expect(ownerOf('es-1')).toHaveTextContent(/^Owner: analyst1$/);
    expect(ownerOf('es-2')).toHaveTextContent(/^Owner: analyst2$/);
    expect(ownerOf('es-3')).toHaveTextContent(/^Owner: API token ci$/);
    expect(ownerOf('es-4')).toBeNull();
    expect(screen.queryByText('AN')).toBeNull();
    // The name says what the chip Owned said. The other two states keep theirs.
    expect(screen.queryByText('Owned')).toBeNull();
    const states = Array.from(document.querySelectorAll('[data-triage-state]'), (c) => c.textContent);
    expect(states.sort()).toEqual(['Done', 'In review']);
    // The name is plain text. A press on it opens the row and releases nothing.
    fireEvent.click(ownerOf('es-1')!);
    expect(assignAlert).not.toHaveBeenCalled();
  });

  it('lets the compact row wrap when it holds an owner', async () => {
    // Only the wide table keeps the line whole.
    const media = vi.spyOn(window, 'matchMedia').mockImplementation(
      (query: string) =>
        ({ matches: query === WIDE_TABLE_QUERY, media: query, addEventListener: vi.fn(), removeEventListener: vi.fn() }) as unknown as MediaQueryList,
    );
    onTestFinished(() => media.mockRestore());
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([mkGroup({ owner: 'analyst1', state: 'owned', src: '192.0.2.10' }), mkGroup({ id: 'es-2', name: 'Rule B', src: '192.0.2.11' })]),
    );
    renderAlerts();
    await screen.findByText('Rule B');
    openViewMenu();
    fireEvent.click(screen.getByRole('button', { name: /^Compact/ }));
    const line = (id: string) => within(screen.getByTestId(`alert-row-${id}`)).getByTestId('group-who');
    expect(line('es-1').className).not.toContain('flex-nowrap');
    expect(line('es-2').className).toContain('flex-nowrap');
  });

  it('holds Release while the write is on its way, and toasts the outcome (RL9)', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ owner: 'me', state: 'owned' })]));
    let finish: (v: unknown) => void = () => {};
    vi.mocked(assignAlert).mockReturnValue(new Promise((r) => { finish = r; }) as never);
    renderAlerts();
    await open('NTLM Session Setup');
    const release = await screen.findByRole('button', { name: 'Release NTLM Session Setup' });
    fireEvent.click(release);

    expect(release).toBeDisabled();
    expect(within(release).getByTestId('button-spinner')).toBeTruthy();
    expect(assignAlert).toHaveBeenCalledTimes(1);
    expect(assignAlert).toHaveBeenCalledWith('NTLM Session Setup', true, undefined, 'me');

    await act(async () => {
      finish({ rule_name: 'NTLM Session Setup', owner: null });
    });
    expect(await screen.findByText('Released NTLM Session Setup.')).toBeTruthy();
    expect(release).toBeEnabled();
  });
});
