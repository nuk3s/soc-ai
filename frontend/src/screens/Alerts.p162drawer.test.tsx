// The drawer, the writes, the owner and the keyboard of Alerts (visual
// dogfood of 2026-12-25, lane alerts-drawer).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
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
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
  };
});
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import {
  ApiError,
  ackEvents,
  ackGroup,
  assignAlert,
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
import { ShellProvider } from '../shell/ShellContext';
import { Alerts, GroupPeek } from './Alerts';

const group = (n: number, over: Partial<AlertGroup> = {}): AlertGroup => ({
  id: `es-${n}`,
  name: `Rule ${n}`,
  kind: 'suricata',
  sev: 'high',
  count: 10 - n,
  verdict: 'untriaged',
  conf: null,
  latest: '1m',
  inherited: false,
  events: [],
  ackedCount: 0,
  ...over,
});
const judged = (n: number, over: Partial<AlertGroup> = {}) =>
  group(n, { invId: `inv-${n}`, verdict: 'false_positive', conf: 0.9, ...over });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'analyst1', role: 'analyst', status: '' });
  vi.mocked(getInvestigations).mockResolvedValue([]);
  vi.mocked(getRepresentative).mockResolvedValue({ alert_id: 'rep', reason: 'x' } as never);
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({ es: { ok: true, detail: '' }, llm: { ok: true, detail: '' } } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  for (const fn of Object.values(bulk)) fn.mockReset();
});

async function open(groups: AlertGroup[], url = '/alerts') {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[url]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await waitFor(() => expect(rowOf(groups[groups.length - 1].name)).toBeTruthy());
  flushEffects();
}
const rowOf = (name: string) => document.querySelector<HTMLElement>(`[data-group-key="suricata:${name}"]`)!;
const highlighted = () =>
  [...document.querySelectorAll<HTMLElement>('[data-group-key]')]
    .filter((row) => row.firstElementChild!.className.includes('ring-accent'))
    .map((row) => row.dataset.groupKey);
/** A key goes to the element that has the focus, as in a browser. */
const key = async (k: string) => {
  await act(async () => {
    fireEvent.keyDown(document.activeElement ?? document.body, { key: k });
  });
  flushEffects();
};
const settle = async (ms = 20) => {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms));
  });
  flushEffects();
};

describe('the head of the group in the drawer (AL-31)', () => {
  const peek = (g: AlertGroup) =>
    render(
      <MemoryRouter>
        <GroupPeek g={g} pending={false} onInvestigate={vi.fn()} />
      </MemoryRouter>,
    );

  it('states the age with "ago" and counts alerts', () => {
    peek(group(7, { latest: '7h' }));
    expect(screen.getByText(/^Alert group/).textContent).toBe('Alert group · 3 alerts in the window · newest 7h ago');
  });

  it('prints "now" alone for an age under one minute, and one alert in the singular', () => {
    peek(group(9, { latest: 'now' }));
    expect(screen.getByText(/^Alert group/).textContent).toBe('Alert group · 1 alert in the window · newest now');
  });

  it('counts the other sources after the pair', () => {
    peek(group(7, { src: '192.0.2.10', dst: '198.51.100.7', srcCount: 3 }));
    expect(screen.getByTestId('group-peek-more-sources').textContent).toBe('2 more sources');
  });

  it('NEGATIVE CONTROL: one source gets no count', () => {
    peek(group(7, { src: '192.0.2.10', dst: '198.51.100.7', srcCount: 1 }));
    expect(screen.queryByTestId('group-peek-more-sources')).toBeNull();
  });

  it('names the block of the verdict as the drawer of an investigation does', () => {
    peek(group(7));
    expect(screen.getByRole('heading', { name: 'soc-ai verdict' })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'The answer' })).toBeNull();
  });
});

describe('the first focus of the drawer (WK-17, AL-31)', () => {
  const dialog = () => screen.getByRole('dialog');

  it.each([
    ['the first row', 1],
    ['the second row', 2],
  ])('is on the dialog after o on %s', async (_what, steps) => {
    await open([group(1), group(2), group(3)]);
    for (let i = 0; i < steps; i += 1) await key('j');
    await key('o');
    await settle();
    expect(document.activeElement).toBe(dialog());
    expect(dialog()).toHaveAccessibleName(`Rule ${steps}`);
    // Enter leaves the group in the drawer.
    await key('Enter');
    expect(screen.getByTestId('group-peek-title').textContent).toBe(`Rule ${steps}`);
  });

  it('is on the dialog from an address with a drawer', async () => {
    await open([judged(1), judged(2)], '/alerts?drawer=inv-2');
    await settle();
    expect(document.activeElement).toBe(dialog());
  });

  it('keeps j, k and a, and leaves e and i without effect', async () => {
    vi.mocked(ackGroup).mockResolvedValue({ acked: 8, failed: 0, capped: false } as never);
    await open([group(1), group(2), group(3)]);
    await key('j');
    await key('o');
    await settle();
    await key('j');
    expect(screen.getByTestId('group-peek-title').textContent).toBe('Rule 2');
    await key('j');
    await key('k');
    expect(screen.getByTestId('group-peek-title').textContent).toBe('Rule 2');
    await key('e');
    await key('i');
    expect(escalateGroup).not.toHaveBeenCalled();
    expect(getRepresentative).not.toHaveBeenCalled();
    expect(screen.getAllByRole('dialog')).toHaveLength(1);
    await key('a');
    expect(ackGroup).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ackGroup).mock.calls[0][0].name).toBe('Rule 2');
  });
});

describe('the highlight after a press that opens the drawer (AL-06)', () => {
  it('moves to the row of the press, and the next j goes on from there', async () => {
    await open([judged(1), judged(2), judged(3)]);
    await key('j');
    await key('j');
    await key('j');
    expect(highlighted()).toEqual(['suricata:Rule 3']);
    const button = within(rowOf('Rule 1')).getByRole('button', { name: /^Open investigation/ });
    button.focus();
    fireEvent.click(button);
    await settle();
    expect(highlighted()).toEqual(['suricata:Rule 1']);
    await act(async () => {
      fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    });
    await settle();
    expect(document.activeElement).toBe(rowOf('Rule 1'));
    await key('j');
    expect(highlighted()).toEqual(['suricata:Rule 2']);
  });
});

describe('the place in the list after Investigate (CI-32)', () => {
  it('shows the place of the row, and Next works, before the list holds the new investigation', async () => {
    vi.mocked(startHunt).mockResolvedValue('inv-new');
    await open([group(1), group(2), group(3)]);
    const button = within(rowOf('Rule 2')).getByRole('button', { name: 'Investigate: Rule 2' });
    // A browser takes the focus from the button when the press turns it off.
    fireEvent.click(button);
    await waitFor(() => expect(startHunt).toHaveBeenCalled());
    // The drawer opens in a render after the answer of startHunt.
    expect((await screen.findByTestId('drawer-position')).textContent).toBe('2 of 3');
    await settle();
    expect(screen.getByTestId('drawer-position').textContent).toBe('2 of 3');
    expect(screen.getByTestId('drawer-next')).toBeEnabled();
    expect(highlighted()).toEqual(['suricata:Rule 2']);
  });

  it('NEGATIVE CONTROL: an address with an investigation of no row shows no place', async () => {
    await open([group(1), group(2)], '/alerts?drawer=inv-elsewhere');
    await settle();
    expect(screen.queryByTestId('drawer-position')).toBeNull();
    expect(screen.getByTestId('drawer-next')).toBeDisabled();
  });
});

const plan = (applies: number, alerts: number) => ({
  verb: 'acknowledge',
  applies,
  alerts,
  alerts_known: true,
  writes_so: true,
  can_undo: false,
  skips: [],
  options: {},
});
const answer = (over: object = {}) => ({
  press_id: 9,
  state: 'done',
  verb: 'acknowledge',
  done: 2,
  skipped: [],
  failed: [],
  held_back: 0,
  unconfirmed: 0,
  remaining: 0,
  cause: null,
  count: 2,
  total: 2,
  alerts: 17,
  alerts_planned: 17,
  can_undo: false,
  undo_of: null,
  ...over,
});
/** Select the groups and press Acknowledge of the bar. */
async function pressBar(names: string[], press: object) {
  bulk.previewBulk.mockResolvedValue({
    proposal_id: 1,
    token: 'tok-a',
    expires_at: '2026-12-25T10:15:00Z',
    count: names.length,
    total: names.length,
    cap: 2000,
    by_type: { alert_group: names.length },
    digest: 'd',
    sample: [],
    plans: [plan(names.length, 17)],
  });
  bulk.executeBulk.mockResolvedValue(press);
  for (const name of names) fireEvent.click(screen.getByRole('checkbox', { name: `Select ${name}` }));
  const button = await screen.findByTestId('bulk-acknowledge');
  await waitFor(() => expect(button).toBeEnabled());
  // The next read of the list stays open, so only the mark can change a row.
  vi.mocked(getAlerts).mockReturnValue(new Promise(() => {}));
  fireEvent.click(button);
}
const marks = () => screen.queryAllByTestId('group-ack-mark').map((m) => m.closest<HTMLElement>('[data-group-key]')!.dataset.groupKey);

describe('the rows after a bulk acknowledge (AL-07)', () => {
  it('marks each written group before the list read answers', async () => {
    await open([group(1), group(2), group(3)]);
    await pressBar(['Rule 1', 'Rule 2'], answer());
    await waitFor(() => expect(marks()).toEqual(['suricata:Rule 1', 'suricata:Rule 2']));
    expect(within(rowOf('Rule 1')).getByTestId('group-ack-mark').textContent).toBe('Acknowledged');
  });

  it.each([
    ['a failed group', { state: 'partial', done: 1, failed: [{ type: 'alert_group', id: 'x' }] }],
    ['a skipped group', { done: 1, skipped: [{ type: 'alert_group', id: 'x' }] }],
    ['a group with no answer', { unconfirmed: 1 }],
    ['a group held back', { held_back: 1 }],
    ['alerts left over the cap', { remaining: 3 }],
    ['alerts left open for a feed', { held_feed: 2 }],
    ['alerts that the plan did not count', { not_counted: 2 }],
    ['a group that the press left out', { done: 1 }],
  ])('NEGATIVE CONTROL: %s gives no mark', async (_what, over) => {
    await open([group(1), group(2), group(3)]);
    await pressBar(['Rule 1', 'Rule 2'], answer(over));
    await waitFor(() => expect(screen.queryByTestId('bulk-acknowledge')).toBeNull());
    expect(marks()).toEqual([]);
  });

  it('marks nothing for a question that the analyst cancelled', async () => {
    await open([group(1, { verdict: 'true_positive', invId: 'inv-1' }), group(2)]);
    await pressBar(['Rule 1'], answer({ done: 1 }));
    fireEvent.click(within(await screen.findByTestId('ack-confirm')).getByRole('button', { name: 'Cancel' }));
    expect(bulk.executeBulk).not.toHaveBeenCalled();
    expect(marks()).toEqual([]);
  });
});

describe('the selection after the acknowledge of one group (WK-06)', () => {
  const box = (name: string) => screen.getByRole('checkbox', { name: `Select ${name}` });

  it('closes the bar after x and a', async () => {
    vi.mocked(ackGroup).mockResolvedValue({ acked: 9, failed: 0, capped: false } as never);
    await open([group(1), group(2)]);
    await key('j');
    await key('x');
    expect(await screen.findByTestId('alerts-bulk')).toBeTruthy();
    await key('a');
    await waitFor(() => expect(box('Rule 1')).not.toBeChecked());
    expect(screen.queryByTestId('alerts-bulk')).toBeNull();
  });

  it('keeps another selected group', async () => {
    vi.mocked(ackGroup).mockResolvedValue({ acked: 9, failed: 0, capped: false } as never);
    await open([group(1), group(2)]);
    fireEvent.click(box('Rule 2'));
    await key('j');
    await key('x');
    await key('a');
    await waitFor(() => expect(box('Rule 1')).not.toBeChecked());
    expect(box('Rule 2')).toBeChecked();
  });

  it('drops the events that came on screen while the write was on its way', async () => {
    let answerAck = (_: unknown) => {};
    vi.mocked(ackGroup).mockReturnValue(new Promise((r) => { answerAck = r; }) as never);
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      { id: 'ev-1', src: '192.0.2.10', dst: '198.51.100.7', port: 443, host: 'sensor-a', ts: '2026-12-25T10:00:00Z' },
    ]);
    await open([group(1), group(2)]);
    await key('j');
    await key('a');
    fireEvent.click(screen.getByRole('button', { name: 'Show the events of Rule 1' }));
    const boxes = await waitFor(() => {
      const found = within(rowOf('Rule 1')).getAllByRole('checkbox');
      expect(found.length).toBe(2);
      return found;
    });
    fireEvent.click(boxes[1]);
    expect(await screen.findByTestId('alerts-bulk')).toBeTruthy();
    await act(async () => answerAck({ acked: 9, failed: 0, capped: false }));
    await waitFor(() => expect(screen.queryByTestId('alerts-bulk')).toBeNull());
  });

  it.each([
    ['partial', () => vi.mocked(ackGroup).mockResolvedValue({ acked: 4, failed: 5, capped: false } as never)],
    ['failed', () => vi.mocked(ackGroup).mockRejectedValue(new ApiError('Not now.', 500))],
  ])('NEGATIVE CONTROL: a %s acknowledge keeps the selection', async (_what, set) => {
    set();
    await open([group(1), group(2)]);
    await key('j');
    await key('x');
    await key('a');
    await screen.findByTestId('toast-body');
    await settle();
    expect(box('Rule 1')).toBeChecked();
  });
});

describe('a refused acknowledge (AL-08)', () => {
  const HINT = 'Security Onion did not answer. Try again in a minute.';
  const body = async () => (await screen.findByTestId('toast-body')).textContent;

  it('states the cause of the server and offers Status when the grid is down', async () => {
    vi.mocked(ackGroup).mockRejectedValue(new ApiError(HINT, 503, 'grid_unavailable'));
    await open([group(1)]);
    await key('j');
    await key('a');
    expect(await body()).toBe(`soc-ai did not acknowledge the alerts of Rule 1. ${HINT}Open Status`);
    expect(screen.getByRole('button', { name: 'Open Status' })).toBeTruthy();
  });

  it('states the hint of another refusal, with no button', async () => {
    vi.mocked(ackGroup).mockRejectedValue(new ApiError('The filter is not valid.', 400, 'bad_query'));
    await open([group(1)]);
    await key('j');
    await key('a');
    expect(await body()).toBe('soc-ai did not acknowledge the alerts of Rule 1. The filter is not valid.');
    expect(screen.queryByRole('button', { name: 'Open Status' })).toBeNull();
  });

  it('claims no result when no answer came', async () => {
    vi.mocked(ackGroup).mockRejectedValue(new Error('Network error. Check that the soc-ai API is reachable.'));
    await open([group(1)]);
    await key('j');
    await key('a');
    expect(await body()).toBe(
      'The result of the acknowledge of the alerts of Rule 1 is not known. Network error. Check that the soc-ai API is reachable.',
    );
  });

  it('has the same form for selected events', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      { id: 'ev-1', src: '192.0.2.10', dst: '198.51.100.7', port: 443, host: 'sensor-a', ts: '2026-12-25T10:00:00Z' },
    ]);
    vi.mocked(ackEvents).mockRejectedValue(new ApiError(HINT, 503, 'grid_unavailable'));
    await open([group(1)]);
    fireEvent.click(screen.getByRole('button', { name: 'Show the events of Rule 1' }));
    await waitFor(() => expect(within(rowOf('Rule 1')).getAllByRole('checkbox')).toHaveLength(2));
    fireEvent.click(within(rowOf('Rule 1')).getAllByRole('checkbox')[1]);
    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge 1 event' }));
    expect(await body()).toBe(`soc-ai did not acknowledge the selected events. ${HINT}Open Status`);
  });

  /** Open the two events of Rule 1. `tick` selects each of them. */
  const openEvents = async (tick: boolean) => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue(
      ['1', '2'].map((n) => ({
        id: `ev-${n}`, src: `192.0.2.1${n}`, dst: '198.51.100.7', port: 443, host: 'sensor-a', ts: `2026-12-25T10:0${n}:00Z`,
      })),
    );
    await open([group(1)]);
    fireEvent.click(screen.getByRole('button', { name: 'Show the events of Rule 1' }));
    const boxes = () => within(rowOf('Rule 1')).getAllByRole('checkbox');
    await waitFor(() => expect(boxes()).toHaveLength(3));
    if (tick) boxes().slice(1).forEach((box) => fireEvent.click(box));
  };
  const pressRow = () => fireEvent.click(screen.getAllByRole('button', { name: /^Acknowledge the event at / })[0]);

  // The message said "the selected events" with no event selected (review 1).
  it.each([
    ['no event selected', false],
    ['two events selected', true],
  ])('names the one event of a press on a row, with %s', async (_name, tick) => {
    vi.mocked(ackEvents).mockRejectedValue(new ApiError(HINT, 503, 'grid_unavailable'));
    await openEvents(tick);
    pressRow();
    expect(await body()).toBe(`soc-ai did not acknowledge the event. ${HINT}Open Status`);
    expect(vi.mocked(ackEvents).mock.lastCall?.[0]).toHaveLength(1);
  });

  it('names the one event of a row when no answer came', async () => {
    vi.mocked(ackEvents).mockRejectedValue(new Error('Network error.'));
    await openEvents(false);
    pressRow();
    expect(await body()).toBe('The result of the acknowledge of the event is not known. Network error.');
  });

  it('says that one event stays selected after its failed write', async () => {
    vi.mocked(ackEvents).mockResolvedValue({ acked: 0, failed: 1, total: 1, capped: false });
    await openEvents(true);
    pressRow();
    expect(await body()).toMatch(/ The event stays selected\.$/);
  });
});

describe('the group of another person (AL-16)', () => {
  const theirs = (over: Partial<AlertGroup> = {}) => group(1, { owner: 'analyst2', state: 'owned', ...over });

  it('names the owner on Release and in the hovers of Review and Done', async () => {
    vi.mocked(assignAlert).mockResolvedValue({ rule: 'Rule 1', owner: null } as never);
    await open([theirs()]);
    const row = within(rowOf('Rule 1'));
    expect(row.getByRole('button', { name: 'Review: Rule 1' }).title).toBe(
      'Mark this alert group as in review. analyst2 owns it.',
    );
    expect(row.getByRole('button', { name: 'Done: Rule 1' }).title).toBe(
      'Mark the triage of this alert group as done. analyst2 owns it.',
    );
    fireEvent.click(row.getByRole('button', { name: 'Show the events of Rule 1' }));
    const release = await row.findByRole('button', { name: 'Release from analyst2: Rule 1' });
    expect(release.textContent).toBe('Release from analyst2');
    fireEvent.click(release);
    // The mark of another person asks first (P-09).
    fireEvent.click(within(await screen.findByTestId('owner-confirm')).getByRole('button', { name: 'Release from analyst2' }));
    await waitFor(() => expect(assignAlert).toHaveBeenCalledWith('Rule 1', true, undefined, 'analyst2'));
  });

  it('NEGATIVE CONTROL: the own group names no owner on its controls', async () => {
    await open([theirs({ owner: 'analyst1' })]);
    const row = within(rowOf('Rule 1'));
    expect(row.getByRole('button', { name: 'Review: Rule 1' }).title).toBe('Mark this alert group as in review.');
    fireEvent.click(row.getByRole('button', { name: 'Show the events of Rule 1' }));
    expect((await row.findByRole('button', { name: 'Release Rule 1' })).textContent).toBe('Release');
  });

  it('prints the person who set the state', async () => {
    await open([theirs({ state: 'in_review', stateBy: 'analyst1' })]);
    expect(within(rowOf('Rule 1')).getByTestId('alert-state').textContent).toBe('In review, set by analyst1');
  });

  it.each([['analyst2'], [null], [undefined]])('NEGATIVE CONTROL: stateBy %s prints the state alone', async (stateBy) => {
    await open([theirs({ state: 'in_review', stateBy })]);
    expect(within(rowOf('Rule 1')).getByTestId('alert-state').textContent).toBe('In review');
  });

  it('names the owner in the question of the bar', async () => {
    await open([theirs({ verdict: 'true_positive', invId: 'inv-1' }), group(2), group(3, { owner: 'analyst1', state: 'owned' })]);
    await pressBar(['Rule 1', 'Rule 2', 'Rule 3'], answer());
    expect(await screen.findByTestId('ack-confirm')).toHaveTextContent(
      '1 of these alert groups has another owner: analyst2.',
    );
  });
});

describe('the scroll of the highlighted row (WK-03)', () => {
  it('follows the key x, and not a tick of the pointer', async () => {
    const scrolled: Element[] = [];
    const real = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = function (this: Element) {
      scrolled.push(this);
    };
    try {
      await open([group(1), group(2)]);
      await key('j');
      scrolled.length = 0;
      fireEvent.click(screen.getByRole('checkbox', { name: 'Select Rule 2' }));
      flushEffects();
      expect(scrolled).toEqual([]);
      await key('x');
      expect(scrolled).toEqual([rowOf('Rule 1').firstElementChild]);
      // The second x takes the row out of the selection and moves nothing.
      await key('x');
      expect(scrolled).toHaveLength(1);
    } finally {
      Element.prototype.scrollIntoView = real;
    }
  });
});
