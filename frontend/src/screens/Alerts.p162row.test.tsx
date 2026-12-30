// The cells of an Alerts row, and its form for a phone (dogfood of
// 2026-12-25). Each block names the finding that it holds.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../lib/api';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { utcStamp } from '../lib/timeRange';
import type { AlertEvent, AlertGroup } from '../lib/types';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  getInvestigation: vi.fn(() => new Promise(() => {})),
  getAutoTriageStatus: vi.fn(() => new Promise(() => {})),
  listSavedViews: vi.fn().mockResolvedValue([]),
  ackGroup: vi.fn(() => new Promise(() => {})),
}));

import { ackGroup, getAlertGroupEvents, getAlerts } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts, DrawerLoadingHead, GroupPeek } from './Alerts';
import { openViewMenu } from '../test/viewMenu';

const NAME = 'ET SCAN Potential SSH Scan';

const group = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'g1',
  name: NAME,
  kind: 'suricata',
  sev: 'medium',
  count: 5,
  verdict: 'untriaged',
  conf: null,
  latest: '2m ago',
  inherited: false,
  events: [],
  ackedCount: 0,
  escalatedCount: 0,
  ...o,
});

let media: { mockRestore: () => void } | null = null;

/** A window of `width` px for each media query of the page. */
function widthIs(width: number) {
  media?.mockRestore();
  media = vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => {
    const min = query.match(/min-width: ([\d.]+)px/);
    return {
      matches: min ? width >= Number(min[1]) : false,
      media: query,
      onchange: null,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      addListener: () => undefined,
      removeListener: () => undefined,
      dispatchEvent: () => false,
    } as MediaQueryList;
  });
}

const page = (path = '/alerts?range=24h&hide_acked=false') =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );

const mount = async (groups: AlertGroup[], width = 1440) => {
  widthIs(width);
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  page();
  return screen.findByTestId(`alert-row-${groups[0].id}`);
};

beforeEach(() => {
  vi.mocked(getAlertGroupEvents).mockReset().mockResolvedValue([]);
  vi.mocked(ackGroup).mockReset();
});
afterEach(() => {
  setDemoCopy(NO_COPY);
  media?.mockRestore();
  media = null;
});

describe('AL-01: the row names the person who set the verdict', () => {
  const REASON = 'This server sends a backup to an outside store each night.';
  const person = {
    verdict: 'false_positive' as const,
    conf: 1,
    invId: 'INV-1',
    windowVerdict: 'false_positive',
    windowConf: 1,
    windowInvId: 'INV-1',
    windowHeadline: `Verdict set by analyst2: ${REASON}`,
    headline: `Verdict set by analyst2: ${REASON}`,
  };

  it.each([
    ['the investigation of the window', { ...person, windowBy: 'analyst2' }],
    ['the standing investigation', { ...person, windowVerdict: null, windowConf: null, windowInvId: null, verdictBy: 'analyst2' }],
    ['the analyst fields of an older server', { ...person, analystVerdict: 'false_positive', analystBy: 'analyst2', analystInvId: 'INV-1' }],
  ])('prints the person before the reason, and no confidence: %s', async (_from, over) => {
    const row = await mount([group(over)]);
    expect(within(row).getByTestId('alert-reason').textContent).toBe(`analyst2 set the verdict: ${REASON}`);
    expect(row.textContent).not.toContain('1.00');
    const cell = within(row).getByText('analyst');
    expect(cell.title).toBe('A person set this verdict. It has no model confidence.');
  });

  it('prints "analyst" beside the chip of a narrow row', async () => {
    const row = await mount([group({ ...person, windowBy: 'analyst2' })], 1100);
    expect(within(row).getByTestId('alert-conf-g1').textContent).toBe('analyst');
    expect(row.textContent).not.toContain('1.00');
  });

  it('reads the person of the investigation behind the chip only', async () => {
    // A person set the standing verdict. The chip shows a worse verdict that
    // soc-ai reached on another investigation of the window.
    const row = await mount([
      group({
        ...person,
        verdictBy: 'analyst2',
        windowBy: null,
        windowVerdict: 'true_positive',
        windowConf: 0.62,
        windowInvId: 'INV-2',
        windowHeadline: 'The payload is a known beacon.',
      }),
    ]);
    expect(within(row).getByTestId('alert-reason').textContent).toBe('The payload is a known beacon.');
    expect(within(row).getByText('0.62')).toBeTruthy();
    expect(within(row).queryByText('analyst')).toBeNull();
  });

  it.each([
    ['Verdict set by analyst2.', 'analyst2 set the verdict.'],
    [
      'Before analyst2 set the verdict, soc-ai wrote: The host runs a scanner.',
      'Before analyst2 set the verdict, soc-ai wrote: The host runs a scanner.',
    ],
  ])('names the person one time when the sentence holds the name: %s', async (windowHeadline, text) => {
    const row = await mount([group({ ...person, windowBy: 'analyst2', windowHeadline })]);
    expect(within(row).getByTestId('alert-reason').textContent).toBe(text);
  });

  it('names the person of a verdict with no sentence, and an API token in words', async () => {
    const row = await mount([group({ ...person, windowBy: 'token:ci', windowHeadline: null })]);
    expect(within(row).getByTestId('alert-reason').textContent).toBe('API token ci set the verdict.');
  });

  it('names the person in the head of the drawer while it loads', () => {
    render(<DrawerLoadingHead g={group({ ...person, windowBy: 'analyst2' })} />);
    const head = screen.getByTestId('drawer-loading-head');
    expect(head.textContent).toContain(`analyst2 set the verdict: ${REASON}`);
    expect(head.textContent).not.toContain('1.00');
  });

  it('NEGATIVE CONTROL: a verdict of soc-ai keeps its confidence and names nobody', async () => {
    const row = await mount([
      group({ ...person, conf: 0.82, windowConf: 0.82, windowHeadline: 'The alert needs no more work.', windowBy: null, verdictBy: null }),
    ]);
    expect(within(row).getByText('0.82')).toBeTruthy();
    expect(within(row).getByTestId('alert-reason').textContent).toBe('The alert needs no more work.');
    expect(within(row).queryByText('analyst')).toBeNull();
  });

  // The event rows of an open group gave the verdict of the same person a
  // confidence of 1.00 (review 1).
  const event = (o: Partial<AlertEvent> = {}): AlertEvent => ({
    id: 'a',
    src: '192.0.2.10',
    dst: '192.0.2.20',
    host: 'so-sensor',
    sev: 'medium',
    ts: '2026-12-20T10:00:00Z',
    ago: '8h',
    investigated: true,
    investigatedAt: '8h',
    verdict: 'false_positive',
    conf: 1,
    invId: 'INV-1',
    ...o,
  });
  const verdictButton = async (name: RegExp) => screen.findByRole('button', { name });
  const byWindow = { ...person, windowBy: 'analyst2' };
  const twoRuns = { ...person, verdictBy: 'analyst2', windowBy: null, windowInvId: 'INV-2', windowVerdict: 'true_positive', windowConf: 0.62 };

  it.each([
    ['the investigation of the window', byWindow],
    ['the standing investigation under another chip', twoRuns],
    ['the analyst fields of an older server', { ...twoRuns, verdictBy: undefined, analystVerdict: 'false_positive', analystBy: 'analyst2', analystInvId: 'INV-1' }],
    ['a group with a new investigation in progress', { ...byWindow, triaging: true }],
  ])('names the person on the event of a verdict of a person: %s', async (_from, over) => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event()]);
    fireEvent.click(await mount([group(over)]));
    const button = await verdictButton(/^False positive analyst2, investigated 8h ago: /);
    expect(button.textContent).toBe('False positiveanalyst2 · investigated 8h ago');
    expect(within(button).getByText('analyst2').title).toBe('analyst2 set this verdict. It has no model confidence.');
  });

  it('names the person on the row of identical events and on an event that inherits the verdict', async () => {
    const inherited = { investigated: false, inheritedReason: 'Inherited from the same detection, investigated 8h ago.' };
    vi.mocked(getAlertGroupEvents).mockResolvedValue(['a', 'b', 'c', 'd'].map((id) => event({ id, ...inherited })));
    fireEvent.click(await mount([group(byWindow)]));
    const bucket = await screen.findByTestId('event-bucket-row');
    expect(within(bucket).getByRole('button', { name: /^False positive analyst2, investigated 8h ago: / })).toBeTruthy();
    expect(bucket.textContent).not.toContain('1.00');
  });

  // The group names few investigations, so the event names its person (review 2).
  it.each([
    ['its own investigation', {}],
    ['an inherited verdict', { investigated: false, inheritedReason: 'Inherited from the same detection, investigated 8h ago.' }],
    ['a verdict with no age', { investigatedAt: null }],
    ['an API token', { verdictBy: 'token:ci' }],
  ])('reads the person from the event when the group names another investigation: %s', async (_from, over) => {
    const who = 'verdictBy' in over ? 'API token ci' : 'analyst2';
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event({ invId: 'INV-3', verdictBy: 'analyst2', ...over })]);
    fireEvent.click(await mount([group(byWindow)]));
    const age = 'investigatedAt' in over ? '' : ' 8h ago';
    const button = await verdictButton(new RegExp(`^False positive ${who}`));
    expect(button.textContent).toBe(age ? `False positive${who} · investigated${age}` : `False positive${who}`);
    expect(button.getAttribute('aria-label')).toMatch(new RegExp(age ? `^False positive ${who}, investigated 8h ago: ` : `^False positive ${who}: `));
  });

  it('states when the person set the verdict, and not when the investigation ran', async () => {
    const setAt = new Date(Date.now() - 2 * 3_600_000 - 60_000).toISOString();
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event({ invId: 'INV-3', verdictBy: 'analyst2', verdictSetAt: setAt })]);
    fireEvent.click(await mount([group(byWindow)]));
    const button = await verdictButton(/^False positive analyst2, verdict 2h ago: /);
    expect(button.textContent).toBe('False positiveanalyst2 · verdict 2h ago');
    expect(within(button).getByText('analyst2').title).toBe(
      `analyst2 set this verdict at ${utcStamp(setAt)}. It has no model confidence.`,
    );
  });

  it('reads the person on a row of identical events from the events', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue(
      ['a', 'b', 'c'].map((id) => event({ id, invId: 'INV-3', verdictBy: 'analyst2' })),
    );
    fireEvent.click(await mount([group(byWindow)]));
    const bucket = await screen.findByTestId('event-bucket-row');
    expect(within(bucket).getByRole('button', { name: /^False positive analyst2, investigated 8h ago: / })).toBeTruthy();
    expect(bucket.textContent).not.toContain('1.00');
  });

  it('NEGATIVE CONTROL: an event that states no person keeps its confidence', async () => {
    // The list and the events are two reads. The event states its own verdict.
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event({ conf: 0.74, verdictBy: null })]);
    fireEvent.click(await mount([group(byWindow)]));
    expect(await verdictButton(/^False positive 0\.74, verdict 8h ago: /)).toBeTruthy();
  });

  it('NEGATIVE CONTROL: an event of another investigation keeps its confidence', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event({ conf: 0.74, invId: 'INV-3' })]);
    fireEvent.click(await mount([group(byWindow)]));
    const button = await verdictButton(/^False positive 0\.74, verdict 8h ago: /);
    expect(button.textContent).toBe('False positive0.74 · verdict 8h ago');
  });

  it('NEGATIVE CONTROL: an event of a verdict of soc-ai keeps its confidence', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event({ conf: 0.62, verdict: 'true_positive', invId: 'INV-2' })]);
    fireEvent.click(await mount([group(twoRuns)]));
    expect(await verdictButton(/^True positive 0\.62, verdict 8h ago: /)).toBeTruthy();
  });

  it.each([1440, 1100])('names the column "Verdict" at %i px (D-40)', async (width) => {
    await mount([group()], width);
    const table = screen.getByTestId('alerts-table');
    expect(within(table).getByText(/^Verdict/)).toBeTruthy();
    expect(table.textContent).not.toContain('soc-ai verdict');
  });
});

describe('AL-17 and CI-18: the age of a note', () => {
  const failed = (ago: string, status = 'error') => ({ lastAttempt: { status, ago, id: 'INV-FAILED' } });

  it.each([
    ['now', 'investigation failed now'],
    ['5m', 'investigation failed 5m ago'],
  ])('a failed investigation with the label "%s"', async (ago, text) => {
    const row = await mount([group(failed(ago))]);
    expect(within(row).getByRole('button', { name: text }).textContent).toBe(text);
  });

  it.each([
    ['now', 'last retry failed now', 'failed now.'],
    ['5m', 'last retry failed 5m ago', 'failed 5m ago.'],
  ])('a failed retry with the label "%s"', async (ago, text, hover) => {
    const row = await mount([group({ ...failed(ago), verdict: 'false_positive', conf: 0.8, invId: 'INV-OK' })]);
    const note = within(row).getByText(text);
    expect(note.textContent).toBe(text);
    expect(note.closest('[title]')?.getAttribute('title')).toContain(hover);
  });

  it('the ages in the open row', async () => {
    const ev = (id: string, o: Partial<AlertEvent> = {}): AlertEvent => ({
      id,
      src: '192.0.2.10',
      dst: '192.0.2.20',
      host: 'so-sensor',
      sev: 'medium',
      ts: new Date().toISOString(),
      ago: 'now',
      investigated: true,
      investigatedAt: 'now',
      verdict: 'false_positive',
      conf: 0.8,
      invId: 'INV-1',
      ...o,
    });
    // One event alone, and a run of equal events that makes one row.
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      ev('a', { dst: '192.0.2.99' }),
      ...['b', 'c', 'd', 'e'].map((id) => ev(id)),
    ]);
    const row = await mount([group()]);
    fireEvent.click(row);
    await screen.findByTestId('event-bucket-row');
    const text = screen.getByTestId('alerts-table').textContent ?? '';
    expect(text).toContain('newest now');
    expect(text).not.toContain('now ago');
    for (const b of screen.getAllByRole('button')) expect(b.getAttribute('aria-label') ?? '').not.toContain('now ago');
  });

  it('the note of an analyst verdict starts with its words', async () => {
    const row = await mount([
      group({
        verdict: 'false_positive',
        conf: 0.8,
        invId: 'INV-NEW',
        analystVerdict: 'true_positive',
        analystBy: 'analyst2',
        analystInvId: 'INV-OLD',
      }),
    ]);
    expect(within(row).getByTestId('analyst-verdict-g1').textContent).toBe('analyst2: true positive');
  });
});

describe('AL-22: the name and the sensor of a row', () => {
  it('starts each name at the left edge, with the mark of a true positive after it', async () => {
    const row = await mount([group({ verdict: 'true_positive', conf: 0.9, invId: 'INV-1' })]);
    const name = within(row).getByTestId('alert-name');
    const mark = within(row).getByTestId('threat-mark');
    expect(within(row).getByTestId('alert-name-box').firstElementChild).toBe(name);
    expect(name.compareDocumentPosition(mark) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // D-03: the line may break between the name and its count.
    expect(name.nextSibling?.textContent).toBe(' ');
  });

  // P-14: the sensor left the closed row, and the open row names it.
  it('names the sensor in the open row alone', async () => {
    const row = await mount([group({ src: '192.0.2.26', dst: '192.0.2.1', host: 'so-sensor' })]);
    const who = within(row).getByTestId('group-who');
    expect(who.textContent).not.toContain('so-sensor');
    expect(who.textContent).not.toContain('·');
    fireEvent.click(within(row).getByTestId('alert-name'));
    expect(screen.getByTestId('alert-row-sensor').textContent).toBe('on so-sensor');
  });
});

describe('AL-23: a flow with one end', () => {
  it('prints the source alone', async () => {
    const row = await mount([group({ src: '192.0.2.26', dst: null, srcCount: 4 })]);
    const who = within(row).getByTestId('group-who');
    expect(within(who).getByTestId('flow-src-only').textContent).toBe('192.0.2.26');
    expect(who.textContent).toContain('3 more sources');
    expect(who.textContent).not.toMatch(/[→—]/);
  });

  it('prints one end alone in the drawer of the group too', () => {
    const peek = (g: AlertGroup) => (
      <MemoryRouter>
        <GroupPeek g={g} pending={false} onInvestigate={vi.fn()} />
      </MemoryRouter>
    );
    const { rerender } = render(peek(group({ src: '192.0.2.26', dst: null })));
    expect(screen.getByTestId('flow-src-only').textContent).toBe('192.0.2.26');
    expect(screen.queryByTestId('flow-badge')).toBeNull();
    rerender(peek(group({ src: null, dst: '192.0.2.1' })));
    expect(screen.getByTestId('flow-dst-only').textContent).toBe('192.0.2.1');
    expect(screen.queryByTestId('flow-badge')).toBeNull();
  });

  it('NEGATIVE CONTROL: a flow with two ends keeps the arrow', async () => {
    const row = await mount([group({ src: '192.0.2.26', dst: '192.0.2.1' })]);
    expect(within(row).getByTestId('flow-badge').textContent).toBe('192.0.2.26→192.0.2.1');
    expect(within(row).queryByTestId('flow-src-only')).toBeNull();
  });
});

describe('AL-25: the counts of the verdicts', () => {
  it('says that the line counts investigations', async () => {
    const row = await mount([
      group({
        verdict: 'needs_more_info',
        conf: 0.4,
        invId: 'INV-1',
        windowVerdict: 'true_positive',
        windowConf: 0.56,
        windowInvId: 'INV-2',
        verdictCounts: { true_positive: 1, needs_more_info: 1 },
      }),
    ]);
    expect(within(row).getByTestId('verdict-mix-line').textContent).toBe(
      'Investigations: 1 true positive, 1 needs more info',
    );
  });
});

describe('AL-35: a later investigation that disagrees', () => {
  it('has the tone of a warning note, before the line of the hidden event', async () => {
    const row = await mount([
      group({
        verdict: 'false_positive',
        conf: 0.8,
        invId: 'INV-LATER',
        windowVerdict: 'true_positive',
        windowConf: 0.92,
        windowInvId: 'INV-TP',
        windowClosed: 'escalated',
      }),
    ]);
    const later = within(row).getByTestId('alert-later');
    expect(later.textContent).toBe('A later investigation reached false positive. Open it');
    expect(later.className).toContain('text-text-2');
    expect(later.querySelector('svg')?.getAttribute('class')).toContain('text-warn');
    const hidden = within(row).getByTestId('alert-hidden-verdict');
    expect(later.compareDocumentPosition(hidden) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // NEGATIVE CONTROL: the line of the hidden event stays dim.
    expect(hidden.className).toContain('text-dim');
  });
});

describe('AL-38: an acknowledged count with no name', () => {
  it.each([
    [4, 'them'],
    [1, 'it'],
  ])('says in its hover why it names nobody: %i', async (ackedCount, word) => {
    const row = await mount([group({ ackedCount })]);
    const count = within(row).getByText(`${ackedCount} acknowledged`);
    expect(count.title).toBe(
      `${ackedCount} acknowledged. soc-ai has no record of a person for ${word}. ` +
        'An automatic acknowledge and an acknowledge in Security Onion give no name.',
    );
  });

  it('NEGATIVE CONTROL: a count with a name keeps its hover', async () => {
    const row = await mount([group({ ackedCount: 4, ackedBy: 'analyst2' })]);
    expect(within(row).getByText(/last press in soc-ai by analyst2/).title).not.toContain('no record');
  });
});

describe('AL-24: the time of the verdict of an event', () => {
  const ev = (o: Partial<AlertEvent>): AlertEvent => ({
    id: 'ev-1',
    src: '192.0.2.10',
    dst: '192.0.2.20',
    host: 'ws-01',
    sev: 'medium',
    ts: new Date(Date.now() - 21 * 3_600_000).toISOString(),
    ago: '21h',
    invId: 'INV-1',
    verdict: 'true_positive',
    conf: 0.56,
    ...o,
  });

  it.each([
    ['direct', { investigated: true, investigatedAt: '1m' }],
    ['inherited', { investigated: false, inheritedReason: 'Inherited from the same detection, investigated 1m ago.' }],
  ])('has the word "verdict" before it: %s', async (_type, over) => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([ev(over)]);
    fireEvent.click(await mount([group()]));
    const chip = await screen.findByRole('button', { name: /^True positive 0\.56, verdict 1m ago: / });
    expect(chip.textContent).toBe('True positive0.56 · verdict 1m ago');
    // The group is a network alert, so the column names the sensor.
    expect(within(screen.getByTestId('event-head')).getByText('Sensor')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: an event with no verdict from an older server keeps its words', async () => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([ev({ investigated: true, investigatedAt: '1m', verdict: undefined, conf: null })]);
    fireEvent.click(await mount([group()]));
    expect(await screen.findByText('investigated 1m ago')).toBeTruthy();
  });
});

describe('AL-32: an acknowledge with no answer yet', () => {
  const press = async () => {
    await mount([group()]);
    flushEffects();
    await act(async () => {
      fireEvent.keyDown(window, { key: 'j' });
    });
    await act(async () => {
      fireEvent.keyDown(window, { key: 'a' });
    });
    await waitFor(() => expect(ackGroup).toHaveBeenCalled());
  };

  it('is neutral, because green is the colour of a success', async () => {
    vi.mocked(ackGroup).mockReturnValue(new Promise(() => {}));
    await press();
    const mark = await screen.findByTestId('group-ack-mark');
    expect(mark.textContent).toContain('Acknowledging');
    expect(mark.className).toContain('text-dim');
    expect(mark.className).not.toContain('text-success');
  });

  it('NEGATIVE CONTROL: the finished mark is green', async () => {
    vi.mocked(ackGroup).mockResolvedValue({ acked: 5, failed: 0, total: 5, capped: false, already_acked: 0, remaining: 0 } as never);
    await press();
    await waitFor(() => expect(screen.getByTestId('group-ack-mark').textContent).toBe('Acknowledged'));
    expect(screen.getByTestId('group-ack-mark').className).toContain('text-success');
  });
});

describe('AL-29: a read of the list that failed', () => {
  const fail = async (error: Error) => {
    widthIs(1440);
    vi.mocked(getAlerts).mockRejectedValue(error);
    page();
    await screen.findByText('Could not load the alerts');
  };

  it.each([
    ['a 503', new ApiError('slow', 503, 'grid_unavailable'), 'The grid did not answer.'],
    ['a 502', new ApiError('Bad gateway', 502), 'soc-ai did not answer.'],
    ['a 504', new ApiError('Gateway timeout', 504), 'soc-ai did not answer.'],
    ['a request with no answer', new TypeError('Failed to fetch'), 'soc-ai did not answer.'],
  ])('states the cause under the title: %s', async (_what, error, text) => {
    await fail(error);
    expect(screen.getByTestId('error-reason').textContent).toBe(text);
  });

  it('names the demo with copies, which has no grid', async () => {
    setDemoCopy({ ...NO_COPY, mode: 'open' });
    await fail(new ApiError('slow', 503, 'grid_unavailable'));
    expect(screen.getByTestId('error-reason').textContent).toBe('The demo did not answer.');
  });

  it('NEGATIVE CONTROL: the demo with copies names no cause for a 500', async () => {
    setDemoCopy({ ...NO_COPY, mode: 'open' });
    await fail(new ApiError('boom', 500));
    expect(screen.queryByTestId('error-reason')).toBeNull();
  });

  it('NEGATIVE CONTROL: a 500 names no cause that is not known', async () => {
    await fail(new ApiError('boom', 500));
    expect(screen.queryByTestId('error-reason')).toBeNull();
  });

  it('draws no table header over the error, and keeps it over rows', async () => {
    await fail(new ApiError('slow', 503, 'grid_unavailable'));
    expect(screen.queryByRole('checkbox', { name: 'Select all alert groups' })).toBeNull();
    // NEGATIVE CONTROL: a list with rows has its header.
    vi.mocked(getAlerts).mockResolvedValue(queueOf([group()]));
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByTestId('alert-row-g1');
    expect(screen.getByRole('checkbox', { name: 'Select all alert groups' })).toBeTruthy();
  });
});

describe('AL-13: the row of a phone', () => {
  const full = {
    verdict: 'true_positive' as const,
    conf: 0.92,
    invId: 'INV-1',
    headline: 'The payload is a known beacon.',
    src: '192.0.2.26',
    dst: '192.0.2.1',
    host: 'so-sensor',
    latestTs: new Date(Date.now() - 2 * 3_600_000).toISOString(),
  };

  it('has the check box, one column and no minimum width', async () => {
    const row = await mount([group(full)], 390);
    expect(row.style.gridTemplateColumns).toBe('28px minmax(0,1fr)');
    expect(row.style.minWidth).toBe('');
  });

  it('reads in the order name, severity, verdict, confidence, reason, flow, action', async () => {
    const row = await mount([group(full)], 390);
    const parts = [
      within(row).getByTestId('alert-name'),
      within(row).getByTestId('alert-sev-g1'),
      within(row).getByText('True positive', { selector: 'span' }),
      within(row).getByTestId('alert-conf-g1'),
      within(row).getByTestId('alert-reason'),
      within(row).getByTestId('group-who'),
      within(row).getByRole('button', { name: /^Open investigation: / }),
    ];
    for (let i = 1; i < parts.length; i += 1) {
      expect(parts[i - 1].compareDocumentPosition(parts[i]) & Node.DOCUMENT_POSITION_FOLLOWING, `part ${i}`).toBeTruthy();
    }
    // No column title stands over the age, so the row says what it is.
    expect(within(row).getByTestId('alert-actions-row').textContent).toContain('Last seen 2h ago');
  });

  it('keeps Select all and draws no column title', async () => {
    await mount([group(full)], 390);
    const table = screen.getByTestId('alerts-table');
    expect(within(table).getByRole('checkbox', { name: 'Select all alert groups' })).toBeTruthy();
    expect(within(table).getByText('Select all')).toBeTruthy();
    expect(within(table).queryByText('Alert group')).toBeNull();
    expect(within(table).queryByText(/^Verdict/)).toBeNull();
    // The Sort control above the list keeps the sorts.
    openViewMenu();
    expect(screen.getAllByLabelText(/^Sort/).length).toBeGreaterThan(0);
  });

  it('NEGATIVE CONTROL: a window of 820 px keeps the columns', async () => {
    const row = await mount([group(full)], 820);
    expect(row.style.minWidth).toBe('600px');
    expect(screen.getByTestId('alerts-head-sev-verdict')).toBeTruthy();
    expect(screen.queryByTestId('alert-actions-row')).toBeNull();
  });
});

describe('the scroll box of the table (widths-themes-keys:obs-12)', () => {
  const boxOf = async (wider: boolean) => {
    const scroll = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(wider ? 1042 : 0);
    try {
      await mount([group()], 1100);
      flushEffects();
      return screen.getByTestId('alerts-table');
    } finally {
      scroll.mockRestore();
    }
  };

  it('has a tab stop, a role and a name when it scrolls', async () => {
    const box = await boxOf(true);
    expect(box.tabIndex).toBe(0);
    expect(box).toHaveAttribute('role', 'region');
    expect(box).toHaveAccessibleName('Alert groups. Scroll the table sideways.');
  });

  it('NEGATIVE CONTROL: a table that fits has no tab stop', async () => {
    const box = await boxOf(false);
    expect(box).not.toHaveAttribute('tabindex');
    expect(box).not.toHaveAttribute('role');
  });
});
