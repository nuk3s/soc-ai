// Review 1 of the lane analytics-words. The line "The analytic X is live."
// stayed over the hits after the analyst retired the analytic in the table of
// the same tab, and the chip of the group still said "live". The two blocks
// share one read of the catalog. The hits block compares its line with it.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi.fn(),
  getAnalytics: vi.fn(),
  getGridGaps: vi.fn().mockResolvedValue({ since: '', until: '', gaps: [] }),
  getHuntCatalog: vi.fn(),
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  markAnalyticShadowHitsRead: vi.fn(),
  setAnalyticStatus: vi.fn(),
}));

import {
  getAnalytic,
  getAnalyticHits,
  getAnalytics,
  getHuntCatalog,
  markAnalyticShadowHitsRead,
  setAnalyticStatus,
  type AnalyticDetail,
  type AnalyticHit,
  type AnalyticHits as HitsPage,
  type AnalyticRow,
  type HuntCatalog,
} from '../lib/api';
import { DemoProvider } from '../lib/demo';
import { ShellProvider } from '../shell/ShellContext';
import { onRow } from '../test/rowNames';
import { Hunts } from './Hunts';

const ID = 'local-first-logon';
const TITLE = 'A host makes its first logon attempt to a new host';
const RESULT = 'analytic-decision-result';
const GROUP = `analytic-group-${ID}`;

/** The status the server holds. Each read answers from it. */
let status: string = 'shadow';

const hit = (): AnalyticHit => ({
  id: 1,
  analytic_id: ID,
  analytic_title: TITLE,
  tier: 'local',
  recorded_in_shadow: true,
  analytic_status: status as AnalyticHit['analytic_status'],
  entity_kind: 'host',
  entity_key: '192.0.2.1',
  born_at: new Date(Date.now() - 3_600_000).toISOString(),
  first_seen_at: new Date(Date.now() - 3_600_000).toISOString(),
  occurrences: 1,
  summary: null,
  state: 'hit',
  missing: [],
  receipts: { complete: true } as AnalyticHit['receipts'],
  read: false,
  lead_id: null,
  lead_status: null,
  document_count: 1,
});
// A retirement takes the hits off the list.
const hitsNow = (): HitsPage =>
  status === 'retired'
    ? { hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }
    : { hits: [hit()], counts: { all: 1, unread: 1, live: 0, shadow: 1 } };
const row = () =>
  ({
    id: ID,
    title: TITLE,
    tier: 'local',
    status,
    level: 'high',
    evaluator: 'match',
    scope_kind: 'host',
    no_benign_baseline: false,
    observations_7d: 1,
    leads_7d: 0,
    hunted_7d: 0,
    dismissed_7d: 0,
    shadow_hits_7d: 1,
    unread_shadow_hits: 1,
  }) as AnalyticRow;
const catalogNow = () =>
  ({
    specs: [{ id: ID, title: TITLE, evaluator: 'match', status, blind: false, last_error: null }],
    sweeps_enabled: true,
    sweep_interval_minutes: 60,
    sweep_window_minutes: 61,
    last_sweep_at: new Date(Date.now() - 600_000).toISOString(),
  }) as unknown as HuntCatalog;

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/hunts?tab=analytics']}>
      <DemoProvider demo={false}>
        <ShellProvider>
          <Routes>
            <Route path="/hunts" element={<Hunts />} />
          </Routes>
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );

const table = () => screen.findByTestId('analytics-table-scroll');

const decideInHits = async (button: string) => {
  const group = await screen.findByTestId(GROUP);
  fireEvent.click(within(group).getByRole('button', { name: onRow(button) }));
  fireEvent.change(within(group).getByPlaceholderText(/^Why it/), { target: { value: 'the week is clean' } });
  fireEvent.click(within(group).getByRole('button', { name: onRow('Confirm') }));
  return screen.findByTestId(RESULT);
};

const decideInTable = async (button: string) => {
  fireEvent.click(await within(await table()).findByRole('button', { name: onRow(button) }));
  const t = await table();
  fireEvent.change(within(t).getByPlaceholderText(/./), { target: { value: 'a second look' } });
  fireEvent.click(within(t).getByRole('button', { name: onRow('Confirm') }));
};

beforeEach(() => {
  status = 'shadow';
  vi.mocked(getAnalytic).mockReset().mockResolvedValue({ daily_limit: null } as unknown as AnalyticDetail);
  vi.mocked(getAnalyticHits).mockReset().mockImplementation(async () => hitsNow());
  vi.mocked(getAnalytics)
    .mockReset()
    .mockImplementation(async () => ({ analytics: [row()], counts: { [status]: 1 } }));
  vi.mocked(getHuntCatalog).mockReset().mockImplementation(async () => catalogNow());
  vi.mocked(markAnalyticShadowHitsRead).mockReset().mockResolvedValue({ read: 1 });
  vi.mocked(setAnalyticStatus)
    .mockReset()
    .mockImplementation(async (_id, to) => {
      status = to;
      return row();
    });
});

afterEach(() => vi.useRealTimers());

describe('the result line of a decision and the table of the analytics', () => {
  it('drops "is live" and the live chip after Retire in the table', async () => {
    mount();
    expect((await decideInHits('Approve analytic')).textContent).toBe(`The analytic ${TITLE} is live.`);
    await waitFor(() => expect(within(screen.getByTestId(GROUP)).getByText('live')).toBeTruthy());
    // The reads that follow the approval agree with the line, so it stays.
    await within(await table()).findByRole('button', { name: onRow('Retire') });
    expect(screen.getByTestId(RESULT)).toBeTruthy();
    await decideInTable('Retire');
    await waitFor(() => expect(status).toBe('retired'));
    await waitFor(() => expect(screen.queryByTestId(RESULT)).toBeNull());
    await waitFor(() => expect(screen.queryByTestId(GROUP)).toBeNull());
  });

  it('drops "is retired" after Reinstate in the table, and the hits come back', async () => {
    mount();
    expect((await decideInHits('Reject analytic')).textContent).toBe(`The analytic ${TITLE} is retired.`);
    await waitFor(() => expect(screen.queryByTestId(GROUP)).toBeNull());
    expect(screen.getByTestId(RESULT)).toBeTruthy();
    await decideInTable('Reinstate');
    await waitFor(() => expect(screen.queryByTestId(RESULT)).toBeNull());
    expect(within(await screen.findByTestId(GROUP)).getByText('shadow')).toBeTruthy();
  });

  it('drops the line when a later read of the hits holds another status', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mount();
    await decideInHits('Approve analytic');
    await waitFor(() => expect(within(screen.getByTestId(GROUP)).getByText('live')).toBeTruthy());
    // soc-ai moves the analytic back to shadow, with no press in this tab.
    status = 'shadow';
    await act(async () => {
      await vi.advanceTimersByTimeAsync(61_000);
    });
    await waitFor(() => expect(screen.queryByTestId(RESULT)).toBeNull());
    expect(within(screen.getByTestId(GROUP)).getByText('shadow')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: keeps the line over a read that began before the decision', async () => {
    mount();
    await screen.findByTestId(GROUP);
    // The catalog does not answer after the decision, so the last answer on
    // the page still says "shadow". That answer is older than the decision.
    vi.mocked(getHuntCatalog).mockImplementation(() => new Promise(() => {}));
    await decideInHits('Approve analytic');
    await waitFor(() => expect(within(screen.getByTestId(GROUP)).getByText('live')).toBeTruthy());
    expect(screen.getByTestId(RESULT).textContent).toBe(`The analytic ${TITLE} is live.`);
  });
});
