// Walk 2026-11-23, Q4. The Alerts list showed 95 days and 50 alerts of a rule.
// The drawer button read "Open cases", and its confirm stated no window and no
// count. The write sends no window, so the server takes its default, the last
// 24 hours, which held no alert of the rule. The window showed only in the
// tooltip. The button and the confirm now state the window of the write, the
// confirm says when the page shows another window, and one read of that
// window gives the count. The write keeps its scope.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import type { AlertGroup, Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getAlertsEmptyReason: vi.fn(() => new Promise(() => {})),
    getMe: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(),
    getInvestigationSiblings: vi.fn(() => new Promise(() => {})),
    getAutoTriageStatus: vi.fn(),
    listSavedViews: vi.fn(),
    escalateGroup: vi.fn(),
    getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
    getAbout: vi.fn().mockResolvedValue({}),
  };
});

import {
  escalateGroup,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getInvestigation,
  getMe,
  listSavedViews,
} from '../lib/api';
import type { AlertQuery } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { Alerts, outsideWriteWindow } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

const RULE = 'GPL ATTACK_RESPONSE id check returned root';

const group = (count: number): AlertGroup => ({
  id: 'es-1',
  name: RULE,
  kind: 'suricata',
  sev: 'high',
  count,
  ackedCount: 0,
  escalatedCount: 0,
  verdict: 'true_positive',
  conf: 0.75,
  latest: '1m ago',
  inherited: false,
  events: [],
  invId: 'inv-1',
});

const REPORT = {
  id: 'inv-1',
  groupId: 'ev-1',
  name: RULE,
  kind: 'suricata',
  host: '192.0.2.1',
  ip: '198.51.100.7',
  verdict: 'true_positive',
  conf: 0.75,
  rationale: 'The payload shows command output with root access.',
  summary: [{ t: 'text', v: 'evidence' }],
  status: 'complete',
  elapsedLabel: '1m',
  actions: [{ id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'r' }],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
} as unknown as Inv;

/** The list of the page, and the read of the window of the write. */
function answer(page: AlertGroup[], writeWindow: AlertGroup[] | Error) {
  vi.mocked(getAlerts).mockImplementation((q: AlertQuery = {}) => {
    if (q.includeMuted && q.range === '24h') {
      return writeWindow instanceof Error ? Promise.reject(writeWindow) : Promise.resolve(queueOf(writeWindow));
    }
    return Promise.resolve(queueOf(page));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  vi.mocked(getInvestigation).mockResolvedValue(REPORT);
  vi.mocked(escalateGroup).mockResolvedValue({ escalated: 3, failed: 0, total: 3, capped: false });
});

const mount = (search: string) =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[`/alerts?${search}drawer=inv-1`]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );

async function openConfirm(label: string) {
  const button = await screen.findByTestId('drawer-escalate');
  expect(button).toHaveTextContent(label);
  fireEvent.click(button);
  return screen.findByTestId('escalate-confirm');
}

describe('the drawer escalate states the window of its write (walk Q4)', () => {
  it('says that the window of the write holds no alert of the rule, and offers no write', async () => {
    answer([group(50)], []);
    mount('range=30d&');
    const confirm = await openConfirm('Open one case for each pair of machines · last 24 hours');

    await waitFor(() =>
      expect(confirm).toHaveTextContent(`No alert of ${RULE} fired in the last 24 hours.soc-ai opens no case.`),
    );
    expect(confirm).toHaveTextContent('The page shows another window.');
    expect(within(confirm).queryByRole('button', { name: /^Open/ })).toBeNull();
    expect(escalateGroup).not.toHaveBeenCalled();
  });

  it('states the count of a read of the window, and the write keeps its scope', async () => {
    answer([group(50)], [group(3)]);
    mount('range=30d&');
    const confirm = await openConfirm('Open one case for each pair of machines · last 24 hours');

    await waitFor(() =>
      expect(confirm).toHaveTextContent(
        `Open one Security Onion case for each pair of machines and attach the 3 alerts of ${RULE} in the last 24 hours.`,
      ),
    );
    expect(confirm).toHaveTextContent('The page shows another window.');
    fireEvent.click(within(confirm).getByRole('button', { name: 'Open cases for 3 alerts' }));
    await waitFor(() => expect(escalateGroup).toHaveBeenCalledTimes(1));
    // The write sends no window: the server takes the last 24 hours.
    expect(vi.mocked(escalateGroup).mock.calls[0][1]).toEqual({});
    // It takes no more alerts than the confirm stated.
    expect(vi.mocked(escalateGroup).mock.calls[0][3]).toBe(3);
    // The record names the cases of the alert, so the drawer reads it again
    // (final review, pages 2).
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledTimes(2));
  });

  it('drops the button when a campaign holds the one alert of the row', async () => {
    const campaign = { id: 7, title: '10.0.0.5 to web01', status: 'open', differs: false, decision: null } as never;
    const held = { ...group(1), invId: 'inv-1', campaign };
    vi.mocked(getInvestigation).mockResolvedValue({ ...REPORT, campaign });
    answer([held], [held]);
    mount('range=30d&');
    await waitFor(() => expect(getInvestigation).toHaveBeenCalled());
    await screen.findAllByText(/10\.0\.0\.5 to web01/);
    expect(screen.queryByTestId('drawer-escalate')).toBeNull();
  });

  it('states the window when the read fails', async () => {
    answer([group(50)], new Error('The grid did not answer.'));
    mount('range=30d&');
    const confirm = await openConfirm('Open one case for each pair of machines · last 24 hours');
    await waitFor(() => expect(getAlerts).toHaveBeenCalledWith({ range: '24h', includeMuted: true }));

    expect(confirm).toHaveTextContent(
      `Open one Security Onion case for each pair of machines and attach the alerts of ${RULE} in the last 24 hours.One press takes at most 25 alerts.`,
    );
    expect(within(confirm).getByRole('button', { name: 'Open the cases' })).toBeTruthy();
  });

  // NEGATIVE CONTROL: the page shows the window of the write with no filter.
  // The rows count the write, no read goes out, and no window sentence shows.
  it('counts from the rows when the page shows the last 24 hours', async () => {
    answer([group(9)], []);
    mount('hide_acked=false&');
    const confirm = await openConfirm('Open cases for 9 alerts · last 24 hours');

    expect(confirm).toHaveTextContent(`Open one Security Onion case for each pair of machines and attach the 9 alerts of ${RULE} in the last 24 hours.`);
    expect(confirm).not.toHaveTextContent('another window');
    expect(getAlerts).not.toHaveBeenCalledWith({ range: '24h', includeMuted: true });
  });
});

// Panel 1.6.2, F4. The rows of an incomplete read are a minimum, so neither
// the button nor the confirm counts from them.
describe('the drawer escalate after a read that left out a cluster', () => {
  it.each([
    ['open alerts', 0],
    ['acknowledged alerts only', 9],
  ])('states no count over %s', async (_what, ackedCount) => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([{ ...group(9), ackedCount }], { incomplete: 'sensor-b skipped' }),
    );
    mount('hide_acked=false&');
    const confirm = await openConfirm('Open one case for each pair of machines · last 24 hours');
    expect(confirm).toHaveTextContent(`Open one Security Onion case for each pair of machines and attach the alerts of ${RULE} in the last 24 hours.`);
    expect(within(confirm).getByRole('button', { name: 'Open the cases' })).toBeTruthy();
  });
});

// R3-T11 (review 2026-12-06). The drawer of a lead whose detection last fired
// 95 days ago offered "Open cases · last 24 hours". The press opens no case,
// so the drawer drops it. The time is on the row of the list: no new read.
describe('the drawer escalate of a row older than the window of the write', () => {
  const at = (hoursAgo: number) => new Date(Date.now() - hoursAgo * 3600_000).toISOString();

  it('drops the button when the newest alert of the row is older than 24 hours', async () => {
    answer([{ ...group(50), latestTs: at(95 * 24) }], []);
    mount('range=all&');
    await screen.findByTestId('investigation-brief');
    expect(screen.queryByTestId('drawer-escalate')).toBeNull();
  });

  // The skipped cluster can hold a newer alert of the rule (panel 1.6.2, F4).
  it('keeps the button, with no count, when a cluster did not answer', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([{ ...group(50), latestTs: at(95 * 24) }], { incomplete: 'sensor-b skipped' }),
    );
    mount('range=all&');
    expect(await screen.findByTestId('drawer-escalate')).toHaveTextContent('Open one case for each pair of machines · last 24 hours');
  });

  it('NEGATIVE CONTROL: keeps the button for a row that fired an hour ago', async () => {
    answer([{ ...group(50), latestTs: at(1) }], [group(3)]);
    mount('range=30d&');
    expect(await screen.findByTestId('drawer-escalate')).toHaveTextContent('Open one case for each pair of machines · last 24 hours');
  });

  it('reads no answer from a row with no time', () => {
    expect(outsideWriteWindow({ latestTs: undefined })).toBe(false);
    expect(outsideWriteWindow(null)).toBe(false);
    expect(outsideWriteWindow({ latestTs: at(25) })).toBe(true);
    expect(outsideWriteWindow({ latestTs: at(23) })).toBe(false);
  });
});
