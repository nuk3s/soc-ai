// Panel review of 1.6.2, L1, review round 1. An investigation that failed before
// its alert was loaded must keep the stored type. With another type, the drawer
// found no row of the rule, said that no alert of the rule fired, and offered no
// write.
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
import { Alerts } from './Alerts';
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

const FAILED = {
  id: 'inv-1',
  groupId: 'ev-1',
  name: RULE,
  kind: 'suricata',
  host: '192.0.2.1',
  ip: '198.51.100.7',
  verdict: 'untriaged',
  conf: 0,
  rationale: '',
  summary: [],
  status: 'error',
  elapsedLabel: '1m',
  actions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
  // The answer of the server for a failed investigation with no stored alert.
  meta: { model: 'm', ranBy: 'me', ranAt: '2026-01-02T20:18:00+00:00', eventAt: '', toolCalls: 0, pivots: 0 },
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
  vi.mocked(getInvestigation).mockResolvedValue(FAILED);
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

describe('the drawer escalate of an investigation that failed before its alert was loaded', () => {
  it('counts the alerts of the rule, names no detector, and offers the write', async () => {
    answer([group(50)], [group(3)]);
    mount('range=7d&');
    const confirm = await openConfirm('Open one case for each pair of machines · last 24 hours');

    await waitFor(() =>
      expect(confirm).toHaveTextContent(
        `Open one Security Onion case for each pair of machines and attach the 3 alerts of ${RULE} in the last 24 hours.`,
      ),
    );
    expect(confirm).not.toHaveTextContent('No alert of');
    expect(screen.getByText(/Investigation of an alert/)).toBeInTheDocument();
    expect(screen.queryByText(/Investigation of a Suricata alert/)).toBeNull();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Open cases for 3 alerts' }));
    await waitFor(() => expect(escalateGroup).toHaveBeenCalledTimes(1));
    expect(vi.mocked(escalateGroup).mock.calls[0][0]).toMatchObject({ name: RULE, kind: 'suricata' });
  });
});
