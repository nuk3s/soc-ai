// The colours of the bulk bar on Alerts (visual dogfood of 1.6.2, AL-27 and
// WK-36, decision D-01). An acknowledge has no undo, and the bar filled it for
// a true positive and for a group that nobody investigated.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  listSavedViews: vi.fn(),
}));
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import { getAlerts, getAutoTriageStatus, getMe, listSavedViews } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts } from './Alerts';

const mk = (name: string, over: Partial<AlertGroup>): AlertGroup => ({
  id: name, name, kind: 'suricata', sev: 'high', count: 1, verdict: 'false_positive', conf: 0.9,
  latest: '1m ago', inherited: false, events: [], ackedCount: 0, escalatedCount: 0, ...over,
});
const FP = mk('Rule fp', {});
const FP2 = mk('Rule fp two', {});
const TP = mk('Rule tp', { verdict: 'true_positive' });
const NONE = mk('Rule none', { verdict: 'untriaged', conf: null });
const FAILED = mk('Rule failed', { verdict: 'needs_more_info', conf: 0.3, fallback: true });
const MORE = mk('Rule more', { verdict: 'needs_more_info', conf: 0.5 });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  bulk.previewBulk.mockResolvedValue({
    proposal_id: 1, token: 't', expires_at: '2026-12-15T10:15:00Z', count: 2, total: 2, cap: 2000,
    by_type: { alert_group: 2 }, digest: 'd', sample: [],
    plans: [{ verb: 'acknowledge', applies: 2, alerts: 2, alerts_known: true, writes_so: true, can_undo: false, skips: [], options: {} }],
  });
});

async function select(groups: AlertGroup[]) {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  for (const g of groups) fireEvent.click(await screen.findByRole('checkbox', { name: `Select ${g.name}` }));
  const bar = await screen.findByTestId('list-toolbar-selection');
  const ack = await within(bar).findByRole('button', { name: /2 groups/ });
  await waitFor(() => expect(ack).toBeEnabled());
  return {
    ack: ack.getAttribute('data-variant'),
    investigate: within(bar).getByRole('button', { name: 'Bulk Investigate' }).getAttribute('data-variant'),
    escalate: within(bar).getByRole('button', { name: 'Escalate to cases' }).getAttribute('data-variant'),
  };
}

describe('the filled button of the bulk bar on Alerts (D-01)', () => {
  it.each([
    ['a true positive', [TP, FP]],
    ['an alert group with no verdict', [NONE, FP]],
    ['an alert group whose investigation gave no verdict', [FAILED, FP]],
  ])('fills no button when the selection holds %s', async (_what, groups) => {
    expect(await select(groups)).toEqual({ ack: 'secondary', investigate: 'secondary', escalate: 'secondary' });
  });

  it.each([
    ['false positives only', [FP, FP2]],
    ['a needs more info verdict', [MORE, FP]],
  ])('NEGATIVE CONTROL: fills Acknowledge for %s', async (_what, groups) => {
    expect(await select(groups)).toEqual({ ack: 'primary', investigate: 'secondary', escalate: 'secondary' });
  });
});
