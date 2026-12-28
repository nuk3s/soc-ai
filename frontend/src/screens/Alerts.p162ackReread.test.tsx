// The row of a rule after an acknowledge on the card of the report in the
// drawer, with the real report and the real list (review 2 of AL-18). The press
// of the rule covers the last 7 days, and the list can show 30 days. An older
// open alert kept the acknowledged rule on the list of 24 hours, and the list
// did not read its rows again.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
  getInvestigation: vi.fn(),
  getActionScope: vi.fn(),
  executeAction: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));

import { executeAction, getActionScope, getAlerts, getInvestigation } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts } from './Alerts';

const HOUR = 3_600_000;
const group = (o: Partial<AlertGroup>): AlertGroup => ({
  id: 'g1',
  name: 'ET POLICY Example beacon',
  kind: 'suricata',
  sev: 'high',
  count: 26,
  verdict: 'false_positive',
  conf: 0.9,
  latest: '2h ago',
  latestTs: new Date(Date.now() - 2 * HOUR).toISOString(),
  inherited: false,
  events: [],
  invId: 'INV-1',
  ...o,
});
const A = group({});
const B = group({ id: 'g2', name: 'ET INFO Example other', invId: undefined, verdict: 'untriaged' });

beforeEach(() => {
  vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf([A, B]));
  vi.mocked(getActionScope)
    .mockReset()
    .mockResolvedValue({
      tool: 'ack_alert',
      scope: 'group',
      count: 26,
      hosts: 1,
      held: 0,
      rangeLabel: 'the last 7 days',
      sentence: 'Acknowledge 26 alerts of this rule.',
    } as never);
  vi.mocked(getInvestigation)
    .mockReset()
    .mockResolvedValue({
      id: 'INV-1',
      groupId: 'ev-1',
      name: A.name,
      kind: A.kind,
      host: '192.0.2.1',
      ip: '198.51.100.7',
      verdict: 'false_positive',
      conf: 0.9,
      rationale: 'A known beacon.',
      summary: [{ t: 'text', v: 'A known beacon.' }],
      status: 'complete',
      elapsedLabel: '1m',
      actions: [{ id: 'a0', title: 'Acknowledge the alerts', tag: 'ack', rationale: 'Close them.' }],
      timeline: [],
      nodes: [],
      edges: [],
      seedChat: [],
    } as never);
});

const rows = (g: AlertGroup) => document.querySelectorAll(`[data-group-key="${g.kind}:${g.name}"]`).length;

/** Opens the list of `range` and the drawer, then presses the button `label` of
 *  the card. Returns the count of the reads of the list that follow. */
const press = async (range: string, label: string, answer: Record<string, unknown>, after: AlertGroup[]) => {
  vi.mocked(executeAction)
    .mockReset()
    .mockResolvedValue({ status: 'executed', title: 'Acknowledge the alerts', detail: 'Acknowledged.', error: null, ...answer } as never);
  render(
    <MemoryRouter initialEntries={[`/alerts?range=${range}`]}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  await screen.findAllByText(A.name);
  flushEffects();
  await act(async () => {
    fireEvent.click(screen.getAllByRole('button', { name: /^Open investigation/ })[0]);
  });
  const button = await screen.findByRole('button', { name: label });
  await waitFor(() => expect(button).toBeEnabled());
  const reads = vi.mocked(getAlerts).mock.calls.length;
  vi.mocked(getAlerts).mockResolvedValue(queueOf(after));
  await act(async () => {
    fireEvent.click(button);
  });
  flushEffects();
  await act(async () => {});
  expect(executeAction).toHaveBeenCalledTimes(1);
  return vi.mocked(getAlerts).mock.calls.length - reads;
};

const RULE = 'Acknowledge rule · 26 alerts';
const ONE = 'Acknowledge this alert';

describe('the list behind the drawer after an acknowledge on the card', () => {
  // The server answers "group" also with an open alert of 10 days
  // (tests/test_p162_ret_late_ack_cover.py). The grid still counts the alerts
  // of the press for some seconds, so the read holds the row.
  it('removes the row of a rule from the list of 24 hours', async () => {
    expect(await press('24h', RULE, { count: 26, covered: 'group' }, [A, B])).toBe(1);
    expect(rows(A)).toBe(0);
    expect(rows(B)).toBe(1);
  });

  it('keeps the row on the list of 30 days, and reads the list again', async () => {
    expect(await press('30d', RULE, { count: 26, covered: 'group' }, [{ ...A, count: 4 }, B])).toBe(1);
    expect(rows(A)).toBe(1);
  });

  it.each([
    ['this alert only', ONE, { count: 1, covered: 'alert' }],
    ['a part of the rule, because writes failed', RULE, { count: 20, covered: null, failed: 6 }],
    ['the first alerts of the rule, at the limit', RULE, { count: 26, covered: null }],
  ])('keeps the row and reads the list again after a press that covered %s', async (_what, label, answer) => {
    expect(await press('24h', label, answer, [{ ...A, count: 6 }, B])).toBe(1);
    expect(rows(A)).toBe(1);
  });

  it('removes the row after a press on one alert when the new read has no alert of the rule', async () => {
    expect(await press('24h', ONE, { count: 1, covered: 'alert' }, [B])).toBe(1);
    expect(rows(A)).toBe(0);
  });

  it('NEGATIVE CONTROL: a press where each write failed reads nothing', async () => {
    expect(await press('24h', RULE, { status: 'error', error: 'No write.', count: 0, failed: 26 }, [A, B])).toBe(0);
    expect(rows(A)).toBe(1);
  });
});
