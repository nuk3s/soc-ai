// Review 2026-11-23, Y2: an ack that found no alert answers "executed" with
// count 0 and records nothing, so the server still lists the action. The
// pending-action list kept the key of the line while the server listed the
// action, and the row showed no decision control until a reload. The Needs
// you page closed the same defect in X2. This file holds the rule of X2 on
// the Investigations list: each list read has a number, and the first answer
// of a read that started after the write drops the key.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import type { InvestigationList, InvestigationRow, WaitingAction } from '../lib/types';

const ack: WaitingAction = {
  id: 'a0',
  index: 0,
  type: 'ack',
  label: 'Acknowledge alert',
  target: 'ET POLICY Example Rule',
  targetType: 'alert',
  rationale: 'The rule fires on a known benign tool.',
  executable: true,
  reason: null,
};

const row: InvestigationRow = {
  id: 'INV-ACK',
  name: 'ET POLICY Example Rule',
  kind: 'suricata',
  verdict: 'false_positive',
  conf: 0.8,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '2h',
  ts: new Date(Date.now() - 2 * 3_600_000).toISOString(),
  alertId: 'ev-ack',
  isPrimary: true,
  fallback: false,
  ranBy: 'scheduler',
  pendingActions: 1,
  waitingActions: [ack],
};

const list = (rows: InvestigationRow[]): InvestigationList => ({
  rows,
  total: rows.length,
  running: 0,
  truePositives: 0,
  totalAll: 40,
  active: false,
  limit: 50,
  offset: 0,
});

const NO_ALERT_SCOPE = {
  tool: 'ack',
  scope: 'group',
  count: 0,
  hosts: 0,
  held: 0,
  rangeLabel: 'last 7 days',
  sentence: 'No alert of this rule waits in the last 7 days.',
  cases: [],
};

const listInvestigations = vi.hoisted(() => vi.fn());
const listSavedViews = vi.hoisted(() => vi.fn());
const executeAction = vi.hoisted(() => vi.fn());
const getActionScope = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews,
  executeAction,
  getActionScope,
}));

import { Investigations } from './Investigations';

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/investigations?range=30d&actions=pending']}>
      <ToastProvider>
        <Investigations />
      </ToastProvider>
    </MemoryRouter>,
  );

beforeEach(() => {
  listInvestigations.mockReset();
  listSavedViews.mockReset();
  listSavedViews.mockResolvedValue([]);
  executeAction.mockReset();
  getActionScope.mockReset();
  getActionScope.mockResolvedValue(NO_ALERT_SCOPE);
});

/** Press "Acknowledge this alert" on the line of the ack, and wait for the
 *  write. The rule has no alert to acknowledge, so the rule button is off
 *  and the write of the one alert writes nothing (bulk-chat round 2). */
async function ackNothing() {
  const line = await screen.findByTestId('waiting-action-INV-ACK-0');
  await waitFor(() => expect(within(line).getByRole('button', { name: /^Acknowledge rule · 0 alerts: / })).toBeDisabled());
  fireEvent.click(within(line).getByRole('button', { name: /^Acknowledge this alert: / }));
  await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-ACK', 0, 'alert'));
  // The line leaves until the list reads again.
  await waitFor(() => expect(screen.queryByTestId('waiting-action-INV-ACK-0')).toBeNull());
}

describe('the line of an ack that wrote nothing on the pending-action list', () => {
  it('comes back at the first list read after the write that lists the action', async () => {
    let answer: (v: InvestigationList) => void = () => {};
    listInvestigations
      .mockResolvedValueOnce(list([row]))
      .mockReturnValueOnce(new Promise((resolve) => (answer = resolve)))
      .mockReturnValue(new Promise(() => {}));
    executeAction.mockResolvedValue({ status: 'executed', detail: 'No alert to acknowledge.', count: 0 });
    mount();
    await ackNothing();
    // The read after the write starts in a later task when the page is under load.
    await waitFor(() => expect(listInvestigations).toHaveBeenCalledTimes(2));
    // The list read after the write answers, and the server still lists the action.
    await act(async () => answer(list([{ ...row }])));
    const back = await screen.findByTestId('waiting-action-INV-ACK-0');
    expect(screen.getByTestId('inv-name-INV-ACK')).toBeTruthy();
    expect(within(back).getByRole('button', { name: /^Acknowledge this alert: / })).toBeEnabled();
    expect(within(back).getByRole('button', { name: /Dismiss/ })).toBeEnabled();
    expect(screen.getByTestId('investigations-count').textContent).toContain('1 investigation ');
  });

  it('NEGATIVE CONTROL: stays off the row when the list read after the write fails', async () => {
    listInvestigations
      .mockResolvedValueOnce(list([row]))
      .mockRejectedValueOnce(new Error('grid down'))
      .mockReturnValue(new Promise(() => {}));
    executeAction.mockResolvedValue({ status: 'executed', detail: 'No alert to acknowledge.', count: 0 });
    mount();
    await ackNothing();
    await waitFor(() => expect(listInvestigations).toHaveBeenCalledTimes(2));
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(screen.queryByTestId('waiting-action-INV-ACK-0')).toBeNull();
    expect(screen.queryAllByRole('button', { name: /^Acknowledge (this alert|rule)/ })).toHaveLength(0);
    expect(executeAction).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: stays off the row when a list read that started before the write answers after it', async () => {
    let early: (v: InvestigationList) => void = () => {};
    listInvestigations
      .mockResolvedValueOnce(list([row]))
      .mockReturnValueOnce(new Promise((resolve) => (early = resolve)))
      .mockReturnValue(new Promise(() => {}));
    let wrote: (v: unknown) => void = () => {};
    executeAction.mockReturnValue(new Promise((resolve) => (wrote = resolve)));
    mount();
    const line = await screen.findByTestId('waiting-action-INV-ACK-0');
    fireEvent.click(within(line).getByRole('button', { name: /^Acknowledge this alert: / }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledTimes(1));
    // The tab regains the focus while the ack waits: a list read starts
    // before the answer of the ack.
    act(() => {
      window.dispatchEvent(new Event('focus'));
    });
    await waitFor(() => expect(listInvestigations).toHaveBeenCalledTimes(2));
    // The early read answers with the list from before the write, and then
    // the ack answers. The page renders the two answers in one pass.
    await act(async () => {
      early(list([{ ...row }]));
      await new Promise((resolve) => setTimeout(resolve, 0));
      wrote({ status: 'executed', detail: 'No alert to acknowledge.', count: 0 });
    });
    await waitFor(() => expect(listInvestigations).toHaveBeenCalledTimes(3));
    expect(screen.queryByTestId('waiting-action-INV-ACK-0')).toBeNull();
    expect(screen.queryAllByRole('button', { name: /^Acknowledge (this alert|rule)/ })).toHaveLength(0);
  });
});
