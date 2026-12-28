// Panel 1.6.2, M24. The first investigation of a rule failed, and its row read
// "Untriaged" with no trace of the failure. The row now names the failed
// investigation and opens it. A group whose triage ended in a pipeline error
// has no verdict either, and the Untriaged filter left it out.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import type { AlertGroup } from '../lib/types';
import { ShellProvider } from '../shell/ShellContext';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  getInvestigation: vi.fn(() => new Promise(() => {})),
  getAutoTriageStatus: vi.fn().mockResolvedValue(null),
  listSavedViews: vi.fn().mockResolvedValue([]),
}));

import { getAlerts, getInvestigation } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';

const group = (over: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'es-1',
  name: 'ET MALWARE Test CnC Checkin',
  kind: 'suricata',
  sev: 'high',
  count: 2,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
  invId: undefined,
  ...over,
});

const mount = async (groups: AlertGroup[], path = '/alerts') => {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findByText(groups[0].name);
};

// The chart starts folded, and the browser keeps its fold.
const openChart = () => fireEvent.click(screen.getByRole('button', { name: 'Show the chart' }));

beforeEach(() => {
  localStorage.clear();
  vi.mocked(getInvestigation).mockClear();
});

describe('a failed investigation on a row with no verdict', () => {
  it.each([
    ['error', 'investigation failed 5m ago', 'failed'],
    ['interrupted', 'investigation interrupted 5m ago', 'was interrupted'],
    ['cancelled', 'investigation cancelled 5m ago', 'was cancelled'],
    ['fallback', 'investigation failed 5m ago', 'failed with a pipeline fallback'],
  ])('names the state %s and opens the investigation', async (status, text, outcome) => {
    await mount([group({ lastAttempt: { status, ago: '5m', id: 'INV-FAILED' } })]);
    const hint = screen.getByRole('button', { name: text });
    // A failed investigation can hold a verdict, and the row does not know it (CI-36).
    expect(hint.title).toBe(`The newest investigation of this alert group ${outcome} 5m ago. Open it.`);
    fireEvent.click(hint);
    await waitFor(() => expect(vi.mocked(getInvestigation).mock.calls[0]?.[0]).toBe('INV-FAILED'));
  });

  it('offers Investigate and no second write button', async () => {
    await mount([group({ lastAttempt: { status: 'error', ago: '5m', id: 'INV-FAILED' } })]);
    const cell = screen.getByTestId('alert-actions-cell');
    expect(within(cell).getByRole('button', { name: /^Investigate: / })).toBeTruthy();
    expect(within(cell).queryByRole('button', { name: /^Retry\b/ })).toBeNull();
  });

  it('keeps the words and the Retry over a standing verdict (negative control)', async () => {
    await mount([
      group({
        verdict: 'false_positive',
        conf: 0.8,
        invId: 'INV-OK',
        lastAttempt: { status: 'error', ago: '5m', id: 'INV-FAILED' },
      }),
    ]);
    expect(screen.getByText('last retry failed 5m ago')).toBeTruthy();
    expect(screen.getByRole('button', { name: /^Retry: / })).toBeTruthy();
    expect(screen.queryByText(/investigation failed 5m ago/)).toBeNull();
  });
});

describe('the Untriaged filter', () => {
  it('holds a group whose triage ended in a pipeline error', async () => {
    const failed = group({ verdict: 'needs_more_info', fallback: true, invId: 'INV-FB', windowVerdict: null });
    const settled = group({ id: 'es-2', name: 'ET SCAN Test settled', verdict: 'false_positive', conf: 0.8 });
    await mount([failed, settled], '/alerts?verdict=untriaged');
    expect(screen.queryByText('ET SCAN Test settled')).toBeNull();
  });

  it('leaves out a pipeline error with a verdict in the window (negative control)', async () => {
    const failed = group({
      name: 'ET SCAN Test judged',
      verdict: 'needs_more_info',
      fallback: true,
      invId: 'INV-FB',
      windowVerdict: 'false_positive',
    });
    await mount([group(), failed], '/alerts?verdict=untriaged');
    expect(screen.queryByText('ET SCAN Test judged')).toBeNull();
  });

  it('holds the groups that its row of the chart counts', async () => {
    // The row of the chart opens the filter, and Needs you counts the same
    // groups (tests/test_needs_you_alert_window.py).
    await mount([
      group({ verdict: 'needs_more_info', fallback: true, invId: 'INV-FB', windowVerdict: null }),
      group({ id: 'es-2', name: 'ET SCAN Test open' }),
      group({ id: 'es-3', name: 'ET SCAN Test settled', verdict: 'false_positive', conf: 0.8 }),
    ]);
    openChart();
    expect(screen.getByTestId('outcome-count-untriaged').textContent).toBe('2');
    expect(screen.getByTestId('outcome-count-needs_more_info').textContent).toBe('0');
    fireEvent.click(screen.getByTestId('outcome-untriaged'));
    await waitFor(() => expect(screen.queryByText('ET SCAN Test settled')).toBeNull());
    expect(screen.getByText('ET MALWARE Test CnC Checkin')).toBeTruthy();
    expect(screen.getByText('ET SCAN Test open')).toBeTruthy();
  });

  it('counts no pipeline error with a new investigation in progress (negative control)', async () => {
    await mount([
      group({ verdict: 'needs_more_info', fallback: true, invId: 'INV-FB', windowVerdict: null, triaging: true }),
    ]);
    openChart();
    expect(screen.getByTestId('outcome-count-untriaged').textContent).toBe('0');
  });
});
