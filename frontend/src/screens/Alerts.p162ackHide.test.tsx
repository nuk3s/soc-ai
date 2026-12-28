// Lane investigation-actions, closing: the row of a rule after an acknowledge
// in the drawer. The write covers the last 24 hours and one type of detection.
// The list hides the row before Security Onion counts the write, and only when
// the write covers each alert that the list can show.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertQueue } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
  getInvestigation: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));
// The report of the drawer, with the acknowledge that reached each alert.
vi.mock('./Investigation', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./Investigation')>()),
  Investigation: ({ inv, onAcked }: { inv: { name: string; kind: string }; onAcked?: (name: string, kind: string) => void }) => (
    <button onClick={() => onAcked?.(inv.name, inv.kind)}>Acknowledge in the drawer</button>
  ),
}));

import { getAlerts, getInvestigation } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts } from './Alerts';

const HOUR = 3_600_000;
const wall = (ms: number) => new Date(ms).toISOString();
const group = (o: Partial<AlertGroup>): AlertGroup => ({
  id: 'g1',
  name: 'ET POLICY Example beacon',
  kind: 'suricata',
  sev: 'high',
  count: 25,
  verdict: 'false_positive',
  conf: 0.9,
  latest: '2h ago',
  latestTs: wall(Date.now() - 2 * HOUR),
  inherited: false,
  events: [],
  invId: 'INV-1',
  ...o,
});
const A = group({});
const B = group({ id: 'g2', name: 'ET INFO Example other', invId: undefined, verdict: 'untriaged' });
const PARTIAL: Partial<AlertQueue> = { incomplete: 'one cluster gave no answer' };

beforeEach(() => {
  vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf([A, B]));
  vi.mocked(getInvestigation)
    .mockReset()
    .mockResolvedValue({ id: 'INV-1', status: 'complete', name: A.name, kind: A.kind, actions: [] } as never);
});

const rows = (g: AlertGroup) => document.querySelectorAll(`[data-group-key="${g.kind}:${g.name}"]`).length;

/** Opens the list on `search`, then the drawer, then presses the acknowledge.
 *  The reads after the press answer `after`. */
const press = async (search: string, after: AlertQueue) => {
  render(
    <MemoryRouter initialEntries={[`/alerts${search}`]}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  await screen.findAllByText(A.name);
  flushEffects();
  expect(rows(A)).toBe(1);
  await act(async () => {
    fireEvent.click(screen.getAllByRole('button', { name: /^Open investigation/ })[0]);
  });
  const button = await screen.findByRole('button', { name: 'Acknowledge in the drawer' });
  const reads = vi.mocked(getAlerts).mock.calls.length;
  vi.mocked(getAlerts).mockResolvedValue(after);
  await act(async () => {
    fireEvent.click(button);
  });
  flushEffects();
  await act(async () => {});
  // In each case the list reads its rows again.
  expect(vi.mocked(getAlerts).mock.calls.length).toBe(reads + 1);
};
const custom = (from: number, to: number) => `?range=custom&from=${wall(from)}&to=${wall(to)}`;

describe('the row of a rule after an acknowledge in the drawer', () => {
  it('counts the rule in the offer of the wider window', async () => {
    // The acknowledge covers 24 hours. The older alerts of the rule wait in
    // the list of 7 days, so the offer counts the rule.
    vi.mocked(getAlerts).mockImplementation(async (q) => queueOf(q?.range === '24h' ? [A] : [{ ...A, count: 13 }]));
    render(
      <MemoryRouter initialEntries={['/alerts?range=24h']}>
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
    await act(async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge in the drawer' }));
    });
    flushEffects();
    expect(await screen.findByText(/^Show the last (?:3|7) days · 1 alert group$/)).toBeTruthy();
    expect(rows(A)).toBe(0);
  });

  it.each(['3d', '7d', '30d'])('keeps the row on a list of %s with older open alerts', async (range) => {
    await press(`?range=${range}`, queueOf([{ ...A, count: 13 }, B]));
    expect(rows(A)).toBe(1);
  });

  it('keeps the row on a custom window that starts more than 24 hours ago', async () => {
    const now = Date.now();
    await press(custom(now - 30 * HOUR, now), queueOf([{ ...A, count: 13 }, B]));
    expect(rows(A)).toBe(1);
  });

  it('removes the row from a list of 30 days when the new read has no alert of the rule', async () => {
    await press('?range=30d', queueOf([B]));
    expect(rows(A)).toBe(0);
    expect(rows(B)).toBe(1);
  });

  it('keeps the row when the read of the list left out a cluster before the press', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([A, B], PARTIAL));
    // The cluster answers again, with the alerts that the press did not reach.
    await press('?range=24h', queueOf([{ ...A, count: 5 }, B]));
    expect(rows(A)).toBe(1);
  });

  it('shows the row again after a read that left out a cluster', async () => {
    await press('?range=24h', queueOf([A, B], PARTIAL));
    expect(rows(A)).toBe(1);
    vi.mocked(getAlerts).mockResolvedValue(queueOf([{ ...A, count: 5 }, B]));
    await act(async () => {
      fireEvent.keyDown(document.body, { key: 'Escape' });
    });
    flushEffects();
    await act(async () => {});
    expect(rows(A)).toBe(1);
  });

  it('keeps the row of the same rule name with another type of detection', async () => {
    const other = group({ id: 'g3', kind: 'sigma', invId: undefined });
    vi.mocked(getAlerts).mockResolvedValue(queueOf([A, other, B]));
    await press('?range=24h', queueOf([A, other, B]));
    expect(rows(A)).toBe(0);
    expect(rows(other)).toBe(1);
  });

  it.each(['15m', '1h', '4h', '24h'])('NEGATIVE CONTROL: hides the row at once on a complete list of %s', async (range) => {
    await press(`?range=${range}`, queueOf([A, B]));
    expect(rows(A)).toBe(0);
    expect(rows(B)).toBe(1);
  });

  it('NEGATIVE CONTROL: hides the row at once on a custom window inside the last 24 hours', async () => {
    const now = Date.now();
    await press(custom(now - 5 * HOUR, now), queueOf([A, B]));
    expect(rows(A)).toBe(0);
  });
});
