// Panel 1.6.2, F9: an override in the drawer left the old verdict on the row
// behind it. The poll of the list stops while the drawer is open, and the
// events of an open group were read one time only.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertEvent, AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn(),
  getInvestigation: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));
// The report of the drawer, with the one write of the test.
vi.mock('./Investigation', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./Investigation')>()),
  Investigation: ({ onVerdictApplied }: { onVerdictApplied?: () => Promise<unknown> }) => (
    <button onClick={() => void onVerdictApplied?.()}>Write in the drawer</button>
  ),
}));

import { getAlertGroupEvents, getAlerts, getInvestigation } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts } from './Alerts';

const group = (o: Partial<AlertGroup>): AlertGroup => ({
  id: 'g1',
  name: 'ET POLICY Example beacon',
  kind: 'suricata',
  sev: 'high',
  count: 60,
  verdict: 'true_positive',
  conf: 0.9,
  latest: '2h ago',
  inherited: false,
  events: [],
  invId: 'INV-1',
  ...o,
});
const A = group({});
const B = group({ id: 'g2', name: 'ET INFO Example other', invId: undefined, verdict: 'untriaged' });

/** Events with a flow of their own each, so no two fold into one row. */
const events = (n: number, first: Partial<AlertEvent> = {}): AlertEvent[] =>
  Array.from({ length: n }, (_, i) => ({
    id: `ev-${i}`,
    src: '192.0.2.24',
    dst: `198.51.100.${i % 250}`,
    port: 1000 + i,
    host: 'sensor',
    ...(i === 0 ? first : {}),
  }));
const TP: Partial<AlertEvent> = { verdict: 'true_positive', conf: 0.9, invId: 'INV-1', investigated: true };
const FP: Partial<AlertEvent> = { verdict: 'false_positive', conf: 0.9, invId: 'INV-1', investigated: true };

/** The grid answers one page of `rows` for each read. */
const serve = (rows: AlertEvent[]) =>
  vi.mocked(getAlertGroupEvents).mockImplementation(async (_g, _q, page) =>
    rows.slice(page?.offset ?? 0, (page?.offset ?? 0) + (page?.size ?? 50)),
  );

beforeEach(() => {
  vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf([A, B]));
  vi.mocked(getAlertGroupEvents).mockReset();
  vi.mocked(getInvestigation).mockReset().mockResolvedValue({ id: 'INV-1', status: 'complete', name: A.name, actions: [] } as never);
});

const rowOf = (g: AlertGroup) => screen.getByText(g.name, { selector: '[data-testid="alert-name"], [data-testid="alert-name"] *' }).closest('[data-group-key]') as HTMLElement;

const mount = async () => {
  render(
    <MemoryRouter initialEntries={['/alerts?range=30d']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  await screen.findByText(A.name);
  flushEffects();
};
const expand = async (g: AlertGroup) => {
  await act(async () => {
    fireEvent.click(within(rowOf(g)).getByTestId('alert-name'));
  });
};
const openDrawer = async () => {
  await act(async () => {
    fireEvent.click(within(rowOf(A)).getByRole('button', { name: /^Open investigation/ }));
  });
  return screen.findByRole('button', { name: 'Write in the drawer' });
};

describe('a write in the drawer', () => {
  it('shows the new verdict on the row and on its events while the drawer is open', async () => {
    serve(events(3, TP));
    await mount();
    await expand(A);
    const write = await openDrawer();
    const lists = vi.mocked(getAlerts).mock.calls.length;
    vi.mocked(getAlerts).mockResolvedValue(queueOf([{ ...A, verdict: 'false_positive' }, B]));
    serve(events(3, FP));
    await act(async () => {
      fireEvent.click(write);
    });
    await waitFor(() => expect(within(rowOf(A)).queryByText('True positive')).toBeNull());
    // One chip on the row of the group and one on its event.
    expect(within(rowOf(A)).getAllByText('False positive').length).toBeGreaterThanOrEqual(2);
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(lists + 1);
    expect(screen.getByRole('button', { name: 'Write in the drawer' })).toBeInTheDocument();
  });

  it('keeps the events of Load more, and the selection of an event among them', async () => {
    serve(events(60, TP));
    await mount();
    await expand(A);
    await act(async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Load more' }));
    });
    const last = () => within(rowOf(A)).getAllByRole('checkbox', { name: /^Select the event/ }).slice(-1)[0];
    expect(within(rowOf(A)).getAllByRole('checkbox', { name: /^Select the event/ })).toHaveLength(60);
    fireEvent.click(last());
    const write = await openDrawer();
    serve(events(60, FP));
    await act(async () => {
      fireEvent.click(write);
    });
    await waitFor(() => expect(within(rowOf(A)).getAllByText('False positive').length).toBeGreaterThanOrEqual(1));
    expect(within(rowOf(A)).getAllByRole('checkbox', { name: /^Select the event/ })).toHaveLength(60);
    expect(last()).toBeChecked();
  });

  it('reads the events of a closed group again when it opens', async () => {
    serve(events(3, TP));
    await mount();
    await expand(A);
    await expand(A);
    const write = await openDrawer();
    serve(events(3, FP));
    await act(async () => {
      fireEvent.click(write);
    });
    await expand(A);
    expect(await within(rowOf(A)).findByText('False positive')).toBeInTheDocument();
  });

  // A case write with no answer calls the drawer read each 2.5 s. On a slow
  // grid each call opened one more read of the list.
  it('holds one read of the list open for five writes, then reads one more time', async () => {
    serve(events(3, TP));
    await mount();
    const write = await openDrawer();
    const lists = vi.mocked(getAlerts).mock.calls.length;
    const answers: ((q: ReturnType<typeof queueOf>) => void)[] = [];
    vi.mocked(getAlerts).mockImplementation(() => new Promise((r) => { answers.push(r); }));
    for (let i = 0; i < 5; i++) {
      await act(async () => {
        fireEvent.click(write);
      });
      flushEffects();
    }
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(lists + 1);
    await act(async () => answers[0](queueOf([A, B])));
    flushEffects();
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(lists + 2);
    await act(async () => answers[1](queueOf([{ ...A, verdict: 'false_positive' }, B])));
    flushEffects();
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(lists + 2);
    expect(within(rowOf(A)).getByText('False positive')).toBeInTheDocument();
  });

  it('reads the list again after a read that failed during a write', async () => {
    serve(events(3, TP));
    await mount();
    const write = await openDrawer();
    const lists = vi.mocked(getAlerts).mock.calls.length;
    let fail: (e: Error) => void = () => {};
    vi.mocked(getAlerts).mockImplementationOnce(() => new Promise((_, no) => { fail = no; }));
    for (let i = 0; i < 2; i++) {
      await act(async () => {
        fireEvent.click(write);
      });
      flushEffects();
    }
    await act(async () => fail(new Error('slow grid')));
    flushEffects();
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(lists + 2);
  });

  it('reads a first page again when a write happened before its answer', async () => {
    const answers: ((rows: AlertEvent[]) => void)[] = [];
    await mount();
    vi.mocked(getAlertGroupEvents).mockImplementation(() => new Promise((r) => { answers.push(r); }));
    await expand(A);
    const write = await openDrawer();
    await act(async () => {
      fireEvent.click(write);
    });
    expect(answers).toHaveLength(1);
    await act(async () => answers[0](events(1, TP)));
    flushEffects();
    expect(answers).toHaveLength(2);
    await act(async () => answers[1](events(1, FP)));
    flushEffects();
    expect(within(rowOf(A)).getByText('False positive')).toBeInTheDocument();
    expect(answers).toHaveLength(2);
  });

  it('reads the events again when a write happened during Load more', async () => {
    serve(events(60, TP));
    await mount();
    await expand(A);
    const more = await screen.findByRole('button', { name: 'Load more' });
    let land: (rows: AlertEvent[]) => void = () => {};
    vi.mocked(getAlertGroupEvents).mockImplementationOnce(() => new Promise((r) => { land = r; }));
    await act(async () => {
      fireEvent.click(more);
    });
    const write = await openDrawer();
    serve(events(60, FP));
    await act(async () => {
      fireEvent.click(write);
    });
    const pages = vi.mocked(getAlertGroupEvents).mock.calls.length;
    await act(async () => land(events(60, TP).slice(50)));
    flushEffects();
    // The page that was on its way can hold the old verdict.
    expect(vi.mocked(getAlertGroupEvents).mock.calls.length).toBe(pages + 1);
    expect(vi.mocked(getAlertGroupEvents).mock.lastCall?.[2]).toEqual({ size: 100, offset: 0 });
  });

  it('NEGATIVE CONTROL: a drawer with no write reads nothing again', async () => {
    serve(events(3, TP));
    await mount();
    await expand(A);
    const lists = vi.mocked(getAlerts).mock.calls.length;
    const pages = vi.mocked(getAlertGroupEvents).mock.calls.length;
    await openDrawer();
    flushEffects();
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(lists);
    expect(vi.mocked(getAlertGroupEvents).mock.calls.length).toBe(pages);
  });
});

describe('an event with no verdict', () => {
  it('reads Untriaged and offers Investigate', async () => {
    serve(events(2, TP));
    await mount();
    await expand(A);
    const row = within(rowOf(A));
    expect(await row.findByText('Untriaged')).toBeInTheDocument();
    expect(row.getAllByRole('button', { name: /^Investigate: / })).toHaveLength(1);
  });
});
