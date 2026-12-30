// Dogfood 2026-10-19, R2-D9: the NTLMv1 report and the WMIExec report covered
// one attack step and neither named the other. The report now carries a
// same-flow block beside the alert details, on the page and in the drawer.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationSiblings } from '../lib/api';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getInvestigationSiblings: vi.fn(),
  // The read of the count of the settled bar.
  getAckGroupScope: vi.fn().mockResolvedValue({ scope: 'group', count: 2, sentence: 'S.' }),
}));

import { getInvestigationSiblings } from '../lib/api';
import { Investigation } from './Investigation';

const NTLM = 'ET INFO NTLMv1 Session Setup Response - Challenge';

const baseInv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-WMI',
    groupId: 'ev-1',
    name: 'ET INFO Suspected Impacket WMIExec Activity',
    kind: 'suricata',
    host: '192.0.2.40',
    ip: '192.0.2.20',
    verdict: 'true_positive',
    conf: 0.72,
    rationale: 'Remote execution over WMI.',
    summary: [{ t: 'text', v: 'evidence' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    alert: {
      id: 'ev-1',
      rule: 'ET INFO Suspected Impacket WMIExec Activity',
      src: '192.0.2.40:49152',
      dst: '192.0.2.20:135',
      proto: 'tcp',
      action: 'allowed',
      time: new Date(Date.now() - 3_600_000).toISOString(),
      count: 2,
    },
    ...over,
  }) as Inv;

beforeEach(() => {
  vi.mocked(getInvestigationSiblings).mockReset();
  vi.mocked(getInvestigationSiblings).mockResolvedValue({
    siblings: [
      { name: NTLM, kind: 'suricata', verdict: 'false_positive', conf: 0.8, invId: 'INV-NTLM', signals: ['hosts'] },
    ],
    siblingCount: 1,
    reason: null,
  });
});

describe('the same-flow block of a report (R2-D9)', () => {
  it.each(['page', 'drawer'] as const)('shows on the %s with the opposite verdict named', async (layout) => {
    render(
      <MemoryRouter>
        <Investigation layout={layout} inv={baseInv()} />
      </MemoryRouter>,
    );
    const panel = await screen.findByTestId('same-flow-panel');
    expect(getInvestigationSiblings).toHaveBeenCalledWith('INV-WMI');
    expect(panel.textContent).toContain(NTLM);
    expect(panel.textContent).toContain('A false positive is between the same two machines at about the same time.');
  });

  it('the drawer hands Show to the screen around it', async () => {
    const onShowSibling = vi.fn();
    render(
      <MemoryRouter>
        <Investigation layout="drawer" inv={baseInv()} onShowSibling={onShowSibling} />
      </MemoryRouter>,
    );
    const panel = await screen.findByTestId('same-flow-panel');
    fireEvent.click(within(panel).getByRole('button', { name: `Show ${NTLM} in Alerts` }));
    expect(onShowSibling).toHaveBeenCalledWith(expect.objectContaining({ name: NTLM }));
  });

  it('the page links Show to the Alerts list', async () => {
    render(
      <MemoryRouter>
        <Investigation layout="page" inv={baseInv()} />
      </MemoryRouter>,
    );
    const panel = await screen.findByTestId('same-flow-panel');
    const link = within(panel).getByRole('link', { name: `Show ${NTLM} in Alerts` });
    expect(link.getAttribute('href')).toContain('/alerts?');
  });

  it('NEGATIVE CONTROL: a hunt has no alert, so the page asks for no flow', async () => {
    render(
      <MemoryRouter>
        <Investigation
          layout="page"
          inv={baseInv({
            kind: 'hunt',
            alert: undefined,
            subject: {
              type: 'hunt',
              hunt_id: '01HUNTABC000000000000000000',
              objective: 'Sweep for remote execution',
              finding_ordinals: [0],
              finding_titles: ['WMI execution'],
              lead_id: null,
              document_ids: [],
              observation_ids: [],
            },
          } as Partial<Inv>)}
        />
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getAllByText(/Sweep for remote execution/).length).toBeGreaterThan(0));
    expect(getInvestigationSiblings).not.toHaveBeenCalled();
    expect(screen.queryByTestId('same-flow-panel')).toBeNull();
  });
});

// Review of the design refresh, N2 (the open half of R15). On a false
// positive in the drawer, the write buttons of the decision stood above the
// line "A true positive is between the same two machines". The block of the flow then comes
// before the decision, with the one read that it makes. The decision does not
// wait for the read.
describe('the same-flow block before the decision in the drawer (N2)', () => {
  const WMI = 'ET INFO Suspected Impacket WMIExec Activity';
  const tpSibling: InvestigationSiblings = {
    siblings: [{ name: WMI, kind: 'suricata', verdict: 'true_positive', conf: 0.72, invId: 'INV-WMI', signals: ['hosts'] }],
    siblingCount: 1,
    reason: null,
  };
  const fp = (over: Partial<Inv> = {}) =>
    baseInv({ id: 'INV-NTLM', name: NTLM, verdict: 'false_positive', fallback: null, ...over } as Partial<Inv>);
  const follows = (first: Element, second: Element) =>
    Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);
  const drawer = (inv: Inv) =>
    render(
      <MemoryRouter>
        <Investigation layout="drawer" inv={inv} />
      </MemoryRouter>,
    );

  it('states a true positive on the flow before the Acknowledge of a false positive', async () => {
    vi.mocked(getInvestigationSiblings).mockResolvedValue(tpSibling);
    drawer(fp());
    const panel = await screen.findByTestId('same-flow-panel');
    expect(panel).toHaveTextContent('A true positive is between the same two machines at about the same time.');
    expect(follows(panel, await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' }))).toBe(true);
    expect(screen.getAllByTestId('same-flow-panel')).toHaveLength(1);
    expect(getInvestigationSiblings).toHaveBeenCalledTimes(1);
  });

  it('shows the decision while the read of the flow is on its way', async () => {
    vi.mocked(getInvestigationSiblings).mockReturnValue(new Promise(() => {}));
    drawer(fp());
    expect(await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' })).toBeEnabled();
    expect(screen.queryByTestId('same-flow-panel')).toBeNull();
  });

  it('NEGATIVE CONTROL: a flow with no true positive keeps the block after the decision', async () => {
    drawer(fp());
    const panel = await screen.findByTestId('same-flow-panel');
    expect(panel).not.toHaveTextContent('A true positive is between the same two machines');
    expect(follows(await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' }), panel)).toBe(true);
  });

  it('NEGATIVE CONTROL: the page keeps the block in its column, with one read', async () => {
    vi.mocked(getInvestigationSiblings).mockResolvedValue(tpSibling);
    render(
      <MemoryRouter>
        <Investigation layout="page" inv={fp()} />
      </MemoryRouter>,
    );
    const panel = await screen.findByTestId('same-flow-panel');
    expect(follows(await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' }), panel)).toBe(true);
    expect(getInvestigationSiblings).toHaveBeenCalledTimes(1);
  });

  it('shows no block of A on B while the read of B is on its way', async () => {
    vi.mocked(getInvestigationSiblings).mockImplementation((id: string) =>
      id === 'INV-NTLM' ? Promise.resolve(tpSibling) : new Promise(() => {}),
    );
    const { rerender } = drawer(fp());
    await screen.findByTestId('same-flow-panel');
    rerender(
      <MemoryRouter>
        <Investigation layout="drawer" inv={fp({ id: 'INV-B', name: 'ET POLICY Other rule' })} />
      </MemoryRouter>,
    );
    await waitFor(() => expect(getInvestigationSiblings).toHaveBeenCalledWith('INV-B'));
    expect(screen.queryByTestId('same-flow-panel')).toBeNull();
  });
});

// Review of the design refresh, X9. One read of the flow serves the page and
// the drawer since N2, and it ran for every status. A failed investigation
// shows no block of the flow, and each open of one still sent a search of
// the grid.
describe('the read of the flow of a failed investigation (X9)', () => {
  const flush = () => act(async () => { await Promise.resolve(); });

  it.each([
    ['page', 'error'],
    ['drawer', 'error'],
    ['page', 'cancelled'],
    ['drawer', 'interrupted'],
  ] as const)('the %s of an investigation with the status %s asks for no flow', async (layout, status) => {
    render(
      <MemoryRouter>
        <Investigation layout={layout} inv={baseInv({ status, verdict: 'untriaged', conf: 0 })} />
      </MemoryRouter>,
    );
    await flush();
    expect(getInvestigationSiblings).not.toHaveBeenCalled();
    expect(screen.queryByTestId('same-flow-panel')).toBeNull();
  });

  it('NEGATIVE CONTROL: an investigation on its way reads its flow once', async () => {
    render(
      <MemoryRouter>
        <Investigation layout="page" inv={baseInv({ status: 'investigating', verdict: 'untriaged', conf: 0 })} />
      </MemoryRouter>,
    );
    await waitFor(() => expect(getInvestigationSiblings).toHaveBeenCalledWith('INV-WMI'));
    expect(getInvestigationSiblings).toHaveBeenCalledTimes(1);
  });
});
