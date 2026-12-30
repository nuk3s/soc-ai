// Lane investigation-actions, closing: the rule behind the drawer after a
// press of the card "No automatic action", the words of that card
// (AL-15), and the case that the Alerts page opened (CI-10).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AckGroupResult } from '../lib/api';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  getAckGroupScope: vi.fn().mockResolvedValue({
    tool: 'ack_alert',
    scope: 'group',
    count: 2,
    hosts: null,
    held: 0,
    rangeLabel: 'the last 24 hours',
    sentence: 'Acknowledge 2 alerts of this rule from the last 24 hours.',
    already: 0,
    recorded: false,
  }),
  ackGroup: vi.fn(),
}));

import { ackGroup } from '../lib/api';
import { Investigation } from './Investigation';

const RULE = 'ET SCAN Example sweep';
const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: RULE,
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'false_positive',
    conf: 0.82,
    rationale: 'A scanner of the team.',
    summary: [{ t: 'text', v: 'A scanner of the team.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const LAYOUTS = ['page', 'drawer'] as const;

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
  vi.mocked(ackGroup).mockReset();
});

describe('the rule on the Alerts list after an acknowledge of the settled bar', () => {
  const press = async (answer: AckGroupResult) => {
    vi.mocked(ackGroup).mockResolvedValue(answer);
    const onAcked = vi.fn();
    const onVerdictApplied = vi.fn();
    render(
      <MemoryRouter>
        <Investigation inv={inv()} layout="drawer" onAcked={onAcked} onVerdictApplied={onVerdictApplied} />
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByTestId('settled-ack')).toBeEnabled());
    fireEvent.click(screen.getByTestId('settled-ack'));
    const msg = await screen.findByTestId('settled-msg');
    return { onAcked, onVerdictApplied, msg };
  };

  it('keeps the rule when the press left alerts, and reads the list again', async () => {
    const { onAcked, onVerdictApplied, msg } = await press({ acked: 200, failed: 0, total: 200, capped: true, remaining: 12 });
    expect(msg).toHaveTextContent('12 alerts left. Press again to continue');
    expect(onAcked).not.toHaveBeenCalled();
    expect(onVerdictApplied).toHaveBeenCalledTimes(1);
  });

  it('keeps the rule when the answer states only that the press stopped at its limit', async () => {
    const { onAcked, onVerdictApplied } = await press({ acked: 200, failed: 0, total: 200, capped: true });
    expect(onAcked).not.toHaveBeenCalled();
    expect(onVerdictApplied).toHaveBeenCalledTimes(1);
  });

  it('keeps the rule and reads the list again when some writes failed', async () => {
    const { onAcked, onVerdictApplied } = await press({ acked: 1, failed: 1, total: 2, capped: false, failed_cause: 'grid' });
    expect(onAcked).not.toHaveBeenCalled();
    expect(onVerdictApplied).toHaveBeenCalledTimes(1);
  });

  it('keeps the rule when a part of the grid did not answer the read (X-05)', async () => {
    const { onAcked, onVerdictApplied, msg } = await press({ acked: 2, failed: 0, total: 2, capped: false, remaining: 0, read_incomplete: true });
    expect(msg).toHaveTextContent(
      'soc-ai did not read every alert of this alert group. Some alerts can still be open.',
    );
    expect(onAcked).not.toHaveBeenCalled();
    expect(onVerdictApplied).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: a press on each alert hides the rule', async () => {
    const { onAcked, onVerdictApplied } = await press({ acked: 2, failed: 0, total: 2, capped: false, remaining: 0 });
    expect(onAcked).toHaveBeenCalledWith(RULE, 'suricata');
    expect(onVerdictApplied).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a press that wrote nothing hides nothing and reads nothing', async () => {
    const { onAcked, onVerdictApplied } = await press({ acked: 0, failed: 0, total: 0, capped: false, already_acked: 2 });
    expect(onAcked).not.toHaveBeenCalled();
    expect(onVerdictApplied).not.toHaveBeenCalled();
  });
});

describe('AL-15: the words of the settled bar', () => {
  it.each(LAYOUTS)('names the alert group in the %s', (layout) => {
    render(
      <MemoryRouter>
        <Investigation inv={inv()} layout={layout} />
      </MemoryRouter>,
    );
    const bar = screen.getByTestId('settled-bar');
    expect(bar).toHaveTextContent('Acknowledge this alert group to close it.');
    expect(bar).toHaveTextContent('Escalate this alert group to open a Security Onion case.');
    expect(bar.textContent).not.toMatch(/this detection/);
  });
});

// The Alerts page put the alert on a case, and the one action of the page is an
// acknowledge. The server takes the case from the record of soc-ai and reads
// no grid, so it sends alertCasesComplete false
// (tests/test_p162_timeline_fields_close.py).
describe('CI-10: a case that the Alerts page opened', () => {
  const ack: RecommendedAction = {
    id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale: 'A scanner of the team.', waits: false, applied: true,
  };

  it.each(LAYOUTS)('is in the override dialog of the %s', (layout) => {
    render(
      <MemoryRouter>
        <Investigation
          inv={inv({ actions: [ack], alertCases: [{ id: 'case-77', url: null }], alertCasesComplete: false })}
          layout={layout}
        />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getAllByRole('button', { name: /Override verdict/ })[0]);
    const lines = within(screen.getByTestId('override-dialog')).getAllByTestId('override-case');
    expect(lines.map((l) => l.textContent)).toEqual([
      'soc-ai found the alert on the case case-77. The override does not change the case.',
    ]);
  });
});
