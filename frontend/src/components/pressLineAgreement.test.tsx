// The toast, the fold of Needs you and the chat card state one line for one
// press (round 2 of the bulk-chat release, integration).
//
// The acknowledge lane states the alerts of an Acknowledge press in four
// parts that add up to the plan. The bulk bar lane moved the toast above the
// bar at the bottom of the window. The toast and the fold read
// bulkResultLine. The chat card added the hint of the first failed item after
// it. That hint counts the alerts of one group, so a press of two groups read
// "8 alerts got no write." and then "5 alerts got no write." on the card,
// while the toast and the fold read 8 only.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPress } from '../lib/bulkApi';
import { bulkResultLine } from '../lib/bulkWords';
import type { ChatActionCard } from '../lib/chatActions';

vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
}));

import { getChatAction } from '../lib/chatActions';
import { ActionProposalCard } from './ActionProposalCard';
import { pressLineWords } from './queue/BulkPressFold';

/** A press of two alert groups: the first stopped on the grid, the second got no write. */
function ackPress(over: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 12,
    state: 'failed',
    verb: 'acknowledge',
    by: 'casey',
    at: '2026-12-19T10:00:00Z',
    reason: '',
    note: '',
    done: 0,
    skipped: [],
    failed: [
      {
        type: 'alert_group',
        id: 'suricata|ET A',
        reason: 'grid',
        hint: 'soc-ai acknowledged 0 alerts of the group. Security Onion did not answer 1 write. It can have taken effect. 5 alerts got no write.',
      },
    ],
    held_back: 1,
    unconfirmed: 0,
    cause: 'grid',
    remaining: 0,
    count: 2,
    total: 2,
    alerts: 0,
    alerts_failed: 0,
    alerts_unconfirmed: 1,
    alerts_no_write: 8,
    alerts_planned: 9,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...over,
  };
}

function card(press: BulkPress): ChatActionCard {
  return {
    id: 51,
    action: 'bulk.acknowledge',
    state: 'failed',
    mine: true,
    proposedFor: 'casey',
    label: 'Acknowledge 2 alert groups · 9 alerts',
    note: 'Writes to Security Onion.',
    lines: [],
    count: 2,
    sample: [],
    window: { since: null, until: '2026-12-19T10:00:00Z', label: 'The window ends at 2026-12-19 10:00 UTC.' },
    consoleHref: null,
    stakes: 'grid_write',
    writesSo: true,
    warning: null,
    highAlerts: null,
    canUndo: false,
    expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
    verb: 'acknowledge',
    needsReason: false,
    reasons: [],
    result: { press },
    resultLine: null,
    pressId: press.press_id,
  };
}

/** The result line of the fold: the words after the time and the operator. */
function foldLine(press: BulkPress): string {
  const words = pressLineWords(press);
  return words.slice(words.indexOf(' · ', words.indexOf(' · ') + 1) + 3);
}

async function cardLine(press: BulkPress): Promise<string> {
  vi.mocked(getChatAction).mockResolvedValue(card(press));
  render(
    <MemoryRouter>
      <ActionProposalCard actionRef={{ id: 51, token: 'tok-51' }} />
    </MemoryRouter>,
  );
  return (await screen.findByTestId('action-result')).textContent ?? '';
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('one press, one line on each surface', () => {
  it('states the four alert parts of an Acknowledge with the same numbers', async () => {
    const press = ackPress();
    const toast = bulkResultLine(press);
    expect(toast).toBe(
      'Acknowledged 0 of 9 alerts. Security Onion did not confirm the acknowledge of 1 alert. ' +
        '8 alerts got no write. Security Onion did not answer.',
    );
    expect(foldLine(press)).toBe(toast);
    expect(await cardLine(press)).toBe(toast);
  });

  it('states the cause of a press with no known cause once on each surface', async () => {
    const press = ackPress({ cause: null });
    const toast = bulkResultLine(press);
    expect(toast).toContain('5 alerts got no write.');
    expect(foldLine(press)).toBe(toast);
    expect(await cardLine(press)).toBe(toast);
  });

  it('states the line of a press of another verb with the same words', async () => {
    const press = ackPress({
      verb: 'archive',
      failed: [{ type: 'investigation', id: 'INV-1', reason: 'audit', hint: 'The audit trail did not take the record.' }],
      cause: 'audit',
      alerts_failed: null,
      alerts_unconfirmed: null,
      alerts_no_write: null,
      alerts_planned: null,
    });
    const toast = bulkResultLine(press);
    expect(foldLine(press)).toBe(toast);
    expect(await cardLine(press)).toBe(toast);
  });
});
