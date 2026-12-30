// Panel 1.6.2, F6: an override replaces the actions, so no card named the
// person who opened the case or acknowledged the alert.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { EarlierReceipt, Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { earlierReceiptWords } from '../lib/earlierReceipts';
import { Investigation } from './Investigation';

const AT = '2026-10-06T10:00:00Z';
const act = (over: Partial<EarlierReceipt>): EarlierReceipt => ({
  action: 'escalated',
  by: 'admin',
  at: AT,
  caseId: 'case-7',
  already: false,
  ...over,
});

const mount = (earlierReceipts: EarlierReceipt[] | undefined, via = 'manual') =>
  render(
    <MemoryRouter>
      <Investigation
        inv={
          {
            id: 'INV-1',
            groupId: 'ev-1',
            name: 'ET EXPLOIT Example',
            kind: 'suricata',
            host: '192.0.2.10',
            ip: '198.51.100.7',
            verdict: 'false_positive',
            conf: 1,
            rationale: 'Verdict set by alice: A test.',
            summary: [{ t: 'text', v: 'x' }],
            status: 'complete',
            elapsedLabel: '1m',
            actions: [],
            timeline: [],
            nodes: [],
            edges: [],
            seedChat: [],
            resolution: {
              original_verdict: 'true_positive',
              resolved_via: via,
              resolved_by: 'alice',
              resolved_at: '2026-10-06T11:09:00+00:00',
            },
            earlierReceipts,
          } as unknown as Inv
        }
        layout="page"
      />
    </MemoryRouter>,
  );

describe('the presses before an analyst verdict', () => {
  it('stand under the override with the person, the time and the case', () => {
    mount([act({}), act({ action: 'acknowledged', by: 'bob', caseId: null })]);
    const rows = screen.getAllByTestId('earlier-receipt');
    expect(rows.map((r) => r.textContent)).toEqual([
      'admin put the alert on the case case-7 in Security Onion. The verdict does not close the case.2026-10-06 10:00 UTC',
      'bob acknowledged the alert in Security Onion.2026-10-06 10:00 UTC',
    ]);
    const override = screen.getByTestId('override-receipt');
    expect(override.compareDocumentPosition(rows[0]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('stand on the page after a verdict that an analyst set in chat', () => {
    mount([act({})], 'chat');
    expect(screen.getByTestId('earlier-receipt')).toHaveTextContent(
      'admin put the alert on the case case-7 in Security Onion. The verdict does not close the case.',
    );
    // The receipt of the verdict itself names the chat (P-09).
    expect(screen.getByTestId('override-receipt')).toHaveTextContent('in chat.');
  });

  it('NEGATIVE CONTROL: no line with no earlier press, and from an older server', () => {
    const { unmount } = mount([]);
    expect(screen.queryByTestId('earlier-receipt')).toBeNull();
    unmount();
    mount(undefined);
    expect(screen.getByTestId('override-receipt')).toBeInTheDocument();
    expect(screen.queryByTestId('earlier-receipt')).toBeNull();
  });

  it('claims no write that the record does not state', () => {
    expect(earlierReceiptWords(act({ action: 'acknowledged', already: true }))).toBe(
      'pressed Acknowledge. The alert was acknowledged in Security Onion before the press.',
    );
    expect(earlierReceiptWords(act({ action: 'acknowledged', already: null }))).toBe(
      'pressed Acknowledge. The record does not state whether the press acknowledged the alert.',
    );
    expect(earlierReceiptWords(act({ already: true, caseId: null }))).toBe(
      'pressed Escalate to case. The alert was on a case before the press. The verdict does not close the case.',
    );
    expect(earlierReceiptWords(act({ already: null }))).toBe(
      'pressed Escalate to case. The record does not state whether the press put the alert on the case case-7.',
    );
    expect(earlierReceiptWords(act({ action: 'commented' }))).toBe('added a comment to the case case-7 in Security Onion.');
  });
});
