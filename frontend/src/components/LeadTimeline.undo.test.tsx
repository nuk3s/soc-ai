import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { UNDONE_MARK, liveDecisions } from '../lib/leadDecisions';
import { ShellProvider } from '../shell/ShellContext';
import { LeadTimeline, decisionSentence } from './LeadTimeline';

// The Undo of a bulk Dismiss gives the earlier state back (owner decision
// 2026-12-19). The dismissal of the press and the reopen of its Undo stay on
// the timeline, both marked.
const ENTRY = { note: null, hunt_id: null, investigation_id: null };
const DECISIONS = [
  { ...ENTRY, action: 'dismissed', at: '2026-12-19T10:00:00Z', by: 'casey', reason: 'benign_repeat', undone: true },
  { ...ENTRY, action: 'reopened', at: '2026-12-19T10:05:00Z', by: 'casey', reason: null, undone: true },
];
const LEAD = {
  id: 7,
  status: 'open',
  formed_at: '2026-12-17T10:00:00Z',
  updated_at: '2026-12-19T10:05:00Z',
  entities: [['host', '192.0.2.50']],
  kinds: ['novel_destination'],
  observations: [],
  decisions: DECISIONS,
};

describe('LeadTimeline: the undone pair of a bulk press', () => {
  it('marks both entries and states the reopen of the undo', () => {
    render(
      <MemoryRouter>
        <ShellProvider>
          <LeadTimeline lead={LEAD as never} />
        </ShellProvider>
      </MemoryRouter>,
    );
    const rows = screen.getAllByTestId('lead-decision');
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(within(row).getByTestId('lead-decision-undone')).toHaveTextContent(UNDONE_MARK);
    expect(rows[0]).toHaveTextContent('Reopened by casey with the Undo of the bulk press.');
  });

  it('counts the decisions in force, and names the undone rows apart (dogfood round 2, U-8)', () => {
    // Five presses and five Undos left ten undone rows and no decision in
    // force. The heading read "10 decisions".
    const pairs = Array.from({ length: 5 }, () => DECISIONS).flat();
    const { container } = render(
      <MemoryRouter>
        <ShellProvider>
          <LeadTimeline lead={{ ...LEAD, decisions: [...pairs, { ...DECISIONS[0], undone: false }] } as never} />
        </ShellProvider>
      </MemoryRouter>,
    );
    expect(container.textContent).toContain('0 observations · 1 decision · 10 undone entries');
  });

  it('control: a reopen of the analyst reads as before', () => {
    expect(decisionSentence({ ...DECISIONS[1], undone: false })).toBe(
      'Reopened by casey. The analyst put the lead back to decide again.',
    );
  });

  it('leaves the pair out of the decisions in force', () => {
    expect(liveDecisions(DECISIONS)).toEqual([]);
    expect(liveDecisions([{ ...DECISIONS[0], undone: false }])).toHaveLength(1);
  });
});
