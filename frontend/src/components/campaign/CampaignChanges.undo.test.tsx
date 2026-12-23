import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { CampaignChange } from '../../lib/api';
import { huntChanges } from '../../lib/campaignViz';
import { UNDONE_MARK, changeMarkLabel, orderOfEvents } from '../../lib/campaignWords';
import { CampaignChanges } from './CampaignChanges';

// The Undo of a bulk Dismiss gives the earlier state back (owner decision
// 2026-12-19). The close of the press and the reopen of its Undo stay in the
// change log, both marked. No mark of the timeline and no hunt start reads them.
const PAIR: CampaignChange[] = [
  {
    id: 12,
    type: 'reopened',
    at: '2026-12-19T10:05:00Z',
    detail: { cause: 'undo', by: 'casey', pressId: 7, undoes: 11 },
    undone: true,
  },
  {
    id: 11,
    type: 'decided',
    at: '2026-12-19T10:00:00Z',
    detail: { decision: 'closed', reason: 'accepted_risk', by: 'casey' },
    undone: true,
  },
  { id: 10, type: 'formed', at: '2026-12-17T10:00:00Z', detail: {} },
];

describe('CampaignChanges: the undone pair of a bulk press', () => {
  it('keeps the close and the reopen in the log, each with the mark', () => {
    render(<CampaignChanges changes={PAIR} />);
    const rows = screen.getAllByTestId('campaign-change');
    expect(rows.map((r) => r.getAttribute('data-type'))).toEqual(['reopened', 'decided', 'formed']);
    expect(within(rows[0]).getByTestId('campaign-change-undone')).toHaveTextContent(UNDONE_MARK);
    expect(within(rows[1]).getByTestId('campaign-change-undone')).toHaveTextContent(UNDONE_MARK);
    expect(within(rows[2]).queryByTestId('campaign-change-undone')).toBeNull();
    expect(within(rows[0]).getByTestId('campaign-change-words').textContent).toBe(
      'casey pressed Undo on the bulk press. The close of the press ended, and the campaign waits as before the close. Undone',
    );
    expect(within(rows[1]).getByTestId('campaign-change-words').textContent).toBe(
      'casey closed the campaign. Reason: Accepted risk. Undone',
    );
  });

  it('control: a close that is no part of a pair has no mark', () => {
    render(<CampaignChanges changes={[{ ...PAIR[1], undone: false }]} />);
    expect(screen.queryByTestId('campaign-change-undone')).toBeNull();
  });

  it('gives the pair no step of the order line and no hunt start', () => {
    const steps = orderOfEvents({ ladder: [], changes: PAIR });
    expect(steps.filter((s) => s.type === 'decision')).toEqual([]);
    expect(huntChanges(PAIR).map((c) => c.id)).toEqual([10]);
    // A reopen of an undo that an older server did not mark starts no hunt either.
    expect(huntChanges([{ ...PAIR[0], undone: undefined }])).toEqual([]);
    // POSITIVE CONTROL: the same close with no pair is a step.
    expect(orderOfEvents({ ladder: [], changes: [{ ...PAIR[1], undone: false }] })).toHaveLength(1);
  });

  it('names the reopen of an undo on its mark', () => {
    expect(changeMarkLabel(PAIR[0])).toBe('Undo');
  });
});
