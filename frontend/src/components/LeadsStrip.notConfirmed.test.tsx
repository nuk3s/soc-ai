import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, type Lead } from '../lib/api';
import { leadLines } from '../lib/hostSituation';
import { OUTCOME_LABELS, outcomeLabel } from '../lib/labels';
import { LEAD_OUTCOME_WORDS, huntRecordSentence, leadHuntResult, leadHuntSentence } from '../lib/leadWords';
import { closedOnVerdictsLabel, leadFoundThreat, LeadsStrip } from './LeadsStrip';

// ---------------------------------------------------------------------------
// LE1 of the lab round of 2026-11-22. A closed lead read "Closed. 0 confirmed ·
// 1 not judged · of 1 threat finding." and, in the same row, "Hunt result:
// confirmed no threat". Its one threat finding needed more info. The server
// now sends `not_confirmed` with its own label, and every lead surface reads
// that code or that label.
// ---------------------------------------------------------------------------

const LABEL = 'Did not confirm a threat · 1 finding needs more info';
const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const lead = (over: Partial<Lead>): Lead => ({
  id: 80,
  status: 'promoted',
  formed_at: iso(5 * HOUR),
  updated_at: iso(5 * HOUR),
  entities: [['host', '10.20.30.5']],
  kinds: ['catalog_match'],
  weight_at_formation: 1.2,
  scope_count: 1,
  hunt_id: 'H80',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_threat_count: 0,
  closed_by_hunt_verdicts: true,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const notConfirmed = (over: Partial<Lead> = {}) =>
  lead({ hunt_outcome: 'not_confirmed', hunt_outcome_label: LABEL, ...over });

beforeEach(() => {
  vi.mocked(getLeads).mockReset();
  vi.mocked(getLeadCounts).mockReset().mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou).mockReset().mockResolvedValue({
    unread_shadow_hits: 0,
    leads_needing_decision: 0,
    total: 0,
    lead_auto_hunt: false,
  });
});

describe('a hunt that did not confirm a threat', () => {
  it('reads one set of words on the pill and on the Hunt result line', async () => {
    vi.mocked(getLeads).mockResolvedValue([notConfirmed()]);
    render(
      <MemoryRouter>
        <LeadsStrip status="all" />
      </MemoryRouter>,
    );
    const row = await screen.findByTestId('lead-80');
    expect(within(row).getByTestId('lead-status')).toHaveAttribute(
      'data-label',
      'Closed. The lead hunt did not confirm a threat · 1 finding needs more info.',
    );
    const result = within(row).getByTestId('lead-hunt-result-80');
    expect(result).toHaveTextContent('Hunt result: did not confirm a threat · 1 finding needs more info.');
    expect(result).toHaveAttribute('data-hunt-result', 'not_confirmed');
    // The defect: the row read a clean answer over an open finding.
    expect(row).not.toHaveTextContent('confirmed no threat');
    expect(row).not.toHaveTextContent('not judged');
  });

  it('reads the code in each lead sentence', () => {
    expect(leadHuntResult(notConfirmed())).toEqual({
      key: 'not_confirmed',
      words: 'did not confirm a threat · 1 finding needs more info',
    });
    // An older server sends the code alone.
    expect(leadHuntResult(notConfirmed({ hunt_outcome_label: null })).words).toBe('did not confirm a threat');
    expect(
      leadHuntSentence({ hunts: [{ status: 'complete', outcome: 'not_confirmed', started_at: null }] }),
    ).toBe('The newest lead hunt did not confirm a threat.');
    expect(
      huntRecordSentence([
        { status: 'complete', outcome: 'not_confirmed' },
        { status: 'complete', outcome: 'clean' },
      ]),
    ).toBe('0 of 2 hunts found a threat. The newest lead hunt did not confirm a threat.');
    expect(closedOnVerdictsLabel(LABEL)).toBe(
      'Closed. The lead hunt did not confirm a threat · 1 finding needs more info.',
    );
    // The Dismiss form warns of the open finding, as the lead page does.
    expect(leadFoundThreat(notConfirmed())).toBe(true);
    expect(OUTCOME_LABELS.not_confirmed.tone).toBe('warn');
    expect(outcomeLabel('not_confirmed')).toBe('Did not confirm a threat');
    expect(LEAD_OUTCOME_WORDS.not_confirmed).toBe('did not confirm a threat');
  });

  it('reads the code on the host page and ranks the lead after a threat and before a gap', () => {
    const open = (id: number, outcome: string, label: string) =>
      lead({ id, status: 'hunting', closed_by_hunt_verdicts: false, hunt_outcome: outcome, hunt_outcome_label: label });
    const lines = leadLines([open(3, 'clean', 'No threat found'), open(4, 'gap', 'No threat found, visibility gap'), open(5, 'not_confirmed', LABEL)]);
    expect(lines[0].text).toBe('Lead 5 waits on a decision. Its hunt did not confirm a threat.');
    expect(lines[0].tone).toBe('info');
    const threat = leadLines([open(5, 'not_confirmed', LABEL), open(6, 'threats', 'Threat found')]);
    expect(threat[0].text).toBe('Lead 6 waits on a decision. Its hunt found a threat.');
    expect(threat[0].tone).toBe('alarm');
  });
});

// NEGATIVE CONTROLS: the two neighbours of the new code keep their words.
describe('the outcomes beside it', () => {
  it('reads a hunt whose every threat finding is a false positive as no threat', () => {
    const refuted = lead({ hunt_outcome: 'no_threat_confirmed', hunt_outcome_label: 'No threat confirmed' });
    expect(leadHuntResult(refuted)).toEqual({ key: 'no_threat', words: 'confirmed no threat' });
    expect(closedOnVerdictsLabel('No threat confirmed')).toBe('Closed. The lead hunt confirmed no threat.');
    expect(leadFoundThreat(refuted)).toBe(false);
    const open = { ...refuted, status: 'hunting', closed_by_hunt_verdicts: false };
    expect(leadLines([open])[0].text).toBe('Lead 80 waits on a decision. Its hunt confirmed no threat.');
  });

  it('reads one true positive as a confirmed threat', () => {
    const label = '1 confirmed, 1 needs more info, of 2 threat findings';
    const confirmed = lead({ hunt_outcome: 'threats_confirmed', hunt_outcome_label: label, hunt_threat_count: 1 });
    expect(leadHuntResult(confirmed)).toEqual({ key: 'threat', words: 'confirmed a threat' });
    expect(closedOnVerdictsLabel(label)).toBe(`Closed. ${label}.`);
    expect(leadFoundThreat(confirmed)).toBe(true);
  });

  it('reads a hunt with no threat finding as no threat found', () => {
    const clean = lead({ status: 'hunting', closed_by_hunt_verdicts: false, hunt_outcome: 'clean', hunt_outcome_label: 'No threat found' });
    expect(leadHuntResult(clean)).toEqual({ key: 'no_threat', words: 'found no threat' });
    expect(leadLines([clean])[0].text).toBe('Lead 80 waits on a decision. Its hunt found no threat.');
  });
});
