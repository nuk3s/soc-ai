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
import { LeadsStrip } from './LeadsStrip';

// ---------------------------------------------------------------------------
// The second walk on the range, 2026-11-23, K5. Lead 22 read "Hunt result:
// confirmed a threat. Answer: No malicious indication: the only record of the
// address on this grid is one failed SSH login attempt". The label came from
// the verdict of the investigation of the hunt finding, a true positive. The
// answer came from the narrative of the hunt. The row now names both sources
// when the verdicts decide the result. The outcome code does not change.
// ---------------------------------------------------------------------------

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();
const ANSWER =
  'No malicious indication: the only record of 10.20.30.5 on this grid is one failed SSH login attempt, and no follow-up event exists.';

const lead = (over: Partial<Lead>): Lead => ({
  id: 22,
  status: 'promoted',
  formed_at: iso(HOUR),
  updated_at: iso(HOUR),
  entities: [['host', '10.20.30.5']],
  kinds: ['alert'],
  weight_at_formation: 1,
  scope_count: 1,
  hunt_id: 'H22',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_threat_count: 0,
  closed_by_hunt_verdicts: true,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const resultOf = async (rows: Lead[], id: number) => {
  vi.mocked(getLeads).mockResolvedValue(rows);
  render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
  return within(await screen.findByTestId(`lead-${id}`)).getByTestId(`lead-hunt-result-${id}`);
};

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

describe('a lead row whose result the verdicts decide', () => {
  // Review 2026-12-05, hunt-1: the row read a red "threat" over the hunt
  // answer "No malicious indication". The verdicts and the answer state
  // opposite things, so the row names each source in its sentence and the
  // pill wears no red.
  it('names the hunt answer and the verdicts when they state opposite things', async () => {
    const line = await resultOf(
      [
        lead({
          hunt_outcome: 'threats_confirmed',
          hunt_outcome_label: '1 confirmed · 0 need more info · of 1 threat finding',
          hunt_answer: ANSWER,
        }),
      ],
      22,
    );
    // The verdicts first, then the named model sentence (hunt-x1).
    expect(line.textContent).toBe(
      'An investigation of a hunt finding confirmed a threat. Hunt answer: no malicious indication.',
    );
    // The outcome code and the key of the result stay.
    expect(line.getAttribute('data-hunt-result')).toBe('threat');
    const pill = within(screen.getByTestId('lead-22')).getByTestId('lead-status');
    expect(pill).not.toHaveAttribute('data-tone', 'threat');
  });

  it('states the answer alone when it states no assessment', async () => {
    const line = await resultOf(
      [
        lead({ id: 31, hunt_outcome: 'no_threat_confirmed', hunt_answer: 'The login came from the backup job.' }),
        lead({
          id: 32,
          hunt_outcome: 'not_confirmed',
          hunt_outcome_label: 'Did not confirm a threat · 1 finding needs more info',
          hunt_answer: 'The grid holds one record of the account.',
        }),
      ],
      31,
    );
    expect(line.textContent).toBe('The login came from the backup job.');
    expect(within(screen.getByTestId('lead-32')).getByTestId('lead-hunt-result-32').textContent).toBe(
      'The grid holds one record of the account.',
    );
    // The pill states the close on the verdicts, and its label the result.
    const pill = within(screen.getByTestId('lead-32')).getByTestId('lead-status');
    expect(pill.textContent).toBe('Closed');
    expect(pill.getAttribute('data-label')).toContain('did not confirm a threat');
  });

  it('keeps an earlier threat in the sentence', async () => {
    const line = await resultOf(
      [
        lead({
          status: 'hunting',
          hunt_outcome: 'no_threat_confirmed',
          hunt_count: 2,
          hunt_threat_count: 1,
          hunt_answer: 'The login came from the backup job.',
          hunt_not_checked: ['TLS payloads. The grid holds no decrypted flow.'],
        }),
      ],
      22,
    );
    expect(line.textContent).toBe('The login came from the backup job. An earlier hunt found a threat.');
  });

  // NEGATIVE CONTROL. A result from the report of the hunt and its answer
  // have one source. The row states the answer, and the pill keeps its tone.
  it('NEGATIVE CONTROL: keeps the tone when the hunt report decides the result', async () => {
    const line = await resultOf(
      [
        lead({ id: 41, status: 'hunting', hunt_outcome: 'threats', hunt_threat_count: 1, hunt_answer: 'The host ran a reverse shell.' }),
        lead({ id: 42, status: 'hunting', hunt_outcome: 'clean', hunt_answer: 'No malicious indication.' }),
      ],
      41,
    );
    // The chip states the result, so the row states the answer alone (LEAD
    // RULING hunt-x5). Only an answer that reads clean follows the result
    // (skeptic round 4, hunt-r1).
    expect(line.textContent).toBe('The host ran a reverse shell.');
    expect(within(screen.getByTestId('lead-41')).getByTestId('lead-status')).toHaveAttribute('data-tone', 'threat');
    expect(within(screen.getByTestId('lead-42')).getByTestId('lead-hunt-result-42').textContent).toBe(
      'No malicious indication.',
    );
  });

  // NEGATIVE CONTROL. A verdict result with no answer prints one source, and
  // it agrees with the pill.
  it('NEGATIVE CONTROL: keeps the words of a verdict result with no answer', async () => {
    const line = await resultOf([lead({ hunt_outcome: 'threats_confirmed' })], 22);
    expect(line.textContent).toBe('Hunt result: confirmed a threat.');
  });
});
