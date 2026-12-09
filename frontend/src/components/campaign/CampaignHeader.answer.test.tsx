// The answer of a hunt in the header of a campaign states where the finding
// stands, and the row "Waits on the analyst" holds it only when a count shows
// the same item (browser walk of the merged console, 2026-11-23, O5).
//
// Campaign 1 read "The hunt of 2026-11-22 20:58 UTC read this campaign and
// found new activity: Actor hit third host with Impacket tooling. The finding
// has no verdict yet." in the row "Waits on the analyst". The campaign list
// read "Waits on you 0", and Needs you read "Campaigns 0". On the hunt page,
// F1 read "Investigation failed, re-run.", so nothing moved the finding on.
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return { ...actual, getCampaignCloseScope: vi.fn(), acknowledgeCampaign: vi.fn(), getHunt: vi.fn() };
});
import { getCampaignCloseScope, getHunt, type CampaignDetail, type CampaignHuntAnswer } from '../../lib/api';
import { DemoProvider } from '../../lib/demo';
import type { FindingInvestigationStatus, HuntDetailData, HuntFinding } from '../../lib/types';
import { forbiddenWords } from '../../test/analystWords';
import { CAMPAIGN_CASE, CAMPAIGN_WAITS } from '../../test/campaign';
import { CampaignHeader } from './CampaignHeader';

const NOTHING = 'Nothing of this campaign waits on you.';
const HUNT = '01M83JSAK8P96R38S372ZBVTQN';

const ANSWER: CampaignHuntAnswer = {
  huntId: HUNT,
  huntAt: '2026-11-22T20:58:00Z',
  starter: 'campaign',
  outcome: 'new_activity',
  findingOrdinal: 0,
  findingTitle: 'Actor hit third host with Impacket tooling',
  findingRunId: '01RUNFAILED',
  findingVerdict: null,
  findingConfidence: null,
  findingWaits: false,
};

/** The hunt as the hunt page reads it: F1 with the status of its investigation. */
function huntWith(status: FindingInvestigationStatus): HuntDetailData {
  const finding = {
    title: ANSWER.findingTitle,
    detail: '',
    severity: 'high',
    category: 'threat',
    hosts: ['10.20.30.5'],
    citations: ['doc-1'],
    investigationStatus: status,
  } as HuntFinding;
  return { id: HUNT, findings: [finding] } as unknown as HuntDetailData;
}

function mount(answer: CampaignHuntAnswer, c: CampaignDetail = CAMPAIGN_CASE) {
  return render(
    <DemoProvider demo={false}>
      <MemoryRouter>
        <CampaignHeader campaign={{ ...c, answers: [answer] }} />
      </MemoryRouter>
    </DemoProvider>,
  );
}

const waitsRow = () => screen.getByTestId('campaign-row-waits');
// The answer that is a fact of the activity stands under the bottom line.
// The part Activity moved to a fold under the graphics (walk 2026-12-06,
// objects-w4).
const activityRow = () => screen.getByTestId('campaign-answer-fact');

beforeEach(() => {
  vi.mocked(getCampaignCloseScope).mockReset().mockResolvedValue({ alerts: 0, rules: 0, capped: false });
  vi.mocked(getHunt).mockReset().mockResolvedValue(huntWith('failed'));
});

describe('CampaignHeader: the answer whose finding has no verdict', () => {
  it('states the failed investigation and links to the hunt that holds the control', async () => {
    mount(ANSWER);
    const row = waitsRow();
    await waitFor(() =>
      expect(within(row).getByTestId('campaign-hunt-answer')).toHaveTextContent(
        'The investigation of the finding failed.',
      ),
    );
    const line = within(row).getByTestId('campaign-hunt-answer');
    expect(line).not.toHaveTextContent('no verdict yet');
    expect(line).not.toHaveTextContent('waits');
    expect(within(line).getByRole('link', { name: 'Open the hunt to investigate the finding' })).toHaveAttribute(
      'href',
      `/hunts/${HUNT}`,
    );
    expect(getHunt).toHaveBeenCalledWith(HUNT);
    // The row lists the stuck finding, so it does not also state that
    // nothing waits: one truth (review 2026-12-05, objects-1).
    expect(within(row).queryByTestId('campaign-nothing-waits')).toBeNull();
    expect(NOTHING).toBe('Nothing of this campaign waits on you.');
    expect(forbiddenWords(line)).toEqual([]);
    // Needs you does not count a stuck finding, and the campaign has a
    // decision: the aside reads "Follow-up" with no amber (review
    // 2026-12-06, objects-r1).
    expect(row.firstElementChild).toHaveTextContent('Follow-up');
    expect(row).toHaveAttribute('data-waits', 'false');
    expect(screen.getByTestId('campaign-header')).toHaveAttribute('data-tone', 'neutral');
  });

  it('states a cancelled investigation and a finding over the cap in the same row', async () => {
    vi.mocked(getHunt).mockResolvedValue(huntWith('cancelled'));
    const { unmount } = mount(ANSWER);
    await waitFor(() =>
      expect(within(waitsRow()).getByTestId('campaign-hunt-answer')).toHaveTextContent(
        'The investigation of the finding stopped before a verdict.',
      ),
    );
    unmount();
    vi.mocked(getHunt).mockResolvedValue(huntWith('over_cap'));
    mount(ANSWER);
    await waitFor(() =>
      expect(within(waitsRow()).getByTestId('campaign-hunt-answer')).toHaveTextContent(
        'The hunt reached its cap and opened no investigation for the finding.',
      ),
    );
  });

  it('keeps a finding whose investigation runs out of the row Waits on the analyst', async () => {
    vi.mocked(getHunt).mockResolvedValue(huntWith('running'));
    mount(ANSWER);
    await waitFor(() => expect(getHunt).toHaveBeenCalled());
    await waitFor(() => expect(within(waitsRow()).getByTestId('campaign-nothing-waits')).toBeInTheDocument());
    expect(within(waitsRow()).queryByTestId('campaign-hunt-answer')).toBeNull();
    expect(within(activityRow()).getByTestId('campaign-hunt-answer')).toHaveTextContent('The finding has no verdict yet.');
  });

  it('keeps the line out of the row while the hunt is not read', async () => {
    vi.mocked(getHunt).mockReturnValue(new Promise(() => {}));
    mount(ANSWER);
    await waitFor(() => expect(getHunt).toHaveBeenCalled());
    expect(within(waitsRow()).queryByTestId('campaign-hunt-answer')).toBeNull();
    expect(within(activityRow()).getByTestId('campaign-hunt-answer')).toHaveTextContent('The finding has no verdict yet.');
  });
});

describe('CampaignHeader: the answer that a count shows', () => {
  it('keeps a true positive that waits in the row, with no read of the hunt', async () => {
    // NEGATIVE CONTROL: Needs you counts the investigation, so the row states it.
    mount({ ...ANSWER, findingVerdict: 'true_positive', findingConfidence: 0.88, findingWaits: true });
    const line = within(waitsRow()).getByTestId('campaign-hunt-answer');
    expect(line).toHaveTextContent('The investigation of the finding: true positive 0.88. It waits on you.');
    expect(within(line).getByRole('link', { name: 'Open the hunt' })).toBeInTheDocument();
    await waitFor(() => expect(getCampaignCloseScope).not.toHaveBeenCalled());
    expect(within(waitsRow()).queryByTestId('campaign-nothing-waits')).toBeNull();
    expect(getHunt).not.toHaveBeenCalled();
    // A true positive that waits keeps the wait label and the amber rail.
    expect(waitsRow().firstElementChild).toHaveTextContent('What waits on you');
    expect(screen.getByTestId('campaign-header')).toHaveAttribute('data-tone', 'waits');
  });

  it('states a false positive under the bottom line, with no read of the hunt', () => {
    // NEGATIVE CONTROL: a finding with a verdict reads no hunt.
    mount({ ...ANSWER, findingVerdict: 'false_positive', findingConfidence: 0.62 });
    expect(within(activityRow()).getByTestId('campaign-hunt-answer')).toHaveTextContent(
      'The investigation of the finding: false positive 0.62.',
    );
    expect(getHunt).not.toHaveBeenCalled();
  });

  it('reads no hunt for an answer of a server that sends no verdict field', () => {
    // NEGATIVE CONTROL: an earlier server sends no facts of the finding.
    const { findingRunId: _r, findingVerdict: _v, findingConfidence: _c, findingWaits: _w, ...bare } = ANSWER;
    mount(bare);
    expect(within(activityRow()).getByTestId('campaign-hunt-answer')).toBeInTheDocument();
    expect(getHunt).not.toHaveBeenCalled();
  });
});

describe('CampaignHeader: one state word for the finding on every surface', () => {
  // Review 2026-12-05, objects-1: after a reopen, the bar stated the same
  // finding as "The finding has no verdict yet.", because it read the answer
  // with no status of its investigation.
  const REOPENED: CampaignDetail = {
    ...CAMPAIGN_WAITS,
    sinceDecision: {
      earlier: { decision: 'closed', reason: 'test_over', label: 'Test that is over', note: '', noteKnown: true, by: 'casey', at: '2026-11-15T01:01:12Z' },
      cause: 'analyst',
      reopenedAt: '2026-11-18T13:02:28Z',
      reopenedBy: 'casey',
      boundary: '2026-10-28T22:44:56Z',
      boundarySource: 'basis',
      runIds: [],
      investigations: 0,
      verdicts: [],
      authorized: 0,
      actors: [],
      targets: [],
      rules: 0,
      firstEvent: '2026-11-18T12:55:10Z',
      lastEvent: '2026-11-18T13:12:17Z',
      stage: null,
      stageBefore: 'action',
      stageNow: 'action',
      stageRose: false,
      newMachines: [],
    } as unknown as CampaignDetail['sinceDecision'],
  };

  it('states the failed investigation in the aside of a reopened campaign', async () => {
    mount(ANSWER, REOPENED);
    // A finding whose investigation stopped is work: the answer sits in the
    // aside, beside the decisions. The lines of the earlier decision moved
    // to the part "Decision in force" (review 2026-12-06).
    const bar = screen.getByTestId('campaign-row-waits');
    await waitFor(() =>
      expect(within(bar).getByTestId('campaign-hunt-answer')).toHaveTextContent('The investigation of the finding failed.'),
    );
    expect(screen.getAllByTestId('campaign-hunt-answer')).toHaveLength(1);
    expect(within(bar).getByTestId('campaign-hunt-answer')).not.toHaveTextContent('no verdict yet');
    expect(
      within(bar).getByRole('link', { name: 'Open the hunt to investigate the finding' }),
    ).toHaveAttribute('href', `/hunts/${HUNT}`);
    // The campaign waits on a decision, so nothing states that nothing waits.
    expect(screen.queryByTestId('campaign-nothing-waits')).toBeNull();
  });
});
