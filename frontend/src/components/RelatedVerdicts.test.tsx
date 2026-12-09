// Lab round 2026-11-22, AC3. One DNS event gave a true positive that waited
// in the queue, a false positive of the same rule and the same second to a
// second resolver, two leads, two lead hunts and a scheduled hunt finding
// that needed more info. The page of the true positive named none of them.
// The investigation page lists the other verdicts on the activity, and the
// Needs you row states a disagreement with a link to that block.
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouItem, type RelatedActivity } from '../lib/api';
import { NeedsYou } from '../screens/NeedsYou';
import { forbiddenWords } from '../test/analystWords';
import { RelatedVerdicts, RelatedVerdictsLine, differingLine, disagreementLine, relatedOutcomeTone } from './RelatedVerdicts';

const EXAMPLE: RelatedActivity = {
  items: [
    {
      type: 'investigation',
      id: 'inv-f',
      href: '/investigation/inv-f',
      title: 'First-seen bucket query',
      verdict: 'needs_more_info',
      confidence: 0.6,
      outcome: null,
      eventAt: '2026-11-20T20:30:59Z',
      relation: 'cites_alert',
      sentence: 'The finding cites this alert.',
      superseded: false,
    },
    {
      type: 'investigation',
      id: 'inv-b',
      href: '/investigation/inv-b',
      title: 'ET INFO Example DNS Query to a Public Bucket Domain',
      verdict: 'false_positive',
      confidence: 0.65,
      outcome: null,
      eventAt: '2026-11-20T20:30:59Z',
      relation: 'same_detection',
      sentence: 'The same rule on the same machine, 0 seconds apart, to a second destination.',
      superseded: false,
    },
    {
      type: 'lead',
      id: '79',
      href: '/leads/79',
      title: 'Lead 79 on 10.20.30.5',
      verdict: null,
      confidence: null,
      outcome: 'Closed. An investigation closed the lead.',
      eventAt: null,
      relation: 'lead_of',
      sentence: 'The lead holds an observation of this alert.',
      superseded: false,
    },
    {
      type: 'hunt',
      id: 'hunt-s',
      href: '/hunts/hunt-s',
      title: 'Scheduled bucket hunt',
      verdict: null,
      confidence: null,
      outcome: 'Did not confirm a threat · 1 finding needs more info',
      eventAt: null,
      relation: 'cites_alert',
      sentence: 'Finding F1 of the hunt cites this alert.',
      superseded: false,
    },
    {
      type: 'investigation',
      id: 'inv-old',
      href: '/investigation/inv-old',
      title: 'ET INFO Example DNS Query to a Public Bucket Domain',
      verdict: 'false_positive',
      confidence: 0.6,
      outcome: null,
      eventAt: '2026-11-20T20:30:59Z',
      relation: 'same_alert',
      sentence: 'An earlier investigation of the same alert.',
      superseded: true,
    },
  ],
  more: 2,
  verdicts: ['true_positive', 'needs_more_info', 'false_positive'],
  worstVerdict: 'true_positive',
  verdictsDiffer: true,
};

function mountBlock(related: RelatedActivity | null | undefined, path = '/investigation/inv-a') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <RelatedVerdicts related={related} />
    </MemoryRouter>,
  );
}

describe('Other verdicts on this activity', () => {
  const scroll = vi.fn();
  beforeEach(() => {
    scroll.mockReset();
    Element.prototype.scrollIntoView = scroll;
  });

  it('states the disagreement first, then each object with its verdict and its relation', () => {
    mountBlock(EXAMPLE);
    const block = screen.getByTestId('related-verdicts');
    expect(within(block).getByText('Other verdicts on this activity')).toBeInTheDocument();
    expect(screen.getByTestId('related-verdicts-differ')).toHaveTextContent(
      'The verdicts on this activity differ: true positive, needs more info, false positive.',
    );
    const rows = screen.getAllByTestId('related-verdicts-row');
    expect(rows).toHaveLength(5);
    expect(rows[1]).toHaveTextContent('Investigation');
    expect(rows[1]).toHaveTextContent('False positive');
    expect(rows[1]).toHaveTextContent('The same rule on the same machine, 0 seconds apart, to a second destination.');
    expect(within(rows[1]).getByRole('link')).toHaveAttribute('href', '/investigation/inv-b');
    // A lead and a hunt state their outcome, in the words of their own pages.
    expect(rows[2]).toHaveTextContent('Lead');
    expect(rows[2]).toHaveTextContent('Closed. An investigation closed the lead.');
    expect(within(rows[3]).getByRole('link')).toHaveAttribute('href', '/hunts/hunt-s');
    // A replaced investigation says so.
    expect(rows[4]).toHaveTextContent('Replaced');
    expect(rows[0]).not.toHaveTextContent('Replaced');
    expect(block).toHaveTextContent('2 more objects relate to this activity.');
    expect(forbiddenWords(block)).toEqual([]);
  });

  // Review 2026-12-06, triage-x15: the lead and hunt lines showed the state
  // as plain text and no time. They now use the state chip and the UTC time
  // of the lists.
  it('shows the state of a lead or a hunt in the state chip, and its time in UTC', () => {
    const lead = { ...EXAMPLE.items[2], eventAt: '2026-11-20T20:31:00Z' };
    const hunt = { ...EXAMPLE.items[3], id: 'hunt-n', outcome: 'No threat found' };
    mountBlock({ ...EXAMPLE, items: [EXAMPLE.items[0], lead, hunt], more: 0 });
    const rows = screen.getAllByTestId('related-verdicts-row');
    const leadChip = within(rows[1]).getByTestId('related-verdicts-outcome');
    expect(leadChip).toHaveTextContent('Closed. An investigation closed the lead.');
    // Words with no known outcome are neutral: no colour states a guess.
    expect(leadChip).toHaveAttribute('data-tone', 'neutral');
    const time = within(rows[1]).getByTestId('related-verdicts-time');
    expect(time.tagName).toBe('TIME');
    expect(time).toHaveAttribute('data-time', 'utc');
    expect(time.textContent).toMatch(/2026-11-20 20:31 UTC/);
    // A known hunt outcome takes the tone of the lists.
    expect(within(rows[2]).getByTestId('related-verdicts-outcome')).toHaveAttribute('data-tone', 'ok');
    // NEGATIVE CONTROL: a hunt with no time draws no time, and an
    // investigation line keeps its verdict and draws no state chip.
    expect(within(rows[2]).queryByTestId('related-verdicts-time')).toBeNull();
    expect(within(rows[0]).queryByTestId('related-verdicts-outcome')).toBeNull();
    expect(within(rows[0]).queryByTestId('related-verdicts-time')).toBeNull();
  });

  it('maps only the words of a known hunt outcome to a tone', () => {
    expect(relatedOutcomeTone('Threat found')).toBe('threat');
    expect(relatedOutcomeTone('No answer')).toBe('waits');
    // NEGATIVE CONTROL: other words, and no words, are neutral.
    expect(relatedOutcomeTone('Did not confirm a threat · 1 finding needs more info')).toBe('neutral');
    expect(relatedOutcomeTone(null)).toBe('neutral');
  });

  it('draws no block for an empty set, and none when the server could not read it', () => {
    const { container, unmount } = mountBlock({ ...EXAMPLE, items: [], more: 0, verdicts: [], verdictsDiffer: false });
    expect(container).toBeEmptyDOMElement();
    unmount();
    expect(mountBlock(null).container).toBeEmptyDOMElement();
    expect(mountBlock(undefined).container).toBeEmptyDOMElement();
  });

  it('states no disagreement when the set holds one verdict', () => {
    const agree = { ...EXAMPLE, verdicts: ['false_positive'], worstVerdict: 'false_positive', verdictsDiffer: false };
    expect(disagreementLine(agree)).toBeNull();
    mountBlock(agree);
    expect(screen.getByTestId('related-verdicts')).toBeInTheDocument();
    expect(screen.queryByTestId('related-verdicts-differ')).toBeNull();
  });

  it('scrolls to the block when the link of Needs you opens the page', async () => {
    mountBlock(EXAMPLE, '/investigation/inv-a#related');
    await waitFor(() => expect(scroll).toHaveBeenCalled());
    expect(document.getElementById('related')).not.toBeNull();
  });

  it('does not scroll on a plain open of the page', async () => {
    mountBlock(EXAMPLE);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(scroll).not.toHaveBeenCalled();
  });
});

const TP: NeedsYouItem = {
  type: 'investigation',
  id: 'inv-a',
  title: 'ET INFO Example DNS Query to a Public Bucket Domain',
  detail: 'soc-ai recommends no action that the console can execute.',
  since: '2026-11-20T20:38:15Z',
  href: '/investigation/inv-a',
  verdict: 'true_positive',
  confidence: 0.68,
  relatedCount: 9,
  verdictsDiffer: true,
  differingVerdicts: 2,
  relatedGroupId: 'inv-a',
};

describe('The Needs you line', () => {
  it('counts the other verdicts that differ and links to the block', () => {
    expect(differingLine(TP)).toBe('2 other verdicts on this activity differ.');
    expect(differingLine({ ...TP, differingVerdicts: 1 })).toBe('1 other verdict on this activity differs.');
    render(
      <MemoryRouter>
        <RelatedVerdictsLine item={TP} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('needs-you-item-related')).toHaveAttribute('href', '/investigation/inv-a#related');
  });

  it('draws no line when no verdict differs, when the read failed, and on a lead', () => {
    expect(differingLine({ ...TP, verdictsDiffer: false, differingVerdicts: 0 })).toBeNull();
    expect(differingLine({ ...TP, verdictsDiffer: null, differingVerdicts: null, relatedCount: null })).toBeNull();
    expect(differingLine({ ...TP, differingVerdicts: undefined, verdictsDiffer: undefined })).toBeNull();
    expect(differingLine({ ...TP, type: 'lead', href: '/leads/79' })).toBeNull();
  });

  describe('on the page', () => {
    beforeEach(() => {
      vi.mocked(getNeedsYouItems)
        .mockReset()
        .mockResolvedValue({
          items: [TP, { ...TP, id: 'inv-c', href: '/investigation/inv-c', verdictsDiffer: false, differingVerdicts: 0 }],
          total: 2,
        });
      vi.mocked(getNeedsYouCount).mockReset().mockRejectedValue(new Error('not read'));
    });
    afterEach(() => vi.mocked(getNeedsYouItems).mockReset());

    it('shows the line on the row whose activity holds another verdict, and only there', async () => {
      render(
        <MemoryRouter initialEntries={['/needs-you']}>
          <NeedsYou />
        </MemoryRouter>,
      );
      const lines = await screen.findAllByTestId('needs-you-item-related');
      expect(lines).toHaveLength(1);
      expect(lines[0]).toHaveTextContent('2 other verdicts on this activity differ.');
      expect(lines[0].closest('[data-testid="needs-you-item"]')).toHaveTextContent(TP.title);
    });
  });
});
