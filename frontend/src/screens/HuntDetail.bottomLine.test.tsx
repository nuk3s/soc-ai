// L1 (review 2026-11-12): the hunt page states its bottom line first, and the
// findings come before the charts and the timelines. The findings started
// about 2,000 px down, under the lead timeline, two charts, a node map and the
// diff. The strip read "Investigations 4 of 4" with a check beside a card that
// read "Investigation failed, re-run." Every time is an offset from Date.now().
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { HuntDetailData, HuntFinding } from '../lib/types';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const finding = (title: string, over: Partial<HuntFinding> & Record<string, unknown> = {}) =>
  ({
    title,
    detail: 'The host sent 40 connections at a fixed interval to 203.0.113.5.',
    severity: 'high',
    category: 'threat',
    hosts: ['192.0.2.10'],
    citations: ['doc-0001-first'],
    ...over,
  }) as HuntFinding;

const tp = (n: number) => ({
  investigationId: `I-${n}`,
  investigationStatus: 'complete' as const,
  verdict: 'true_positive',
  pendingActions: 0,
});

const HUNT: HuntDetailData = {
  id: 'H-9',
  objective: 'Hunt for beacons from 192.0.2.10',
  kind: 'scheduled',
  status: 'complete',
  narrative:
    '## Assessment\n**The host beaconed** to one rare external address. The beacon ran for six hours.',
  findings: [
    finding('Beacon one', tp(1)),
    finding('Beacon two', tp(2)),
    finding('Beacon three', tp(3)),
    finding('Beacon four', { investigationId: 'I-4', investigationStatus: 'failed' as const }),
    finding('No DNS logs', { category: 'visibility_gap' }),
  ],
  affectedHosts: ['192.0.2.10'],
  mitreTechniques: [],
  recommendedActions: [],
  charts: [],
  confidence: 0.7,
  startedBy: 'scheduler',
  elapsedLabel: '6m 0s',
  elapsedSec: 360,
  ts: iso(2 * HOUR),
  timeline: [],
  diff: null,
  outcome: 'threats_confirmed',
  outcome_label: '3 confirmed · 1 needs more info · of 4 threat findings',
  findingsInvestigated: 4,
  findingsTotal: 4,
  findingsConfirmed: 3,
  findingsFalsePositive: 0,
  threatFindingCount: 4,
};

const getHunt = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt,
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
}));

import { HuntDetail, narrativeHasMore, narrativeLead, narrativeOpening } from './HuntDetail';
import { flushEffects } from '../test/flushEffects';

function mount(at = '/hunts/H-9') {
  return render(
    <MemoryRouter initialEntries={[at]}>
      <Routes>
        <Route path="/hunts/:id" element={<HuntDetail />} />
      </Routes>
    </MemoryRouter>,
  );
}

const follows = (a: Node, b: Node) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

beforeEach(() => {
  getHunt.mockReset().mockResolvedValue(HUNT);
});

describe('the brief of the hunt page', () => {
  it('states the answer and one support line in "What the hunt found"', async () => {
    mount();
    const line = await screen.findByTestId('hunt-bottom-line');
    expect(within(screen.getByTestId('hunt-found')).getByTestId('hunt-bottom-line')).toBe(line);
    expect(within(line).getByTestId('hunt-bottom-line-narrative').textContent?.trim()).toBe(
      'The host beaconed to one rare external address. The beacon ran for six hours.',
    );
    // The findings by type, then the threat count sentence once.
    expect(within(line).getByTestId('hunt-bottom-line-count').textContent).toBe(
      '5 findings: 4 threat findings, 1 visibility gap. Verdicts: 3 confirmed · 1 with no verdict yet · of 4 threat findings.',
    );
    // The chip reads the short label. The server label holds the count sentence.
    expect(screen.getByTestId('hunt-disposition').textContent).toBe('3 threat findings confirmed');
  });

  it('states the count sentence once in the brief and once in the flow strip', async () => {
    mount();
    const brief = await screen.findByTestId('hunt-brief');
    const count = '3 confirmed · 1 with no verdict yet · of 4 threat findings';
    const text = brief.textContent ?? '';
    expect(text.split(count).length - 1).toBe(2);
    expect(within(screen.getByTestId('flow-strip')).getByTestId('flow-step-verdicts').textContent).toContain(count);
  });

  it('orders the brief: title, why, found, what waits, then the flow strip', async () => {
    mount();
    const brief = await screen.findByTestId('hunt-brief');
    const parts = ['hunt-title', 'hunt-why', 'hunt-found', 'hunt-next', 'flow-strip'].map((id) =>
      within(brief).getByTestId(id),
    );
    for (let i = 1; i < parts.length; i += 1) expect(follows(parts[i - 1], parts[i])).toBe(true);
    // The tour anchor of the hero stays on the brief.
    expect(brief.dataset.tour).toBe('hunt-hero');
    // The definition of a hunt is the last line of the page.
    const define = screen.getByTestId('define-hunt');
    expect(follows(brief, define)).toBe(true);
    expect(follows(screen.getByText('Hunt timeline'), define)).toBe(true);
    // It sits in a closed fold, so it is no paragraph of the first screen
    // (review 2026-12-06, hunt-w9).
    const fold = screen.getByTestId('hunt-what-is');
    expect(fold.tagName).toBe('DETAILS');
    expect(fold.hasAttribute('open')).toBe(false);
    expect(fold.contains(define)).toBe(true);
  });

  it('puts the pictures first, then the findings, the whole narrative and the timelines', async () => {
    // Dogfood 2026-11-17, AB3: the map and the charts came last, under the
    // long text. They lead. The findings follow them, and the whole narrative
    // follows the findings: the brief states its first two sentences
    // (design refresh 2026-11-22).
    getHunt.mockResolvedValue({
      ...HUNT,
      narrative: `${HUNT.narrative} No other host talked to the address.`,
    });
    mount();
    const findings = await screen.findByText('Findings');
    const pictures = screen.getByText('Visual summary');
    expect(follows(screen.getByTestId('hunt-brief'), pictures)).toBe(true);
    expect(follows(pictures, findings)).toBe(true);
    expect(follows(findings, screen.getByText('Narrative'))).toBe(true);
    expect(follows(screen.getByText('Narrative'), screen.getByText('Hunt timeline'))).toBe(true);
    // The brief keeps to two sentences.
    expect(screen.getByTestId('hunt-bottom-line-narrative').textContent?.trim()).toBe(
      'The host beaconed to one rare external address. The beacon ran for six hours.',
    );
  });

  // Round 3 H3: the answer of a manual hunt showed "t_first_seen" raw.
  it('states a tool id of the answer in words, and the hover keeps the id', async () => {
    getHunt.mockResolvedValue({ ...HUNT, narrative: 't_first_seen dates the service to this week. No older record names it.' });
    mount();
    const answer = await screen.findByTestId('hunt-bottom-line-narrative');
    expect(answer.textContent).not.toContain('t_first_seen');
    expect(within(answer).getByTestId('tool-words').getAttribute('title')).toContain('t_first_seen');
  });

  // NEGATIVE CONTROL. A narrative of two sentences is whole in the brief.
  // The page does not state it a second time.
  it('shows no Narrative section when the brief holds the whole narrative', async () => {
    mount();
    await screen.findByText('Findings');
    expect(screen.queryByText('Narrative')).toBeNull();
  });

  it('leaves the Investigations step amber when one investigation failed', async () => {
    mount();
    const strip = await screen.findByTestId('flow-strip');
    const step = within(strip).getByTestId('flow-step-investigations');
    expect(step.dataset.state).toBe('next');
    expect(step.dataset.tone).toBe('warn');
    expect(step.textContent).toContain('3 of 4 findings with a verdict');
    expect(within(strip).getByTestId('flow-step-verdicts').textContent).toContain(
      '3 confirmed · 1 with no verdict yet · of 4 threat findings',
    );
  });

  it('names the finding with no verdict in "What waits on you", as the strip does', async () => {
    mount();
    const next = await screen.findByTestId('hunt-next');
    expect(within(next).getByTestId('hunt-next-open-investigation').textContent).toContain(
      'Finding F4 has no verdict yet.',
    );
    const link = within(next).getByRole('link', { name: 'Open an investigation' });
    expect(link.getAttribute('href')).toBe('/hunts/H-9#hunt-finding-4');
    // The card of F4 holds that id.
    expect(document.getElementById('hunt-finding-4')?.textContent).toContain('Beacon four');
  });
});

describe('the page under the brief', () => {
  it('closes the folds of a finished hunt, and each header states its content and count', async () => {
    mount();
    const steps = await screen.findByTestId('hunt-timeline');
    expect(steps.dataset.open).toBe('false');
    expect(steps.dataset.tour).toBe('hunt-timeline');
    expect(steps.textContent).toContain('Hunt timeline');
    expect(steps.textContent).toContain('0 steps · 6m 0s');
  });

  it('opens the hunt timeline while the hunt investigates', async () => {
    getHunt.mockResolvedValue({ ...HUNT, status: 'investigating', outcome: 'investigating' });
    mount();
    expect((await screen.findByTestId('hunt-timeline')).dataset.open).toBe('true');
  });

  it('puts the recommended actions first in the rail, then the hosts', async () => {
    getHunt.mockResolvedValue({
      ...HUNT,
      recommendedActions: [{ title: 'Block 203.0.113.5 at the edge', rationale: 'The host beacons to it.' }],
    });
    mount();
    const actions = await screen.findByText('Recommended actions');
    expect(follows(actions, screen.getByText('Hosts named'))).toBe(true);
  });

  it('scrolls to the card that the address names and moves the focus there', async () => {
    mount('/hunts/H-9#hunt-finding-2');
    const card = await screen.findByText('Beacon two');
    await waitFor(() => expect(document.activeElement?.id).toBe('hunt-finding-2'));
    expect(document.activeElement?.contains(card)).toBe(true);
    // The effect moves the focus at once. The ring comes with the next render.
    await waitFor(() => expect(document.getElementById('hunt-finding-2')?.dataset.targeted).toBe('true'));
    expect(document.getElementById('hunt-finding-1')?.dataset.targeted).toBeUndefined();
  });

  it('NEGATIVE CONTROL: an address with no card moves no focus', async () => {
    mount('/hunts/H-9#hunt-finding-9');
    await screen.findByText('Beacon two');
    // The effect that reads the address runs before the check.
    flushEffects();
    expect(document.activeElement?.id ?? '').not.toMatch(/^hunt-finding/);
  });
});

describe('narrativeLead', () => {
  it('drops a heading and the Markdown marks', () => {
    expect(narrativeLead('# Summary\n- **Two hosts** scan each other. Then more.')).toBe(
      'Two hosts scan each other.',
    );
    expect(narrativeLead(null)).toBe('');
  });
});

describe('narrativeOpening', () => {
  it('holds the first two sentences, with no Markdown mark', () => {
    const text = '# Summary\n- **Two hosts** scan each other. Then more. And a third.';
    expect(narrativeOpening(text)).toBe('Two hosts scan each other. Then more.');
    expect(narrativeHasMore(text)).toBe(true);
  });

  it('holds one sentence when the narrative has one, and says that nothing follows', () => {
    expect(narrativeOpening('One sentence only.')).toBe('One sentence only.');
    expect(narrativeHasMore('One sentence only.')).toBe(false);
    expect(narrativeHasMore('First. Second.')).toBe(false);
    expect(narrativeOpening(null)).toBe('');
    expect(narrativeHasMore(null)).toBe(false);
  });
});
