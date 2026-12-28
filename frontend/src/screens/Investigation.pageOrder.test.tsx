// The order of the investigation page (design refresh 2026-11-22).
//
// On a true positive the primary button in view was "Request more info", and
// the action card started below the fold (usability study 2026-11-22, B3).
// The first viewport now holds the verdict and the action card. The residual
// questions of a settled verdict are a secondary block under the action card.
// On a verdict that needs more info, the questions are the next step and stay
// in the verdict card with the filled button.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getActionScope: vi.fn().mockResolvedValue(null),
  // The read of the count of the settled bar.
  getAckGroupScope: vi.fn().mockResolvedValue({ scope: 'group', count: 2, sentence: 'S.' }),
}));

import { Investigation } from './Investigation';

const base = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: 'ET EXPLOIT Example Upload Request',
  kind: 'suricata',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  verdict: 'true_positive',
  conf: 0.85,
  rationale: 'ws-1 uploaded a web shell to 198.51.100.7.',
  summary: [{ t: 'text', v: 'ws-1 uploaded a web shell to 198.51.100.7. The server answered 200.' }],
  status: 'complete',
  elapsedLabel: '4m 5s',
  actions: [
    {
      id: 'a0',
      tag: 'escalate',
      title: 'Escalate to case',
      detail: 'The upload succeeded.',
      status: 'pending',
      executable: true,
    },
  ],
  openQuestions: ['Which account ran the upload?'],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
  related: {
    items: [
      {
        type: 'investigation',
        id: 'INV-2',
        href: '/investigation/INV-2',
        title: 'ws-1 stored a file named shell.jsp',
        verdict: 'needs_more_info',
        confidence: 0.5,
        outcome: null,
        eventAt: null,
        relation: 'cites_alert',
        sentence: 'The finding cites this alert.',
        superseded: false,
      },
    ],
    more: 0,
    verdicts: ['true_positive', 'needs_more_info'],
    worstVerdict: 'true_positive',
    verdictsDiffer: true,
  },
} as unknown as Inv;

/** A complete false positive with no recommended action. A true positive of
 *  the same rule from the same machine stands on the same activity. */
const fpBesideTp = {
  ...base,
  verdict: 'false_positive',
  rationale: 'ws-1 ran the nightly backup upload.',
  summary: [{ t: 'text', v: 'ws-1 ran the nightly backup upload.' }],
  actions: [],
  openQuestions: [],
  related: {
    items: [
      {
        type: 'investigation',
        id: 'INV-3',
        href: '/investigation/INV-3',
        title: 'ET EXPLOIT Example Upload Request',
        verdict: 'true_positive',
        confidence: 0.9,
        outcome: null,
        eventAt: null,
        relation: 'same_detection',
        sentence: 'The same rule on the same machine, 40 seconds apart.',
        superseded: false,
      },
    ],
    more: 0,
    verdicts: ['true_positive', 'false_positive'],
    worstVerdict: 'true_positive',
    verdictsDiffer: true,
  },
} as unknown as Inv;

/** The investigation of a hunt finding: a true positive with one open
 *  question and one Escalate action. */
const findingTp = {
  ...base,
  id: 'INV-F1',
  kind: 'hunt',
  name: 'Beacon from a web server',
  huntId: '01HUNTORDER000000000000000',
  huntObjective: 'Hunt for beacons',
  promotedFinding: {
    ordinal: 1,
    label: 'F2',
    title: 'Beacon from a web server',
    hosts: ['192.0.2.10'],
    attacker: '198.51.100.7',
    victim: '192.0.2.10',
    huntId: '01HUNTORDER000000000000000',
    huntTitle: 'Hunt for beacons',
  },
  related: null,
} as unknown as Inv;

const mount = (inv: Inv, layout: 'page' | 'drawer' = 'page') =>
  render(
    <MemoryRouter>
      <Investigation inv={inv} layout={layout} />
    </MemoryRouter>,
  );

const follows = (first: Element, second: Element) =>
  Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);

describe('the order of the investigation page', () => {
  it.each(['page', 'drawer'] as const)('puts the decision directly after the verdict in the %s', (layout) => {
    mount(base, layout);
    const escalate = screen.getByRole('button', { name: /Escalate to case/ });
    const related = screen.getByTestId('related-verdicts');
    const questions = screen.getByTestId('open-questions');
    // The write button comes before the residual questions and before the
    // other verdicts on the activity.
    expect(follows(escalate, questions)).toBe(true);
    expect(follows(escalate, related)).toBe(true);
  });

  // Review of the design refresh, R15. The decision moved above the block of
  // the other verdicts. On a false positive the first write button is the
  // group acknowledge, which writes for every alert of the rule, the alerts
  // of a true positive of the same rule too. The disagreement line of the
  // block stands before that button. The block keeps its place.
  it.each(['page', 'drawer'] as const)('states a differing verdict before the first write button in the %s', async (layout) => {
    mount(fpBesideTp, layout);
    const ack = await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' });
    const warning = screen.getByTestId('related-verdicts-warning');
    expect(warning).toHaveTextContent('The verdicts on this activity differ: true positive, false positive.');
    expect(follows(warning, ack)).toBe(true);
    expect(follows(ack, screen.getByTestId('related-verdicts'))).toBe(true);
    // Review round 3, T2: one border depth in the wait frame. The line has
    // no box, no tint and no amber: it states no wait.
    expect(warning.className).not.toMatch(/\bborder\b|\bbg-|text-warn|rounded-/);
    expect(warning.querySelector('svg')?.getAttribute('class')).toContain('text-dim');
  });

  it.each(['page', 'drawer'] as const)('states a differing verdict before the action card in the %s', (layout) => {
    mount(base, layout);
    const escalate = screen.getByRole('button', { name: /Escalate to case/ });
    expect(follows(screen.getByTestId('related-verdicts-warning'), escalate)).toBe(true);
  });

  // NEGATIVE CONTROL. Verdicts that agree give no line before the decision,
  // and the block keeps its neutral tone.
  it.each(['page', 'drawer'] as const)('states nothing before the decision when the verdicts agree in the %s', async (layout) => {
    const agree = {
      ...fpBesideTp,
      related: {
        ...fpBesideTp.related!,
        items: fpBesideTp.related!.items.map((o) => ({ ...o, verdict: 'false_positive' })),
        verdicts: ['false_positive'],
        worstVerdict: 'false_positive',
        verdictsDiffer: false,
      },
    } as unknown as Inv;
    mount(agree, layout);
    expect(await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' })).toBeInTheDocument();
    expect(screen.queryByTestId('related-verdicts-warning')).toBeNull();
    expect(screen.getByTestId('related-verdicts')).toHaveAttribute('data-tone', 'neutral');
  });

  // NEGATIVE CONTROL. A decision with no write button gives no second line:
  // the block itself follows the verdict card.
  it('states nothing before an empty decision', () => {
    mount({ ...fpBesideTp, verdict: 'needs_more_info', openQuestions: [] } as unknown as Inv);
    expect(screen.queryByTestId('settled-ack')).toBeNull();
    expect(screen.queryByTestId('related-verdicts-warning')).toBeNull();
    expect(screen.getByTestId('related-verdicts-differ')).toBeInTheDocument();
  });

  it('makes the residual questions of a true positive a secondary block', () => {
    mount(base);
    const questions = screen.getByTestId('open-questions');
    expect(questions).toHaveAttribute('data-secondary', 'true');
    expect(questions).toHaveTextContent('Residual open questions');
    expect(questions).toHaveTextContent('Which account ran the upload?');
    // The server refuses a new investigation of these questions on a settled
    // verdict, so the block has no such control. The chat stays, as no primary.
    expect(within(questions).queryByRole('button', { name: /Investigate again/ })).toBeNull();
    expect(within(questions).getByRole('button', { name: 'Resolve in chat' })).toHaveAttribute('data-variant', 'quiet');
    // The block is in the decision part, under the action card.
    expect(screen.getByTestId('investigation-decision').contains(questions)).toBe(true);
  });

  // NEGATIVE CONTROL. On a verdict that needs more info, the questions are
  // the next step: the block stays primary.
  it('keeps the open questions primary on a verdict that needs more info', () => {
    mount({ ...base, verdict: 'needs_more_info', actions: [] } as unknown as Inv);
    const questions = screen.getByTestId('open-questions');
    expect(questions).toHaveAttribute('data-secondary', 'false');
    expect(questions).toHaveTextContent('Open questions');
    const again = within(questions).getByRole('button', { name: /Investigate again/ });
    expect(again).toHaveAttribute('data-variant', 'primary');
    expect(screen.queryByTestId('investigation-decision')?.contains(questions) ?? false).toBe(false);
  });

  // Review of the design refresh, R35. The investigation of a hunt finding
  // has Re-run in the place of Investigate again. On a true positive the
  // block is secondary, and its Re-run kept the filled amber style.
  it.each(['page', 'drawer'] as const)('gives the Investigate again of a finding no filled style in the secondary block in the %s', (layout) => {
    mount(findingTp, layout);
    const questions = screen.getByTestId('open-questions');
    expect(questions).toHaveAttribute('data-secondary', 'true');
    const rerun = within(questions).getByRole('button', { name: 'Investigate again' });
    expect(rerun).toHaveAttribute('data-variant', 'secondary');
  });

  // NEGATIVE CONTROL. On a finding that needs more info, Re-run is the next
  // step and keeps the filled style.
  it('keeps the Investigate again of a finding filled on a verdict that needs more info', () => {
    mount({ ...findingTp, verdict: 'needs_more_info', actions: [] } as unknown as Inv);
    const questions = screen.getByTestId('open-questions');
    expect(questions).toHaveAttribute('data-secondary', 'false');
    const rerun = within(questions).getByRole('button', { name: 'Investigate again' });
    expect(rerun).toHaveAttribute('data-variant', 'primary');
  });
});
