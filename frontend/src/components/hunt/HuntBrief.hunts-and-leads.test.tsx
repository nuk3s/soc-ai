// The brief of the hunt page after the second visual dogfood (lane
// hunts-and-leads). Every address is a documentation address.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { LeadDetail as LeadDetailData } from '../../lib/api';
import { type FlowFinding, type FlowHunt, huntFlow } from '../../lib/flowSteps';
import { GRID_OUTAGE_TITLE, HUNT_AGAIN_NEXT, HUNT_GRID_NEXT, nextLines, pageOutcome, whyContent } from '../../lib/huntBrief';
import type { HuntDetailData, HuntFinding } from '../../lib/types';
import { HuntBrief } from './HuntBrief';

const hunt = (over: Record<string, unknown> = {}): HuntDetailData =>
  ({
    id: 'H-1',
    objective: '[lead 6] Investigate 192.0.2.10. The lead formed from an alert.\nObservations:\n- an alert',
    title: 'Lead 6 hunt: 192.0.2.10',
    kind: 'lead',
    starter: 'lead',
    status: 'complete',
    narrative: 'Malicious: the activity of 192.0.2.10 answers the question of the hunt.',
    findings: [],
    affectedHosts: [],
    confidence: 0.6,
    startedBy: 'auto-hunt',
    ts: '2026-12-20T08:00:00Z',
    timeline: [],
    leadId: 6,
    outcome: 'not_confirmed',
    ...over,
  }) as unknown as HuntDetailData;
const seen = (id: number, born_at: string, kind = 'alert') => ({ id, kind, summary: `event ${id}`, born_at, observed_at: born_at });
const BEFORE = '2026-12-20T07:00:00Z';
const AFTER = '2026-12-20T09:00:00Z';
const lead = (observations: unknown[], over: Record<string, unknown> = {}) =>
  ({
    id: 6,
    status: 'hunting',
    entities: [['host', '192.0.2.10']],
    kinds: ['alert'],
    observations,
    hunts: [{ id: 'H-1', status: 'complete', outcome: 'not_confirmed', started_at: '2026-12-20T08:00:00Z' }],
    ...over,
  }) as unknown as LeadDetailData;
const mount = (data: HuntDetailData, over: { lead?: LeadDetailData; headline?: string } = {}) =>
  render(
    <MemoryRouter>
      <HuntBrief
        data={data}
        title={data.title ?? ''}
        outcome={pageOutcome(data)}
        statusColor="#3fb950"
        flow={huntFlow(data as FlowHunt, 6)}
        leadId={6}
        lead={over.lead ?? null}
        catalog={false}
        outcomeHeadline={over.headline ?? ''}
        chips={null}
        toolbar={null}
        leadDecision={null}
      />
    </MemoryRouter>,
  );

describe('HHC2-21: the observations that the hunt read', () => {
  const five = [seen(1, BEFORE), seen(2, BEFORE), seen(3, AFTER, 'above_baseline'), seen(4, AFTER, 'above_baseline'), seen(5, AFTER)];
  it('counts the observations up to the start of the hunt, and states the later ones', () => {
    const why = whyContent(hunt(), 6, lead(five));
    if (why.type !== 'lead') throw new Error('not a lead');
    expect(why.seen).toBe('soc-ai saw 2 triaged alerts on 192.0.2.10 in 1 hour.');
    expect(why.newer).toBe('3 observations are newer than this hunt.');
    expect(why.total).toBe(2);
    expect(why.observations.map((o) => o.summary).sort()).toEqual(['event 1', 'event 2']);
    mount(hunt(), { lead: lead(five) });
    expect(screen.getByTestId('hunt-why').textContent).toContain('in 1 hour. 3 observations are newer than this hunt.');
  });
  it('reads the time of the page when the lead does not list the hunt', () => {
    expect(whyContent(hunt(), 6, lead(five.slice(0, 3), { hunts: [] }))).toMatchObject({
      total: 2,
      newer: '1 observation is newer than this hunt.',
    });
  });
  it('quotes the objective when no observation is left', () => {
    expect(whyContent(hunt(), 6, lead([seen(3, AFTER)]))).toMatchObject({ type: 'lead-objective', leadId: 6 });
  });
  it('NEGATIVE CONTROL: a lead with no newer observation adds no sentence', () => {
    expect(whyContent(hunt(), 6, lead(five.slice(0, 2)))).toMatchObject({ type: 'lead', total: 2, newer: null });
    // A lead with no observation keeps its own sentence.
    expect(whyContent(hunt(), 6, lead([])).type).toBe('lead');
  });
});

const finding = (over: Record<string, unknown> = {}): HuntFinding =>
  ({
    title: 'Beacon to a rare address',
    detail: 'x',
    severity: 'medium',
    category: 'threat',
    hosts: ['10.20.30.40'],
    citations: ['doc-1'],
    ...over,
  }) as HuntFinding;

describe('HHC2-16: the next step of a hunt that the grid stopped', () => {
  const lines = (title: string) => {
    const findings = [finding({ title, category: 'visibility_gap', hosts: [], citations: [] })] as FlowFinding[];
    const data = hunt({ status: 'error', outcome: 'could_not_run', findings });
    return nextLines({
      status: 'error',
      findings,
      flow: huntFlow(data as FlowHunt, 6),
      leadDecision: false,
      leadState: null,
      outcome: 'could_not_run',
    });
  };
  it('names the grid', () => {
    expect(HUNT_GRID_NEXT).toBe('The hunt could not read the grid. Hunt again when the grid is reachable.');
    expect(lines(GRID_OUTAGE_TITLE)).toEqual([{ key: 'hunt-again', text: HUNT_GRID_NEXT }]);
  });
  it('NEGATIVE CONTROL: another stop keeps its text', () => {
    expect(lines('No zeek.conn data')).toEqual([{ key: 'hunt-again', text: HUNT_AGAIN_NEXT }]);
  });
});

describe('HHC2-19: the answer of the hunt reads one time', () => {
  const headline = () => screen.queryByTestId('hunt-outcome-headline')?.textContent ?? null;
  const REASON = 'The verdicts of the investigations decide the outcome.';
  it('drops the sentence that the opening repeats, and keeps the reason of the chip', () => {
    mount(hunt(), { headline: `The hunt states that the activity is malicious. ${REASON}` });
    expect(headline()).toBe(REASON);
  });
  it('drops it for a suspicion with no "Hunt answer" label', () => {
    mount(hunt({ outcome: 'threat_found', narrative: 'Suspicious: the activity of 192.0.2.10.' }), {
      headline: 'The hunt states that the activity is suspicious. A threat finding of the hunt decides the outcome.',
    });
    expect(headline()).toBe('A threat finding of the hunt decides the outcome.');
  });
  it.each([
    ['another answer', 'No malicious indication: x.', `The hunt states that the activity is malicious. ${REASON}`],
    ['no stated answer', 'The host sent data.', `The hunt states that the activity is malicious. ${REASON}`],
    ['another headline', 'Malicious: x.', 'No grid reads. Nothing below rules anything out.'],
  ])('NEGATIVE CONTROL: keeps the line over %s', (_name, narrative, text) => {
    mount(hunt({ narrative }), { headline: text });
    expect(headline()).toBe(text);
  });
});

describe('HHC-52: the fact line of the hunt', () => {
  it('holds the separator of the hunt line inside its part', () => {
    mount(hunt());
    const meta = screen.getByTestId('hunt-meta');
    const dots = within(meta).getAllByText('·');
    expect(dots.length).toBeGreaterThan(0);
    // One box holds the separator and its part, so no line can end with one.
    for (const dot of dots) expect(dot.parentElement?.childElementCount).toBe(2);
  });
});
