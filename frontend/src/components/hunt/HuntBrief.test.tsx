// The brief of the hunt page in the states that the demo data does not hold:
// a running hunt, an investigating hunt, a campaign hunt, a lead hunt whose
// lead read failed and a lead that waits on nothing. Each state reads as the
// question, the answer or the state, and the next step, in that order.
// Every address is a documentation address and every name is invented.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { LeadDetail } from '../../lib/api';
import { type FlowHunt, huntFlow } from '../../lib/flowSteps';
import {
  HUNT_AGAIN_NEXT,
  HUNT_CONFIDENCE_TITLE,
  INVESTIGATING_NEXT,
  NOTHING_WAITS,
  RUNNING_NEXT,
  pageOutcome,
} from '../../lib/huntBrief';
import type { HuntDetailData, HuntFinding } from '../../lib/types';
import { HuntBrief, briefAsksHuntAgain } from './HuntBrief';

const finding = (title: string, over: Record<string, unknown> = {}): HuntFinding =>
  ({
    title,
    detail: 'The host sent 40 connections at a fixed interval to 203.0.113.5.',
    severity: 'high',
    category: 'threat',
    hosts: ['192.0.2.10'],
    citations: ['doc-1'],
    ...over,
  }) as HuntFinding;

const hunt = (over: Record<string, unknown> = {}): HuntDetailData =>
  ({
    id: 'H-5',
    objective: '[lead 6] Investigate 192.0.2.10. The lead formed from a triaged alert.\nObservations:\n- an alert',
    title: 'Lead 6 hunt: 192.0.2.10',
    kind: 'lead',
    starter: 'lead',
    status: 'complete',
    narrative: 'The host is suspicious and not confirmed malicious. Nothing on the host shows compromise.',
    findings: [finding('Beacon to a rare external address')],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: 0.6,
    startedBy: 'auto-hunt',
    elapsedLabel: '3m 50s',
    elapsedSec: 230,
    ts: '2026-11-24T20:40:00Z',
    timeline: [],
    leadId: 6,
    outcome: 'threat_found',
    outcome_label: 'Threat found',
    ...over,
  }) as HuntDetailData;

const LEAD = {
  id: 6,
  status: 'dismissed',
  dismissed_reason: 'benign_repeat',
  dismissed_by: 'avery',
  entities: [['host', '192.0.2.10']],
  kinds: ['alert'],
  observations: [
    {
      id: 1,
      kind: 'alert',
      kind_label: 'Triaged alert',
      summary: 'ET POLICY Example Beacon: true positive at 0.82',
      born_at: '2026-11-24T20:31:00Z',
      observed_at: '2026-11-24T20:30:00Z',
      evidence: { rule_name: 'ET POLICY Example Beacon' },
    },
  ],
} as unknown as LeadDetail;

function mount(
  data: HuntDetailData,
  over: { lead?: LeadDetail | null; leadDecision?: boolean; huntAgain?: boolean; outcomeHeadline?: string } = {},
) {
  render(
    <MemoryRouter initialEntries={[`/hunts/${data.id}`]}>
      <HuntBrief
        data={data}
        title={data.title ?? data.objective}
        outcome={pageOutcome(data)}
        statusColor="#f04438"
        flow={huntFlow(data as FlowHunt, (data.leadId as number | null | undefined) ?? null)}
        leadId={(data.leadId as number | null | undefined) ?? null}
        lead={over.lead ?? null}
        catalog={false}
        outcomeHeadline={over.outcomeHeadline ?? ''}
        chips={null}
        toolbar={null}
        leadDecision={over.leadDecision ? <div data-testid="lead-bar">Lead 6 waits on you.</div> : null}
        huntAgain={over.huntAgain ? <button type="button">Hunt again</button> : null}
      />
    </MemoryRouter>,
  );
  return { brief: screen.getByTestId('hunt-brief') };
}

const follows = (a: Node, b: Node) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
const eyebrows = (brief: HTMLElement) =>
  ['hunt-why', 'hunt-found', 'hunt-next'].map((id) => within(brief).getByTestId(id).firstElementChild?.textContent);

describe('the brief of a complete lead hunt', () => {
  it('reads the title, the meta line, the question, the answer, the next step and the flow, in order', () => {
    const { brief } = mount(hunt(), { lead: LEAD });
    const order = ['hunt-title', 'hunt-meta', 'hunt-why', 'hunt-found', 'hunt-next', 'flow-strip'].map((id) =>
      within(brief).getByTestId(id),
    );
    for (let i = 1; i < order.length; i += 1) expect(follows(order[i - 1], order[i])).toBe(true);
    expect(screen.getByTestId('hunt-meta').textContent).toBe(
      'Lead hunt · started 2026-11-24 20:40 UTC · 3m 50s · by soc-ai',
    );
    // The lead is dismissed, so the aside waits on nothing (hunt-y3).
    expect(eyebrows(brief)).toEqual(['Why soc-ai hunted', 'What the hunt found', 'Next step']);
    const why = screen.getByTestId('hunt-why');
    expect(within(why).getByTestId('hunt-lead-chip').textContent).toBe('Lead 6 on 192.0.2.10.');
    expect(why.textContent).toContain('soc-ai saw 1 triaged alert on 192.0.2.10 in 1 hour.');
    // The observations sit behind a closed fold (review 2026-12-05, hunt-10).
    expect(within(why).queryByTestId('hunt-why-observations')).toBeNull();
    fireEvent.click(within(why).getByTestId('hunt-observations-toggle'));
    expect(within(why).getByTestId('hunt-why-observations').textContent).toBe(
      '2026-11-24 20:30 UTCTriaged alert: ET POLICY Example Beacon: true positive at 0.82',
    );
    expect(screen.getByTestId('hunt-bottom-line-narrative').textContent).toBe(
      'The host is suspicious and not confirmed malicious. Nothing on the host shows compromise.',
    );
    expect(screen.getByTestId('hunt-bottom-line-count').textContent).toBe(
      'Verdicts: 0 confirmed · 1 with no verdict yet · of 1 threat finding.',
    );
  });

  it('shows the confidence small, with the words and the hover text', () => {
    mount(hunt(), { lead: LEAD });
    const words = screen.getByText('confidence of the hunt');
    expect(words.parentElement?.getAttribute('title')).toBe(HUNT_CONFIDENCE_TITLE);
    expect(words.parentElement?.textContent).toBe('confidence of the hunt0.60');
    expect(words.parentElement?.querySelector('svg')?.getAttribute('width')).toBe('28');
  });

  it('states the state of a lead that waits on nothing', () => {
    mount(hunt({ outcome: 'no_threat', outcome_label: 'No threat found', findings: [] }), { lead: LEAD });
    const next = screen.getByTestId('hunt-next');
    expect(within(next).getByTestId('hunt-lead-state').textContent).toBe(
      'An analyst dismissed the lead. It waits on nothing.',
    );
    expect(next.textContent).not.toContain(NOTHING_WAITS);
  });

  // Review 2026-12-07, hunt-y3: one amber frame said "What waits on you"
  // over "It waits on nothing" on a hunt whose lead was closed.
  it('states the close first on a closed lead, and the finding with no verdict in one dim line', () => {
    const { brief } = mount(hunt(), { lead: LEAD });
    expect(screen.getByTestId('hunt-next').getAttribute('data-waits')).toBe('false');
    expect(eyebrows(brief)[2]).toBe('Next step');
    const items = within(screen.getByTestId('hunt-next')).getAllByRole('listitem');
    expect(items.map((i) => i.dataset.testid)).toEqual(['hunt-next-lead-state', 'hunt-next-open-investigation']);
    const quiet = items[1].querySelector('p') as HTMLElement;
    expect(quiet.dataset.quiet).toBe('true');
    expect(quiet.className).toContain('text-dim');
    expect(quiet.textContent).toBe('Finding F1 has no verdict yet. Open an investigation');
  });

  it('NEGATIVE CONTROL: an open lead keeps "What waits on you" for a finding with no verdict', () => {
    const { brief } = mount(hunt(), { lead: { ...LEAD, status: 'open' } as LeadDetail });
    expect(eyebrows(brief)[2]).toBe('What waits on you');
    expect(screen.getByTestId('hunt-next').getAttribute('data-waits')).toBe('true');
    expect(screen.getByTestId('hunt-next-open-investigation').querySelector('[data-quiet]')).toBeNull();
  });

  it('puts the lead decision first in "What waits on you"', () => {
    mount(hunt(), { lead: { ...LEAD, status: 'open' } as LeadDetail, leadDecision: true });
    const items = within(screen.getByTestId('hunt-next')).getAllByRole('listitem');
    expect(items[0].dataset.testid).toBe('hunt-next-lead-decision');
    expect(within(items[0]).getByTestId('lead-bar')).toBeTruthy();
    // The lead state does not repeat the decision.
    expect(screen.queryByTestId('hunt-lead-state')).toBeNull();
  });

  it('links the actions that wait to their investigation', () => {
    mount(
      hunt({
        outcome: 'threats_confirmed',
        outcome_label: '1 confirmed · 0 need more info · of 1 threat finding',
        findingsTotal: 1,
        findingsInvestigated: 1,
        findingsConfirmed: 1,
        findingsFalsePositive: 0,
        threatFindingCount: 1,
        findings: [
          finding('Beacon', {
            investigationId: 'inv-7',
            investigationStatus: 'complete',
            verdict: 'true_positive',
            pendingActions: 2,
          }),
        ],
      }),
      { lead: LEAD },
    );
    const line = screen.getByTestId('hunt-next-actions');
    expect(line.textContent).toBe(
      '2 actions wait on you for finding F1.Open the investigation and decide.Open the investigation',
    );
    expect(within(line).getByRole('link').getAttribute('href')).toBe('/investigation/inv-7');
    expect(screen.getByTestId('hunt-disposition').textContent).toMatch(/^\d+ threat findings? confirmed$|^Threats confirmed$/);
  });
});

describe('the brief of a lead hunt whose lead read failed', () => {
  it('states the lead and the first paragraph of the objective, and offers the whole objective', () => {
    mount(hunt(), { lead: null });
    const why = screen.getByTestId('hunt-why');
    expect(within(why).getByTestId('hunt-lead-chip').textContent).toBe('Lead 6.');
    expect(why.textContent).toContain('Investigate 192.0.2.10. The lead formed from a triaged alert.');
    expect(why.textContent).not.toContain('[lead 6]');
    // The fold mark is the right chevron of the console, and no crosshair
    // (review 2026-12-06, shell-product-z1).
    const mark = () => within(why).getByTestId('hunt-objective-toggle').querySelector('svg')!;
    expect(mark().getAttribute('class')).toContain('lucide-chevron-right');
    expect(mark().getAttribute('class')).not.toContain('lucide-crosshair');
    expect(mark().getAttribute('class')).not.toContain('rotate-90');
    fireEvent.click(within(why).getByTestId('hunt-objective-toggle'));
    expect(screen.getByTestId('hunt-objective').textContent).toContain('Observations:');
    expect(mark().getAttribute('class')).toContain('rotate-90');
    // No lead state without the lead read.
    expect(screen.queryByTestId('hunt-lead-state')).toBeNull();
  });
});

describe('the brief of a running hunt', () => {
  it('states what the hunt does now and what soc-ai does next', () => {
    const { brief } = mount(
      hunt({
        status: 'running',
        outcome: '',
        findings: [],
        currentStep: 'the model reads the results',
        timeline: [{ id: 's1', group: 'Tool calls', title: 'Search', time: '00:01' }],
      }),
    );
    // soc-ai works and no decision waits, so the aside names the next step
    // (review 2026-12-06, hunt-x11).
    expect(eyebrows(brief)).toEqual(['Why soc-ai hunted', 'What the hunt does now', 'Next step']);
    expect(screen.getByTestId('hunt-running-line').textContent).toBe('Step 1 · now: the model reads the results');
    expect(screen.getByTestId('hunt-next').textContent).toContain(RUNNING_NEXT);
    expect(screen.queryByTestId('hunt-disposition')).toBeNull();
    expect(screen.queryByTestId('hunt-bottom-line')).toBeNull();
  });
});

describe('the brief of an investigating hunt', () => {
  it('reads the short chip, the progress of the investigations and soc-ai as the next hand', () => {
    mount(
      hunt({
        status: 'investigating',
        outcome: 'investigating',
        outcome_label: 'Investigating 1 of 2 findings',
        findingsTotal: 2,
        findingsInvestigated: 1,
        findings: [finding('Beacon one'), finding('Beacon two')],
      }),
      { lead: LEAD },
    );
    expect(screen.getByTestId('hunt-disposition').textContent).toBe('Investigating findings');
    expect(screen.getByTestId('hunt-found-progress').textContent).toBe('Investigating 1 of 2 findings');
    expect(screen.getByTestId('hunt-next').textContent).toContain(INVESTIGATING_NEXT);
    // The lead state waits until the hunt ends.
    expect(screen.queryByTestId('hunt-lead-state')).toBeNull();
    // No ring before the hunt concludes.
    expect(screen.queryByText('confidence of the hunt')).toBeNull();
  });
});

describe('the brief of a campaign hunt', () => {
  it('names the campaign once, then the change that started the hunt', () => {
    mount(
      hunt({
        kind: 'campaign',
        starter: 'campaign',
        startedBy: 'campaign-hunt',
        leadId: null,
        title: 'Campaign 3 hunt',
        objective: '[campaign 3] Hunt for new activity of campaign 3.\nStage: lateral movement.',
        campaign: { id: 3, title: 'actor-a against web-1', status: 'open', stage: null },
      }),
    );
    expect(screen.getByTestId('hunt-meta').textContent).toBe(
      'Campaign hunt · started 2026-11-24 20:40 UTC · 3m 50s · by soc-ai',
    );
    const why = screen.getByTestId('hunt-why');
    const link = within(why).getByTestId('hunt-campaign-chip');
    expect(link.textContent).toBe('Campaign 3: actor-a against web-1.');
    expect(link.getAttribute('href')).toBe('/campaigns/3');
    expect(within(why).getByTestId('hunt-campaign').textContent).toBe(
      'soc-ai started this hunt on a change of the campaign.',
    );
    expect(follows(link, within(why).getByTestId('hunt-campaign'))).toBe(true);
    expect(why.textContent?.split('actor-a against web-1').length).toBe(2);
    expect(screen.getByTestId('flow-step-campaign').dataset.state).toBe('done');
  });
});

describe('the brief of a failed hunt', () => {
  it('states no answer in "What waits on you" and adds no second button', () => {
    mount(
      hunt({
        status: 'error',
        outcome: 'could_not_run',
        outcome_label: 'Could not run',
        steps: 3,
        findings: [],
        leadId: null,
        kind: 'chat',
        starter: 'analyst',
        startedBy: 'avery',
        objective: 'Hunt for beacons from 192.0.2.10',
      }),
    );
    expect(screen.getByTestId('hunt-disposition').textContent).toBe('Stopped with an error after 3 steps');
    expect(screen.queryByTestId('hunt-bottom-line-narrative')).toBeNull();
    expect(screen.getByTestId('hunt-bottom-line-count').textContent).toBe('The hunt reported no findings.');
    // The sentence alone: the toolbar holds the one Hunt again button.
    const next = screen.getByTestId('hunt-next-hunt-again');
    expect(next.textContent).toBe(HUNT_AGAIN_NEXT);
    expect(within(next).queryByRole('button')).toBeNull();
    // A manual hunt quotes its analyst, and a one-paragraph objective needs no toggle.
    expect(screen.getByTestId('hunt-why').textContent).toBe(
      'Why soc-ai huntedavery asked:Hunt for beacons from 192.0.2.10',
    );
    expect(screen.queryByTestId('hunt-objective-toggle')).toBeNull();
  });

  it('NEGATIVE CONTROL: a clean manual hunt says that nothing waits', () => {
    mount(
      hunt({
        leadId: null,
        kind: 'chat',
        starter: 'analyst',
        outcome: 'no_threat',
        outcome_label: 'No threat found',
        findings: [finding('A scanner', { category: 'observation' })],
      }),
    );
    expect(screen.getByTestId('hunt-next').textContent).toBe(`Next step${NOTHING_WAITS}`);
    expect(screen.getByTestId('hunt-disposition').textContent).toBe('No threat found');
  });
});

// Review 2026-12-05, hunt-1. The verdicts of the investigations decide the
// outcome of the hunt (soc_ai/hunting/outcome.py public_outcome). The Lead 22
// hunt answered "No malicious indication", and one investigation found a true
// positive of low severity. The chip read "1 threat finding confirmed" in red
// over that answer, and the rail was red. The brief then stated the answer on
// a grey chip, and the Hunts row showed a confirmed threat as no threat
// (round 3, H8). Now the verdicts keep the chip in both directions, and the
// narrative names its source: "Hunt answer:". Decision D-39 of 2026-12-25
// reversed the rule that left the chip to a "Malicious" answer.
describe('an answer that the verdicts oppose', () => {
  const OPPOSED = hunt({
    narrative:
      'No malicious indication: the only record of 192.0.2.10 on this grid is one failed SSH login attempt. Nothing follows it.',
    findings: [
      finding('Single failed SSH login', {
        severity: 'low',
        investigationId: 'INV-1',
        investigationStatus: 'complete',
        verdict: 'true_positive',
        confidence: 0.82,
      }),
    ],
    outcome: 'threats_confirmed',
    outcome_label: '1 confirmed · 0 need more info · of 1 threat finding',
    assessment: null,
    findingsTotal: 1,
    findingsInvestigated: 1,
    findingsConfirmed: 1,
    findingsFalsePositive: 0,
    threatFindingCount: 1,
  });

  it('states a confirmed threat on the red chip, names the hunt answer, and states the verdicts', () => {
    mount(OPPOSED, { lead: null });
    const chip = screen.getByTestId('hunt-disposition');
    expect(chip.textContent).toBe('1 threat finding confirmed');
    expect(chip).toHaveAttribute('data-tone', 'threat');
    expect(chip).toHaveAttribute('data-split', 'verdicts');
    expect(screen.getByTestId('hunt-bottom-line-narrative').textContent).toBe(
      'Hunt answer: No malicious indication: the only record of 192.0.2.10 on this grid is one failed SSH login attempt. Nothing follows it.',
    );
    expect(screen.getByTestId('hunt-answer-label').textContent).toBe('Hunt answer: ');
    // Seam X2: the confirmed verdict reads in the answer size, before the
    // hunt answer, with a link to its investigation. The hunt answer drops
    // to the body size. The dim support line no longer repeats the verdict.
    const verdict = screen.getByTestId('hunt-confirmed-verdict');
    expect(verdict.textContent).toBe('The investigation of finding F1 confirmed a threat. View investigation');
    expect(verdict).toHaveClass('text-lead');
    expect(within(verdict).getByRole('link', { name: 'View investigation' })).toHaveAttribute('href', '/investigation/INV-1');
    const narrative = screen.getByTestId('hunt-bottom-line-narrative');
    expect(narrative).toHaveClass('text-body');
    expect(narrative).not.toHaveClass('text-lead');
    expect(verdict.compareDocumentPosition(narrative) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByTestId('hunt-bottom-line-count').textContent).toBe('The threat has severity low.');
    expect(screen.getByTestId('hunt-found').textContent?.split('confirmed a threat').length).toBe(2);
    // The rail is red, as the chip.
    expect(screen.getByTestId('hunt-brief')).toHaveAttribute('data-tone', 'threat');
  });

  it('reads the field of the report before the words of the narrative', () => {
    mount({ ...OPPOSED, assessment: 'no_malicious_indication', narrative: 'The login failed once.' }, { lead: null });
    expect(screen.getByTestId('hunt-disposition')).toHaveAttribute('data-split', 'verdicts');
    expect(screen.getByTestId('hunt-answer-label')).toBeInTheDocument();
  });

  it('keeps the chip of the verdicts when they found no threat under a "Malicious" answer (D-39)', () => {
    mount(
      {
        ...OPPOSED,
        narrative: 'Malicious: the host ran a reverse shell. It reached 203.0.113.5.',
        outcome: 'no_threat_confirmed',
        outcome_label: 'No threat confirmed',
        findingsConfirmed: 0,
        findingsFalsePositive: 1,
        findings: [finding('Reverse shell', { investigationId: 'INV-1', investigationStatus: 'complete', verdict: 'false_positive' })],
      },
      { lead: null },
    );
    const chip = screen.getByTestId('hunt-disposition');
    expect(chip.textContent).toBe('No threat confirmed');
    expect(chip).toHaveAttribute('data-tone', 'ok');
    expect(chip).toHaveAttribute('data-split', 'verdicts');
    expect(screen.getByTestId('hunt-answer-label')).toBeInTheDocument();
    expect(screen.getByTestId('hunt-outcome-headline').textContent).toBe(
      'The hunt stated malicious. The investigation found a false positive.',
    );
    // NEGATIVE CONTROL: no confirmed threat, so no large verdict line. The
    // hunt answer is a named source in the body size.
    expect(screen.queryByTestId('hunt-confirmed-verdict')).toBeNull();
    expect(screen.getByTestId('hunt-bottom-line-narrative')).toHaveClass('text-body');
  });

  it('NEGATIVE CONTROL: a hunt that calls the activity malicious keeps the red chip of the verdicts', () => {
    mount({ ...OPPOSED, narrative: 'Malicious: the host ran a reverse shell. It reached 203.0.113.5.' }, { lead: null });
    const chip = screen.getByTestId('hunt-disposition');
    expect(chip.textContent).toBe('1 threat finding confirmed');
    expect(chip).toHaveAttribute('data-tone', 'threat');
    expect(chip).not.toHaveAttribute('data-split');
    // NEGATIVE CONTROL: an answer that agrees needs no source label, and no
    // verdict line above it. The answer keeps the answer size, and the
    // support line keeps the verdicts (seam X2).
    expect(screen.queryByTestId('hunt-answer-label')).toBeNull();
    expect(screen.queryByTestId('hunt-confirmed-verdict')).toBeNull();
    expect(screen.getByTestId('hunt-bottom-line-narrative')).toHaveClass('text-lead');
    expect(screen.getByTestId('hunt-bottom-line-count').textContent).toBe('Verdicts: 1 confirmed · 0 need more info · of 1 threat finding.');
    expect(screen.getByTestId('hunt-brief')).toHaveAttribute('data-tone', 'threat');
  });

  it('NEGATIVE CONTROL: a suspicion that an investigation confirms keeps the chip of the verdicts (owner, 2026-11-24)', () => {
    mount({ ...OPPOSED, narrative: 'Suspicious: one login failed from an external address.', assessment: 'suspicious' }, { lead: null });
    expect(screen.getByTestId('hunt-disposition').textContent).toBe('1 threat finding confirmed');
  });
});

// Review 2026-12-06, N10: the aside of a hunt with no answer asked for Hunt
// again and held no control, and the gap sentence was an amber paragraph.
describe('the brief of a hunt that asks for Hunt again', () => {
  const FAILED = () =>
    hunt({
      status: 'error',
      outcome: 'could_not_run',
      outcome_label: 'Could not run',
      steps: 3,
      findings: [],
      leadId: null,
      kind: 'chat',
      starter: 'analyst',
      startedBy: 'avery',
      objective: 'Hunt for beacons from 192.0.2.10',
    });

  it('holds the Hunt again button in the aside when the page gives it one', () => {
    const data = FAILED();
    expect(
      briefAsksHuntAgain({
        data,
        flow: huntFlow(data as FlowHunt, null),
        lead: null,
        outcome: pageOutcome(data),
        hasLeadDecision: false,
      }),
    ).toBe(true);
    mount(data, { huntAgain: true, outcomeHeadline: 'The hunt could not see all of the data it needs.' });
    const next = screen.getByTestId('hunt-next-hunt-again');
    expect(within(next).getByRole('button', { name: 'Hunt again' })).toBeTruthy();
    // The sentence of the stop is dim words, not an amber paragraph.
    const reason = screen.getByTestId('hunt-failure-reason');
    expect(reason.className).toContain('text-dim');
    expect(reason.className).not.toContain('text-warn');
  });

  it('NEGATIVE CONTROL: a clean hunt does not ask for Hunt again', () => {
    const data = hunt({
      leadId: null,
      kind: 'chat',
      starter: 'analyst',
      outcome: 'no_threat',
      outcome_label: 'No threat found',
    });
    expect(
      briefAsksHuntAgain({
        data,
        flow: huntFlow(data as FlowHunt, null),
        lead: null,
        outcome: pageOutcome(data),
        hasLeadDecision: false,
      }),
    ).toBe(false);
  });
});

// Brand screenshot feature-hunt.png: the control read "Show the 3
// observations" under a sentence that named four signals. It then read "Show
// the 4 observations" over a fold of three lines. It now states both counts
// when the fold holds fewer lines than the lead has observations.
describe('the control of the observations fold', () => {
  const kinds = [
    ['alert', 'Triaged alert'],
    ['off_hours', 'Off-hours sighting'],
    ['analytic', 'Analytic match'],
    ['rate_collapse', 'Collapsed rate'],
  ];
  const lead = (n: number) =>
    ({
      ...LEAD,
      kinds: kinds.slice(0, n).map(([k]) => k),
      observations: Array.from({ length: n }, (_, i) => ({
        id: i + 1,
        kind: kinds[i % kinds.length][0],
        kind_label: kinds[i % kinds.length][1],
        summary: `signal ${i + 1}`,
        born_at: `2026-11-24T1${i}:31:00Z`,
        observed_at: `2026-11-24T1${i}:30:00Z`,
        evidence: {},
      })),
    }) as unknown as LeadDetail;

  it.each([
    [4, 'Show 3 of 4 observations', '1 more observation is on the lead page.'],
    [10, 'Show 3 of 10 observations', '7 more observations are on the lead page.'],
  ])('states both counts for %i observations, and the fold states the rest', (n, label, rest) => {
    mount(hunt(), { lead: lead(n) });
    const why = screen.getByTestId('hunt-why');
    const toggle = within(why).getByTestId('hunt-observations-toggle');
    expect(toggle.textContent).toBe(label);
    fireEvent.click(toggle);
    expect(within(why).getAllByRole('listitem')).toHaveLength(3);
    expect(within(why).getByRole('link', { name: rest })).toBeInTheDocument();
  });

  it.each([
    [1, 'Show the observation'],
    [3, 'Show the 3 observations'],
  ])('NEGATIVE CONTROL: %i observations all show, so the control states one count', (n, label) => {
    mount(hunt(), { lead: lead(n) });
    const why = screen.getByTestId('hunt-why');
    const toggle = within(why).getByTestId('hunt-observations-toggle');
    expect(toggle.textContent).toBe(label);
    fireEvent.click(toggle);
    expect(within(why).getAllByRole('listitem')).toHaveLength(n);
    expect(within(why).queryByText(/on the lead page/)).toBeNull();
  });
});
