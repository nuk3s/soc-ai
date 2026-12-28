// The words of the brief at the top of the hunt page (design of 2026-11-24).
// Every address is a documentation address and every name is invented.
import { describe, expect, it } from 'vitest';
import type { FlowFinding, FlowStep } from './flowSteps';
import { huntFlow, huntVerdictCounts, type FlowHunt } from './flowSteps';
import {
  HUNT_AGAIN_NEXT,
  INVESTIGATING_NEXT,
  NOTHING_WAITS,
  RUNNING_NEXT,
  answerSplit,
  catalogHead,
  catalogSentence,
  findingsByType,
  huntMetaLine,
  huntType,
  leadBarSentence,
  leadHead,
  leadObservationLines,
  newerHuntLine,
  nextLines,
  objectiveHasMore,
  objectiveParagraph,
  outcomeChipLabel,
  starterWords,
  statedAssessment,
  supportLine,
  threatCounts,
  confirmedVerdict,
  splitSupportLine,
  whyContent,
  type BriefLead,
} from './huntBrief';
import { answerSetsTone } from './leadWords';
import type { HuntDetailData } from './types';

const finding = (title: string, over: Partial<FlowFinding> = {}): FlowFinding => ({
  title,
  detail: 'The host sent 40 connections at a fixed interval to 203.0.113.5.',
  severity: 'high',
  category: 'threat',
  hosts: ['192.0.2.10'],
  citations: ['doc-1'],
  ...over,
});

const hunt = (over: Record<string, unknown> = {}): HuntDetailData =>
  ({
    id: 'H-1',
    objective: 'Hunt for beacons from 192.0.2.10',
    kind: 'chat',
    status: 'complete',
    narrative: 'The host beaconed. The beacon ran for six hours.',
    findings: [],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: 0.6,
    startedBy: 'avery',
    elapsedLabel: '3m 50s',
    elapsedSec: 230,
    ts: '2026-11-24T20:40:12Z',
    timeline: [],
    ...over,
  }) as HuntDetailData;

const LEAD: BriefLead = {
  id: 6,
  entities: [['host', '192.0.2.10']],
  kinds: ['alert', 'off_hours'],
  observations: [
    {
      kind: 'off_hours',
      kind_label: 'Off-hours activity',
      summary: 'web-7 sent traffic at 03:10 UTC, outside its usual hours.',
      born_at: '2026-11-24T03:15:00Z',
      observed_at: '2026-11-24T03:10:00Z',
      evidence: null,
    },
    {
      kind: 'alert',
      kind_label: 'Triaged alert',
      summary: 'ET POLICY Example Beacon: true positive at 0.82',
      born_at: '2026-11-24T20:31:00Z',
      observed_at: '2026-11-24T20:30:00Z',
      evidence: { rule_name: 'ET POLICY Example Beacon' },
    },
  ],
};

describe('the type of a hunt', () => {
  it('reads the starter first, then the stored kind', () => {
    expect(huntType({ kind: 'campaign', starter: 'campaign' })).toBe('campaign');
    // The stored kind of a campaign hunt is a type the TypeScript kind does not name.
    expect(huntType({ kind: 'campaign' })).toBe('campaign');
    expect(huntType({ kind: 'lead', starter: 'lead' })).toBe('lead');
    expect(huntType({ kind: 'scheduled', starter: 'schedule' })).toBe('scheduled');
    expect(huntType({ kind: 'triggered', starter: 'catalog' })).toBe('catalog');
    expect(huntType({ kind: 'chat', starter: 'analyst' })).toBe('manual');
    // A server that sends no starter leaves the kind and the actor.
    expect(huntType({ kind: 'triggered', startedBy: 'hunt-catalog' })).toBe('catalog');
    expect(huntType({ kind: 'chat', leadId: 4 })).toBe('lead');
    expect(huntType({ kind: 'chat' })).toBe('manual');
  });

  it('starts the flow of a campaign hunt at the campaign, from the starter or from the kind', () => {
    // The detail sends the starter since 2026-11-24. An older server sends
    // the stored kind `campaign` only.
    for (const over of [{ kind: 'campaign', starter: 'campaign' }, { kind: 'campaign' }]) {
      const steps = huntFlow(hunt(over) as FlowHunt, null);
      expect(steps[0].key).toBe('campaign');
      expect(steps.some((s) => s.key === 'objective')).toBe(false);
    }
    // NEGATIVE CONTROL: a manual hunt starts at its objective.
    expect(huntFlow(hunt({ kind: 'chat', starter: 'analyst' }) as FlowHunt, null)[0].key).toBe('objective');
  });

  it('NEGATIVE CONTROL: a starter of a campaign wins over a stored kind of triggered', () => {
    expect(huntType({ kind: 'triggered', starter: 'campaign', startedBy: 'campaign-hunt' })).toBe('campaign');
  });
});

describe('the meta line', () => {
  it('states the type, the start time in UTC, the elapsed time and the starter', () => {
    expect(huntMetaLine({ ...hunt({ kind: 'lead', starter: 'lead', startedBy: 'auto-hunt' }) })).toBe(
      'Lead hunt · started 2026-11-24 20:40 UTC · 3m 50s · by soc-ai',
    );
    expect(huntMetaLine(hunt({ kind: 'triggered', starter: 'catalog', startedBy: 'hunt-catalog' }))).toBe(
      'Catalog hunt · started 2026-11-24 20:40 UTC · 3m 50s · by soc-ai',
    );
    expect(huntMetaLine(hunt({ kind: 'scheduled', starter: 'schedule', startedBy: 'scheduler' }))).toBe(
      'Scheduled hunt · started 2026-11-24 20:40 UTC · 3m 50s · by soc-ai',
    );
    expect(huntMetaLine(hunt({ kind: 'campaign', starter: 'campaign', startedBy: 'campaign-hunt' }))).toBe(
      'Campaign hunt · started 2026-11-24 20:40 UTC · 3m 50s · by soc-ai',
    );
  });

  it('leaves out the starter of a manual hunt, which "Why soc-ai hunted" names', () => {
    expect(huntMetaLine(hunt())).toBe('Manual hunt · started 2026-11-24 20:40 UTC · 3m 50s');
  });

  it('NEGATIVE CONTROL: a time that does not parse leaves no start part', () => {
    expect(huntMetaLine(hunt({ ts: '', kind: 'lead', starter: 'lead', startedBy: '—' }))).toBe('Lead hunt · 3m 50s');
  });

  it('reads a system actor as soc-ai', () => {
    expect(starterWords('system:self-heal')).toBe('soc-ai');
    expect(starterWords('avery')).toBe('avery');
  });
});

describe('why soc-ai hunted', () => {
  it('states the lead, what formed it and its observations, newest first', () => {
    const why = whyContent(hunt({ kind: 'lead', starter: 'lead', leadId: 6 }), 6, LEAD);
    expect(why).toMatchObject({ type: 'lead', leadId: 6, head: 'Lead 6 on 192.0.2.10.' });
    if (why.type !== 'lead') throw new Error('not a lead');
    expect(why.seen).toBe('soc-ai saw 1 off-hours sighting and 1 triaged alert on 192.0.2.10 in 18 hours.');
    expect(why.observations).toEqual([
      {
        type: 'Triaged alert',
        summary: 'ET POLICY Example Beacon: true positive at 0.82',
        at: '2026-11-24 20:30 UTC',
      },
      {
        type: 'Off-hours activity',
        summary: 'web-7 sent traffic at 03:10 UTC, outside its usual hours.',
        at: '2026-11-24 03:10 UTC',
      },
    ]);
    expect(why.more).toBeNull();
  });

  it('shows three observations and states the rest in words', () => {
    const many: BriefLead = {
      ...LEAD,
      observations: Array.from({ length: 5 }, (_, i) => ({
        kind: 'novel_destination',
        summary: `Connection ${i + 1} to 198.51.100.${i + 1}.`,
        born_at: `2026-11-2${i}T10:00:00Z`,
        observed_at: null,
        evidence: null,
      })),
    };
    const { lines, more } = leadObservationLines(many);
    expect(lines.map((l) => l.summary)).toEqual([
      'Connection 5 to 198.51.100.5.',
      'Connection 4 to 198.51.100.4.',
      'Connection 3 to 198.51.100.3.',
    ]);
    // No type label from the server: the type reads in words.
    expect(lines[0].type).toBe('Novel destination');
    // No event time on record: the line says that the time is the record time.
    expect(lines[0].at).toBe('recorded 2026-11-24 10:00 UTC');
    expect(more).toBe('2 more observations are on the lead page.');
    expect(leadObservationLines({ observations: many.observations.slice(0, 4) }).more).toBe(
      '1 more observation is on the lead page.',
    );
  });

  it('names every entity of the lead in its head', () => {
    expect(leadHead({ id: 4, entities: [['host', '192.0.2.50'], ['user', 'jdoe']] })).toBe(
      'Lead 4 on 192.0.2.50 and jdoe.',
    );
    expect(leadHead({ id: 4, entities: [] })).toBe('Lead 4.');
  });

  it('states the first paragraph of the objective while the lead read is in work or failed', () => {
    const objective =
      '[lead 6] Investigate 192.0.2.10. The lead formed from a triaged alert.\nObservations:\n- an alert';
    const why = whyContent(hunt({ kind: 'lead', starter: 'lead', leadId: 6, objective }), 6, null);
    expect(why).toEqual({
      type: 'lead-objective',
      leadId: 6,
      paragraph: 'Investigate 192.0.2.10. The lead formed from a triaged alert.',
    });
    expect(objectiveHasMore(why, objective)).toBe(true);
  });

  it('names the campaign of a campaign hunt and the change that started it', () => {
    const why = whyContent(
      hunt({
        kind: 'campaign',
        starter: 'campaign',
        startedBy: 'campaign-hunt',
        objective: '[campaign 3] Hunt for new activity of campaign 3.',
        campaign: { id: 3, title: 'actor-a against web-1', status: 'open', stage: null },
      }),
      null,
      null,
    );
    expect(why).toEqual({
      type: 'campaign',
      campaignId: 3,
      head: 'Campaign 3: actor-a against web-1.',
      sentence: 'soc-ai started this hunt on a change of the campaign.',
    });
    // A campaign link that the server did not send: the objective names the id.
    expect(
      whyContent(hunt({ kind: 'campaign', objective: '[campaign 3] Hunt for new activity of campaign 3.' }), null, null),
    ).toMatchObject({ campaignId: 3, head: 'Campaign 3.' });
  });

  it('states the schedule and the first paragraph of a scheduled hunt', () => {
    const why = whyContent(
      hunt({ kind: 'scheduled', starter: 'schedule', objective: 'Hunt for beacons.\nUse the last 24 h.' }),
      null,
      null,
    );
    expect(why).toEqual({
      type: 'scheduled',
      sentence: 'A schedule started this hunt.',
      quote: 'Hunt for beacons.',
      paragraph: 'Hunt for beacons.',
    });
    expect(objectiveHasMore(why, 'Hunt for beacons.\nUse the last 24 h.')).toBe(true);
  });

  it('states the analytic and the window of a catalog hunt', () => {
    const objective = '[catalog] kerberoast-rc4: Kerberoasting with RC4 tickets (now-1440m → now)';
    expect(catalogHead(objective)).toEqual({
      specId: 'kerberoast-rc4',
      title: 'Kerberoasting with RC4 tickets',
      window: 'the last 24 h',
    });
    expect(whyContent(hunt({ kind: 'triggered', starter: 'catalog', objective }), null, null)).toEqual({
      type: 'catalog',
      sentence: 'The catalog analytic "Kerberoasting with RC4 tickets" ran for the last 24 h.',
    });
    expect(catalogSentence('[catalog] beacon-1: Beacon cadence (now-7d to now)')).toBe(
      'The catalog analytic "Beacon cadence" ran for the last 7 days.',
    );
    expect(catalogSentence('[catalog] beacon-1: Beacon cadence (2026-11-01T00:00:00Z → 2026-11-02T00:00:00Z)')).toBe(
      'The catalog analytic "Beacon cadence" ran for the window 2026-11-01 to 2026-11-02.',
    );
  });

  it('NEGATIVE CONTROL: a catalog objective of another shape reads the server title, with no window', () => {
    expect(catalogSentence('nightly sweep', 'Beacon cadence, last 24 h')).toBe('The catalog analytic "Beacon cadence" ran.');
  });

  it('quotes the analyst of a manual hunt, and shows no control for a one-paragraph objective', () => {
    const why = whyContent(hunt({ objective: 'Hunt for beacons from 192.0.2.10' }), null, null);
    expect(why).toEqual({
      type: 'manual',
      sentence: 'avery asked:',
      quote: 'Hunt for beacons from 192.0.2.10',
      paragraph: 'Hunt for beacons from 192.0.2.10',
    });
    expect(objectiveHasMore(why, 'Hunt for beacons from 192.0.2.10')).toBe(false);
    expect(whyContent(hunt({ startedBy: 'anonymous' }), null, null)).toMatchObject({ sentence: 'An analyst asked:' });
  });

  it('quotes nothing when the title over the brief states the objective', () => {
    const objective = 'Hunt for beacons from 192.0.2.10.';
    const why = whyContent(hunt({ objective }), null, null, 'Beacons from 192.0.2.10.');
    expect(why).toEqual({
      type: 'manual',
      sentence: 'avery asked for this hunt.',
      quote: null,
      paragraph: objective,
    });
    expect(objectiveHasMore(why, objective)).toBe(false);
    expect(
      whyContent(hunt({ kind: 'scheduled', starter: 'schedule', objective }), null, null, 'Beacons from 192.0.2.10'),
    ).toMatchObject({ quote: null });
    // NEGATIVE CONTROL: a title that states part of the objective keeps the quote.
    expect(whyContent(hunt({ objective }), null, null, 'Beacons')).toMatchObject({ quote: objective });
  });

  it('NEGATIVE CONTROL: a manual objective of two paragraphs keeps the control', () => {
    const objective = 'Hunt for beacons from 192.0.2.10.\nCheck the DNS logs too.';
    expect(objectiveHasMore(whyContent(hunt({ objective }), null, null), objective)).toBe(true);
  });

  it('drops the mark of a lead or a campaign from the first paragraph', () => {
    expect(objectiveParagraph('[lead 6] Investigate 192.0.2.10.\nObservations:')).toBe('Investigate 192.0.2.10.');
    expect(objectiveParagraph('[campaign 3] Hunt for new activity of campaign 3.')).toBe(
      'Hunt for new activity of campaign 3.',
    );
  });
});

describe('what the hunt found', () => {
  // Owner, 2026-11-24: the chip read "Threats confirmed" in red over a bottom
  // line that said "suspicious but not confirmed malicious". A true positive
  // confirms a finding, and the chip states that.
  it('states how many threat findings the investigations confirmed', () => {
    expect(outcomeChipLabel('threats_confirmed', 'ignored', null, 1)).toBe('1 threat finding confirmed');
    expect(outcomeChipLabel('threats_confirmed', 'ignored', null, 3)).toBe('3 threat findings confirmed');
    // NEGATIVE CONTROL: no count keeps the short label, and another outcome keeps its label.
    expect(outcomeChipLabel('threats_confirmed', 'ignored', null, 0)).toBe('Threats confirmed');
    expect(outcomeChipLabel('no_threat_confirmed', 'ignored', null, 2)).toBe('No threat confirmed');
  });

  it('reads the short label of an outcome from the verdicts', () => {
    expect(outcomeChipLabel('threats_confirmed', '1 confirmed · 0 need more info · of 1 threat finding')).toBe(
      'Threats confirmed',
    );
    expect(outcomeChipLabel('no_threat_confirmed', '0 confirmed · 2 false positives · of 2 threat findings')).toBe(
      'No threat confirmed',
    );
    expect(outcomeChipLabel('not_confirmed', 'Did not confirm a threat · 1 finding needs more info')).toBe(
      'Did not confirm a threat',
    );
    expect(outcomeChipLabel('investigating', 'Investigating 2 of 3 findings')).toBe('Investigating findings');
  });

  it('NEGATIVE CONTROL: every other outcome keeps its label, and a stop keeps its words', () => {
    expect(outcomeChipLabel('no_threat_gap', 'No threat found, visibility gap')).toBe('No threat found, visibility gap');
    expect(outcomeChipLabel('threat_found', 'Threat found')).toBe('Threat found');
    expect(outcomeChipLabel('could_not_run', 'Could not run', { status: 'error', steps: 14 })).toBe(
      'Stopped with an error after 14 steps',
    );
    expect(outcomeChipLabel('could_not_run', '', { status: 'cancelled', steps: 0 })).toBe('Could not run');
  });

  it('states the findings by type in words', () => {
    expect(
      findingsByType([
        finding('beacon'),
        finding('no DNS logs', { category: 'visibility_gap' }),
        finding('a scanner', { category: 'observation' }),
        finding('a printer', { category: 'observation' }),
      ]),
    ).toBe('4 findings: 1 threat finding, 1 visibility gap, 2 observations.');
    expect(findingsByType([finding('a'), finding('b')])).toBe('2 threat findings.');
    expect(findingsByType([finding('Beacon cadence: could not run', { category: 'visibility_gap' })])).toBe(
      '1 query that could not run.',
    );
    expect(findingsByType([])).toBe('The hunt reported no findings.');
  });

  it('adds the threat count sentence for a counted outcome', () => {
    const data = hunt({
      outcome: 'threats_confirmed',
      findings: [finding('beacon'), finding('no DNS logs', { category: 'visibility_gap' })],
      findingsTotal: 1,
      findingsConfirmed: 1,
      findingsFalsePositive: 0,
      threatFindingCount: 1,
    });
    expect(supportLine(data)).toBe(
      '2 findings: 1 threat finding, 1 visibility gap. Verdicts: 1 confirmed · 0 need more info · of 1 threat finding.',
    );
  });

  // hunt-w9: the chip states "Could not run". The line repeated it.
  it('states no support line when every finding is a query that could not run', () => {
    const data = hunt({
      outcome: 'could_not_run',
      findings: [finding('Remote NTLM logon failures: could not run', { category: 'visibility_gap' })],
    });
    expect(supportLine(data)).toBe('');
  });

  it('NEGATIVE CONTROL: a hunt that answered keeps the line of its failed query', () => {
    const data = hunt({
      outcome: 'no_threat',
      findings: [
        finding('no DNS logs', { category: 'observation' }),
        finding('Beacon cadence: could not run', { category: 'visibility_gap' }),
      ],
    });
    expect(supportLine(data)).toBe('2 findings: 1 observation, 1 query that could not run.');
  });

  it('states the count sentence alone when every finding is a threat finding', () => {
    const data = hunt({
      outcome: 'threats_confirmed',
      findings: [finding('beacon')],
      findingsTotal: 1,
      findingsConfirmed: 1,
      threatFindingCount: 1,
    });
    expect(supportLine(data)).toBe('Verdicts: 1 confirmed · 0 need more info · of 1 threat finding.');
  });

  it('counts a threat found that no investigation judged', () => {
    expect(
      threatCounts({
        status: 'complete',
        outcome: 'threat_found',
        findings: [finding('a'), finding('b'), finding('gap', { category: 'visibility_gap' })],
      }),
    ).toBe('0 confirmed · 2 with no verdict yet · of 2 threat findings');
  });

  // Round 3, H1: "needs more info" is the name of a verdict. A finding with
  // no investigation reads "no verdict yet", and only an investigation with
  // that verdict counts as need more info.
  it('counts "need more info" from the verdicts, and "no verdict yet" for a finding with none', () => {
    const inv = (id: string, verdict: string | null, status = 'complete') => ({
      investigation: { id, status, verdict, conf: 0.5 },
    });
    const data = hunt({
      outcome: 'threat_found',
      findingsTotal: 0,
      threatFindingCount: 3,
      findings: [
        finding('a', inv('inv-a', 'true_positive')),
        finding('b', inv('inv-b', 'needs_more_info')),
        finding('c'),
      ],
    });
    expect(threatCounts(data)).toBe('1 confirmed · 1 needs more info · 1 with no verdict yet · of 3 threat findings');
    // NEGATIVE CONTROL: with no finding that lacks a verdict, the sentence
    // keeps its one form.
    const judged = hunt({ ...data, threatFindingCount: 2, findings: data.findings.slice(0, 2) });
    expect(threatCounts(judged)).toBe('1 confirmed · 1 needs more info · of 2 threat findings');
  });

  // hunt-f1: the brief read "0 confirmed · 4 need more info" beside a card
  // that read "True positive 0.75". A hunt that the server did not plan
  // (findingsTotal 0) counts the verdicts on its cards, as the strip does.
  it('counts the card verdicts of a hunt that the server did not plan', () => {
    const inv = (id: string, verdict: string | null, status = 'complete') => ({
      investigation: { id, status, verdict, conf: 0.75 },
    });
    const data = hunt({
      outcome: 'threat_found',
      findingsTotal: 0,
      findingsConfirmed: 0,
      threatFindingCount: 4,
      findings: [
        finding('a'),
        finding('b', inv('inv-b', 'true_positive')),
        finding('c'),
        // NEGATIVE CONTROL: an investigation that still runs has no verdict.
        finding('d', inv('inv-d', null, 'running')),
      ],
    });
    expect(threatCounts(data)).toBe('1 confirmed · 3 with no verdict yet · of 4 threat findings');
    // The flow strip reads the same counts.
    const counts = huntVerdictCounts(data as FlowHunt);
    expect(counts).toEqual({ confirmed: 1, falsePositives: 0, threatFindings: 4, noVerdict: 3 });
  });

  it('NEGATIVE CONTROL: a hunt that the server planned keeps the server counts', () => {
    const data = hunt({
      outcome: 'threat_found',
      findingsTotal: 2,
      findingsConfirmed: 0,
      findingsFalsePositive: 0,
      threatFindingCount: 2,
      findings: [
        finding('a', { investigation: { id: 'inv-a', status: 'complete', verdict: 'true_positive', conf: 0.5 } }),
        finding('b'),
      ],
    });
    // The confirmed count is the count of the server. The card of b shows
    // no verdict, and the sentence says so (round 3, H1).
    expect(threatCounts(data)).toBe('0 confirmed · 1 needs more info · 1 with no verdict yet · of 2 threat findings');
  });

  it('NEGATIVE CONTROL: a hunt with no threat finding states no count sentence', () => {
    const data = hunt({ outcome: 'no_threat', findings: [finding('quiet', { category: 'observation' })] });
    expect(threatCounts(data)).toBeNull();
    expect(supportLine(data)).toBe('1 observation.');
  });
});

describe('what waits on you', () => {
  const flowOf = (h: Record<string, unknown>, leadId: number | null = null): FlowStep[] =>
    huntFlow(hunt(h) as FlowHunt, leadId);
  const lines = (h: Record<string, unknown>, extra: { leadDecision?: boolean; leadState?: string | null } = {}) => {
    const data = hunt(h);
    return nextLines({
      status: data.status,
      findings: data.findings as FlowFinding[],
      flow: flowOf(h, (data.leadId as number | null | undefined) ?? null),
      leadDecision: extra.leadDecision ?? false,
      leadState: extra.leadState ?? null,
    });
  };
  const settled = {
    findingsTotal: 1,
    findingsInvestigated: 1,
    findingsConfirmed: 1,
    findingsFalsePositive: 0,
    threatFindingCount: 1,
  };

  it('puts the lead decision first, then the actions that wait', () => {
    const got = lines(
      {
        ...settled,
        findings: [
          finding('beacon', {
            investigationId: 'inv-1',
            investigationStatus: 'complete',
            verdict: 'true_positive',
            pendingActions: 2,
          }),
        ],
      },
      { leadDecision: true },
    );
    expect(got).toEqual([
      { key: 'lead-decision' },
      {
        key: 'actions',
        text: '2 actions wait on you for finding F1.',
        hint: 'Open the investigation and decide.',
        investigationId: 'inv-1',
      },
    ]);
  });

  it('states one line for an investigation that two findings share', () => {
    const inv = { investigationId: 'inv-1', investigationStatus: 'complete', verdict: 'true_positive', pendingActions: 1 } as const;
    const got = lines({
      ...settled,
      findingsTotal: 2,
      findingsInvestigated: 2,
      findingsConfirmed: 2,
      threatFindingCount: 2,
      findings: [finding('a', inv), finding('b', inv)],
    });
    expect(got).toEqual([
      expect.objectContaining({ key: 'actions', text: '1 action waits on you for findings F1 and F2.' }),
    ]);
  });

  it('names the finding with no verdict and its control', () => {
    const got = lines({
      findings: [finding('gap', { category: 'visibility_gap' }), finding('beacon')],
    });
    expect(got).toEqual([{ key: 'open-investigation', text: 'Finding F2 has no verdict yet.', ordinal: 1 }]);
  });

  // Review 2026-12-07, hunt-y3: the aside of a hunt whose lead was closed
  // read "What waits on you" in amber over "It waits on nothing", and the
  // trail marked Open an investigation as the dashed next step.
  it('states the close first and the findings with no verdict as a quiet line on a closed lead', () => {
    const h = { findings: [finding('gap', { category: 'visibility_gap' }), finding('beacon')] };
    const flow = huntFlow(hunt(h) as FlowHunt, 13, { leadClosed: true });
    expect(flow.some((s) => s.state === 'next')).toBe(false);
    const closed = 'An investigation closed the lead. It waits on nothing.';
    const got = nextLines({
      status: 'complete',
      findings: hunt(h).findings as FlowFinding[],
      flow,
      leadDecision: false,
      leadState: closed,
      leadClosed: true,
    });
    expect(got).toEqual([
      { key: 'lead-state', text: closed },
      { key: 'open-investigation', text: 'Finding F2 has no verdict yet.', ordinal: 1, quiet: true },
    ]);
    // NEGATIVE CONTROL: an open lead keeps the next step and the line that waits.
    const open = huntFlow(hunt(h) as FlowHunt, 13);
    expect(open.find((s) => s.state === 'next')?.control).toBe('Open an investigation');
    expect(lines(h)).toEqual([{ key: 'open-investigation', text: 'Finding F2 has no verdict yet.', ordinal: 1 }]);
  });

  it('names the finding that needs more info', () => {
    const got = lines({
      ...settled,
      findingsConfirmed: 0,
      findings: [finding('beacon', { investigationId: 'inv-9', investigationStatus: 'complete', verdict: 'needs_more_info' })],
    });
    expect(got).toEqual([
      {
        key: 'set-verdict',
        text: 'Finding F1 needs more info.',
        hint: 'Open its investigation and set the verdict.',
        investigationId: 'inv-9',
      },
    ]);
  });

  it('states the state of the lead when nothing waits on the lead', () => {
    const got = lines(
      { ...settled, findings: [finding('beacon', { investigationId: 'inv-1', investigationStatus: 'complete', verdict: 'true_positive', pendingActions: 0 })] },
      { leadState: 'soc-ai closed the lead. It waits on nothing.' },
    );
    expect(got).toEqual([{ key: 'lead-state', text: 'soc-ai closed the lead. It waits on nothing.' }]);
  });

  it('says that nothing waits when nothing does', () => {
    expect(lines({ outcome: 'no_threat', findings: [finding('quiet', { category: 'observation' })] })).toEqual([
      { key: 'nothing', text: NOTHING_WAITS },
    ]);
  });

  it('says that soc-ai does the work while the hunt runs or investigates', () => {
    expect(lines({ status: 'running' }, { leadDecision: true })).toEqual([{ key: 'soc-ai', text: RUNNING_NEXT }]);
    expect(
      lines({
        status: 'investigating',
        findingsTotal: 2,
        findingsInvestigated: 1,
        findings: [finding('a'), finding('b')],
      }),
    ).toEqual([{ key: 'soc-ai', text: INVESTIGATING_NEXT }]);
  });

  it('offers Hunt again on a stopped hunt and on a hunt that could not run', () => {
    expect(lines({ status: 'error' })).toEqual([{ key: 'hunt-again', text: HUNT_AGAIN_NEXT }]);
    expect(
      lines({
        outcome: 'could_not_run',
        findings: [finding('Beacon cadence: could not run', { category: 'visibility_gap' })],
      }),
    ).toEqual([{ key: 'hunt-again', text: HUNT_AGAIN_NEXT }]);
  });

  // Review 2026-12-05, hunt-21: a complete hunt with no answer read "Nothing
  // waits on you" while its answer said the objective was not tested.
  it('offers Hunt again on a complete hunt with no answer', () => {
    const data = hunt({ outcome: 'no_answer', findings: [finding('No zeek.conn', { category: 'visibility_gap' })] });
    const base = {
      status: data.status,
      findings: data.findings as FlowFinding[],
      flow: flowOf({ outcome: 'no_answer' }),
      leadState: null,
      outcome: 'no_answer' as const,
    };
    expect(nextLines({ ...base, leadDecision: false })).toEqual([{ key: 'hunt-again', text: HUNT_AGAIN_NEXT }]);
    // NEGATIVE CONTROL: the lead decision holds the next step.
    expect(nextLines({ ...base, leadDecision: true })).toEqual([{ key: 'lead-decision' }]);
  });

  it('NEGATIVE CONTROL: the lead state stays out while the lead decision shows', () => {
    expect(lines({ outcome: 'no_threat' }, { leadDecision: true, leadState: 'The lead waits on the hunt.' })).toEqual([
      { key: 'lead-decision' },
    ]);
  });

  it('reads no word with a dash or an ellipsis', () => {
    for (const text of [NOTHING_WAITS, RUNNING_NEXT, INVESTIGATING_NEXT, HUNT_AGAIN_NEXT]) {
      expect(text).not.toMatch(/[–—…]|\.\.\./);
    }
  });
});

// Review 2026-12-05, hunt-1: the answer of the hunt and the verdicts.
describe('the answer split', () => {
  const tp = (severity: string) =>
    ({
      title: 'One failed login',
      detail: '',
      severity,
      category: 'threat',
      hosts: [],
      citations: ['doc-1'],
      investigationId: 'INV-1',
      investigationStatus: 'complete',
      verdict: 'true_positive',
    }) as unknown as FlowFinding;

  it('reads the field of the report, then the opening words of the narrative', () => {
    expect(statedAssessment({ assessment: 'suspicious', narrative: 'No malicious indication: x.' })).toBe('suspicious');
    expect(statedAssessment({ assessment: null, narrative: '**No malicious indication**: x.' })).toBe('no_malicious_indication');
    expect(statedAssessment({ assessment: null, narrative: 'The host is quiet.' })).toBeNull();
  });

  it('splits only when the verdicts and the answer state opposite things', () => {
    const data = { assessment: null, narrative: 'No malicious indication: x.', findings: [tp('low')], findingsConfirmed: 1 };
    expect(answerSplit(data as never, 'threats_confirmed')).toEqual({
      assessment: 'no_malicious_indication',
      // Seam X2: the brief states the verdict in the answer size.
      confirmed: {
        sentence: 'The investigation of finding F1 confirmed a threat.',
        investigationId: 'INV-1',
        severity: 'The threat has severity low.',
      },
    });
    // NEGATIVE CONTROL: verdicts that found no threat state no confirmed verdict.
    // The split stays on record, because the hunt page marks no host affected
    // on it. The chip keeps the verdicts (decision D-39 of 2026-12-25, which
    // reverses the rule that left the chip to the answer).
    expect(answerSplit({ ...data, narrative: 'Malicious: x.' } as never, 'no_threat_confirmed')).toEqual({
      assessment: 'malicious',
      confirmed: null,
    });
    expect(answerSetsTone('no_threat_confirmed', 'malicious')).toBe(false);
    // NEGATIVE CONTROLS: an outcome of the report, a suspicion, and no stated answer.
    expect(answerSplit(data as never, 'threat_found')).toBeNull();
    expect(answerSplit({ ...data, narrative: 'Suspicious: x.' } as never, 'threats_confirmed')).toBeNull();
    expect(answerSplit({ ...data, narrative: 'The host is quiet.' } as never, 'threats_confirmed')).toBeNull();
  });

  it('states the confirmed verdict once, with the investigation to link', () => {
    const data = { assessment: null, narrative: 'No malicious indication: x.', findings: [tp('low')], findingsConfirmed: 1 };
    const split = answerSplit(data as never, 'threats_confirmed');
    // The support line holds the severity, not the verdict sentence again.
    expect(splitSupportLine(data as never, split!)).toBe('The threat has severity low.');
    // Two findings in one investigation link it. Two investigations link none.
    const second = { ...tp('high'), investigationId: 'INV-2' } as unknown as FlowFinding;
    expect(confirmedVerdict([tp('low'), tp('high')])).toEqual({
      sentence: 'The investigation of findings F1 and F2 confirmed a threat.',
      investigationId: 'INV-1',
      severity: 'The highest severity is high.',
    });
    expect(confirmedVerdict([tp('low'), second])).toEqual({
      sentence: 'The investigations of findings F1 and F2 confirmed threats.',
      investigationId: null,
      severity: 'The highest severity is high.',
    });
  });

  it('names the highest severity of several true positives', () => {
    expect(confirmedVerdict([tp('low'), tp('high')]).severity).toBe('The highest severity is high.');
  });
});

// hunt-f4: the older hunt of Lead 2 read a green "No threat found" and did
// not say that a newer hunt gave no answer.
describe('newerHuntLine', () => {
  const h = (id: string, outcome: string, started_at: string) => ({ id, status: 'complete', outcome, started_at });
  const lead = {
    id: 2,
    hunts: [h('H-new', 'no_answer', '2026-11-25T04:17:13Z'), h('H-old', 'clean', '2026-11-23T13:21:14Z')],
  };
  it('names the newer hunt of the lead on an older hunt', () => {
    expect(newerHuntLine('H-old', lead)).toEqual({
      id: 'H-new',
      text: 'A newer hunt of Lead 2 started 2026-11-25 04:17 UTC and gave no answer.',
    });
  });
  it('NEGATIVE CONTROL: the newest hunt, a hunt the lead does not list, and an older server state nothing', () => {
    expect(newerHuntLine('H-new', lead)).toBeNull();
    expect(newerHuntLine('H-other', lead)).toBeNull();
    expect(newerHuntLine('H-old', { id: 2 })).toBeNull();
    expect(newerHuntLine('H-old', null)).toBeNull();
  });
});

// M9: the line of a lead decision named a gap that no finding of the hunt
// held. The outcome "no_answer" says only that the hunt did not decide.
describe('leadBarSentence', () => {
  it.each([
    ['no_answer', [], 'The hunt has no answer. Hunt again, or dismiss the lead.'],
    [
      'no_answer',
      [1],
      'The hunt has no answer. Finding F2 names the gap. Hunt again after the gap closes, or dismiss the lead.',
    ],
    [
      'no_answer',
      [0, 2],
      'The hunt has no answer. Findings F1 and F3 name the gaps. Hunt again after the gaps close, or dismiss the lead.',
    ],
    [
      'no_threat_gap',
      [],
      'The hunt found no threat. It could not see all of the data. Hunt again, or dismiss the lead.',
    ],
  ] as const)('states a %s hunt with the gap findings %j', (outcome, gaps, text) => {
    expect(leadBarSentence(outcome, gaps)).toBe(text);
  });

  it('NEGATIVE CONTROL: an outcome with an answer names no gap', () => {
    expect(leadBarSentence('no_threat', [1])).toBe('The hunt found no threat. Dismiss the lead if it is noise.');
    expect(leadBarSentence('could_not_run', [1])).toBe('The hunt could not run. Hunt again, or dismiss the lead.');
  });
});
