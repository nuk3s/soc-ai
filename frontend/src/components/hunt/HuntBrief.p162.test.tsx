// The answer block of the hunt page after the visual dogfood of 2026-12-25
// (lane hunt-brief). The verdicts come first, and the text of the hunt is a
// named source below them. Every address is a documentation address.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { LeadDetail } from '../../lib/api';
import { type FlowHunt, huntFlow } from '../../lib/flowSteps';
import { pageOutcome } from '../../lib/huntBrief';
import type { HuntDetailData } from '../../lib/types';
import { HuntBrief, briefAsksHuntAgain, leadIsClosed } from './HuntBrief';

const SERVER_LINE = 'The hunt states that the activity is malicious. The verdicts of the investigations decide the outcome.';
const WINDOW =
  '**Confirmed activity in the window.** soc-ai holds 1 true positive verdict from the window of this hunt that this ' +
  'report does not name: "ET EXPLOIT Example Attempt" on "192.0.2.30". Read the report below against them.';

const finding = (verdict: string | null, over: Record<string, unknown> = {}) => ({
  title: 'Suspect activity: 192.0.2.10',
  detail: 'Three records.',
  severity: 'high',
  category: 'threat',
  hosts: ['192.0.2.10'],
  citations: ['doc-1'],
  investigationId: 'INV-1',
  investigationStatus: 'complete',
  verdict,
  pendingActions: 0,
  ...over,
});

const hunt = (outcome: string, findings: unknown[], over: Record<string, unknown> = {}): HuntDetailData =>
  ({
    id: 'H-1',
    objective: 'Does 192.0.2.10 send data to a rare address?',
    title: 'Does 192.0.2.10 send data to a rare address?',
    kind: 'chat',
    starter: 'analyst',
    status: 'complete',
    narrative: 'Malicious: the activity of 192.0.2.10 answers the question of the hunt. It is in all 3 records.',
    assessment: 'malicious',
    findings,
    findingsTotal: findings.length,
    findingsInvestigated: findings.length,
    threatFindingCount: findings.length,
    findingsConfirmed: outcome === 'threats_confirmed' ? 1 : 0,
    findingsFalsePositive: outcome === 'no_threat_confirmed' ? findings.length : 0,
    affectedHosts: [],
    confidence: 0.75,
    startedBy: 'avery',
    ts: '2026-12-25T21:49:00Z',
    timeline: [],
    leadId: null,
    outcome,
    ...over,
  }) as unknown as HuntDetailData;

const closedLead = (over: Record<string, unknown> = {}) =>
  ({
    id: 13,
    status: 'dismissed',
    dismissed_reason: 'hunt_clean',
    entities: [['host', '192.0.2.10']],
    kinds: ['alert'],
    observations: [],
    ...over,
  }) as unknown as LeadDetail;

function mount(data: HuntDetailData, over: { lead?: LeadDetail; headline?: string } = {}) {
  render(
    <MemoryRouter>
      <HuntBrief
        data={data}
        title={data.title ?? ''}
        outcome={pageOutcome(data)}
        statusColor="#3fb950"
        flow={huntFlow(data as FlowHunt, over.lead?.id ?? null, { leadClosed: leadIsClosed(over.lead) })}
        leadId={over.lead?.id ?? null}
        lead={over.lead ?? null}
        catalog={false}
        outcomeHeadline={over.headline ?? ''}
        chips={null}
        toolbar={null}
        leadDecision={null}
        huntAgain={<button type="button">Hunt again</button>}
      />
    </MemoryRouter>,
  );
}
const follows = (a: Node, b: Node) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

describe('HHC-01: verdicts that found no threat', () => {
  it('shows the chip of the verdicts, states the hunt answer in the dim line, and hides the ring', () => {
    mount(hunt('no_threat_confirmed', [finding('false_positive')]), { headline: SERVER_LINE });
    const chip = screen.getByTestId('hunt-disposition');
    expect(chip.textContent).toBe('No threat confirmed');
    expect(chip).toHaveAttribute('data-tone', 'ok');
    const line = screen.getByTestId('hunt-outcome-headline');
    expect(line.textContent).toBe('The hunt stated malicious. The investigation found a false positive.');
    expect(line).toHaveClass('text-dim');
    expect(screen.queryByText(/confidence/)).toBeNull();
    // The text of the hunt names its source and does not lead the block.
    const text = screen.getByTestId('hunt-bottom-line-narrative');
    expect(text.textContent).toMatch(/^Hunt answer: Malicious: /);
    expect(text).toHaveClass('text-body');
    expect(follows(line, text)).toBe(true);
    // The verdicts read once in the block.
    expect(screen.queryByTestId('hunt-bottom-line-count')).toBeNull();
    expect(screen.getByTestId('hunt-brief')).toHaveAttribute('data-tone', 'neutral');
  });

  it('reads the same for a hunt that stated suspicious', () => {
    mount(hunt('no_threat_confirmed', [finding('false_positive')], { assessment: 'suspicious', narrative: 'Suspicious: one login.' }));
    expect(screen.getByTestId('hunt-outcome-headline').textContent).toBe(
      'The hunt stated suspicious. The investigation found a false positive.',
    );
    expect(screen.queryByText(/confidence/)).toBeNull();
  });

  it('NEGATIVE CONTROL: a hunt that states no threat agrees, and keeps its text and its ring', () => {
    mount(
      hunt('no_threat_confirmed', [finding('false_positive')], {
        assessment: 'no_malicious_indication',
        narrative: 'No malicious indication: x.',
      }),
    );
    expect(screen.queryByTestId('hunt-outcome-headline')).toBeNull();
    expect(screen.getByText('confidence of the hunt')).toBeInTheDocument();
    expect(screen.getByTestId('hunt-bottom-line-narrative')).toHaveClass('text-lead');
  });
});

describe('HHC-03: a hunt that did not confirm a threat', () => {
  it('prints the verdict large and the hunt answer in the body size', () => {
    mount(hunt('not_confirmed', [finding('needs_more_info')]), { headline: SERVER_LINE });
    const verdict = screen.getByTestId('hunt-verdict-lead');
    expect(verdict.textContent).toBe('The investigation of finding F1 needs more info. View investigation');
    expect(verdict).toHaveClass('text-lead');
    expect(within(verdict).getByRole('link')).toHaveAttribute('href', '/investigation/INV-1');
    const text = screen.getByTestId('hunt-bottom-line-narrative');
    expect(text.textContent).toMatch(/^Hunt answer: Malicious: the activity of 192\.0\.2\.10 answers/);
    expect(text).toHaveClass('text-body');
    expect(follows(verdict, text)).toBe(true);
    // The support line holds no second copy of the verdict.
    expect(screen.queryByTestId('hunt-bottom-line-count')).toBeNull();
  });

  it('keeps the findings of another type in the support line', () => {
    mount(hunt('not_confirmed', [finding('needs_more_info'), { ...finding(null), category: 'observation', investigationId: null }]));
    expect(screen.getByTestId('hunt-bottom-line-count').textContent).toBe('2 findings: 1 threat finding, 1 observation.');
  });
});

describe('HHC-09: the person and the confidence', () => {
  const by = { verdictBy: 'avery', verdictAt: '2026-12-25T21:40:12Z' };
  it('names the person and the time, and hides the ring of the hunt', () => {
    mount(hunt('threats_confirmed', [finding('true_positive', by)]));
    const line = screen.getByTestId('hunt-verdict-person');
    expect(line.textContent).toBe('avery set the verdict of finding F1 to true positive at 2026-12-25 21:40 UTC.');
    expect(follows(line, screen.getByTestId('hunt-bottom-line'))).toBe(true);
    expect(screen.queryByText(/confidence/)).toBeNull();
  });
  it('states a false positive of a person as the verdict of the finding', () => {
    mount(hunt('no_threat_confirmed', [finding('false_positive', by)]), { headline: SERVER_LINE });
    expect(screen.getByTestId('hunt-verdict-person').textContent).toBe(
      'avery set the verdict of finding F1 to false positive at 2026-12-25 21:40 UTC.',
    );
    expect(screen.getByTestId('hunt-outcome-headline').textContent).toBe(
      'The hunt stated malicious. The verdict of the finding is false positive.',
    );
    expect(screen.getByTestId('hunt-found').textContent).not.toMatch(/investigation found/);
  });
  it('states a true positive of a person as the verdict of the finding', () => {
    mount(
      hunt('threats_confirmed', [finding('true_positive', by)], {
        assessment: 'no_malicious_indication',
        narrative: 'No malicious indication: x.',
      }),
    );
    expect(screen.getByTestId('hunt-confirmed-verdict').textContent).toBe(
      'The verdict of finding F1 is true positive. View investigation',
    );
    expect(screen.getByTestId('hunt-found').textContent).not.toMatch(/investigation of finding F1 confirmed/);
  });
  it('NEGATIVE CONTROL: a verdict of soc-ai names no person and labels the ring', () => {
    mount(hunt('threats_confirmed', [finding('true_positive')]));
    expect(screen.queryByTestId('hunt-verdict-person')).toBeNull();
    expect(screen.getByText('confidence of the hunt').parentElement?.textContent).toBe('confidence of the hunt0.75');
  });
  it('NEGATIVE CONTROL: a person who judged an observation leaves the ring of the hunt', () => {
    mount(hunt('no_threat', [finding('false_positive', { ...by, category: 'observation' })], { assessment: null }));
    expect(screen.getByTestId('hunt-verdict-person')).toBeInTheDocument();
    expect(screen.getByText('confidence of the hunt')).toBeInTheDocument();
  });
});

describe('HHC-02: the window line', () => {
  it('shows the answer of the model large and the window line small under it', () => {
    mount(
      hunt('no_threat', [finding(null, { category: 'observation', investigationId: null })], {
        assessment: null,
        narrative: `${WINDOW}\n\nNo malicious indication: 192.0.2.10 sent no data. The records name 2 peers.`,
      }),
    );
    const text = screen.getByTestId('hunt-bottom-line-narrative');
    expect(text.textContent).toBe('No malicious indication: 192.0.2.10 sent no data. The records name 2 peers.');
    expect(text).toHaveClass('text-lead');
    const line = screen.getByTestId('hunt-window-line');
    expect(line.textContent).toBe(
      'Also in this time range: 1 true positive verdict. "ET EXPLOIT Example Attempt" on "192.0.2.30".',
    );
    expect(line).toHaveClass('text-meta');
    expect(follows(text, line)).toBe(true);
    expect(screen.getByTestId('hunt-found').textContent).not.toMatch(/does not name|against them/);
  });
  it('NEGATIVE CONTROL: a narrative with no window line shows none', () => {
    mount(hunt('no_threat', [], { assessment: null, narrative: 'The host is quiet.' }));
    expect(screen.queryByTestId('hunt-window-line')).toBeNull();
  });
});

describe('HHC-06: a stopped hunt whose lead has a newer hunt', () => {
  const hunts = [
    { id: 'H-2', status: 'complete', outcome: 'not_confirmed', started_at: '2026-12-25T21:56:00Z' },
    { id: 'H-1', status: 'error', outcome: 'could_not_run', started_at: '2026-12-25T21:55:00Z' },
  ];
  const data = hunt('could_not_run', [], { status: 'error', kind: 'lead', starter: 'lead', leadId: 13 });
  const asks = (l: LeadDetail) =>
    briefAsksHuntAgain({
      data,
      flow: huntFlow(data as FlowHunt, 13, { leadClosed: true }),
      lead: l,
      outcome: 'could_not_run',
      hasLeadDecision: false,
    });

  it('links the newer hunt and asks for no Hunt again', () => {
    mount(data, { lead: closedLead({ hunts }) });
    const next = screen.getByTestId('hunt-next-newer-hunt');
    expect(next.textContent).toBe('Lead 13 has a newer hunt.Read the newer hunt');
    expect(within(next).getByRole('link')).toHaveAttribute('href', '/hunts/H-2');
    expect(screen.queryByRole('button', { name: 'Hunt again' })).toBeNull();
    // The toolbar of the page keeps its button.
    expect(asks(closedLead({ hunts }))).toBe(false);
  });
  it('NEGATIVE CONTROL: the newest hunt asks for Hunt again', () => {
    mount(data, { lead: closedLead({ hunts: [hunts[1]] }) });
    expect(screen.getByRole('button', { name: 'Hunt again' })).toBeInTheDocument();
    expect(asks(closedLead({ hunts: [hunts[1]] }))).toBe(true);
  });
});

describe('HHC-02: the window line of a stopped hunt', () => {
  const stopped = (narrative: string) => hunt('could_not_run', [], { status: 'error', assessment: null, narrative });

  it('prints it small under the reason of the stop', () => {
    mount(stopped(WINDOW), { headline: 'No grid reads.' });
    expect(screen.getByTestId('hunt-failure-reason').textContent).toBe('No grid reads.');
    expect(screen.getByTestId('hunt-window-line').textContent).toBe(
      'Also in this time range: 1 true positive verdict. "ET EXPLOIT Example Attempt" on "192.0.2.30".',
    );
    expect(screen.queryByTestId('hunt-bottom-line-narrative')).toBeNull();
  });
  it('NEGATIVE CONTROL: a stopped hunt with no window line prints none', () => {
    mount(stopped('No grid reads.'), { headline: 'No grid reads.' });
    expect(screen.queryByTestId('hunt-window-line')).toBeNull();
  });
});
