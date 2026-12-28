// The lead page opens with one framed block (review 2026-12-05, hunt-4 and
// system-18). The page held a header with four chips, three lines that
// explained three buttons, a violet question box, an amber banner and the
// timeline last. The brief now states why the lead formed, what the hunt
// found and what waits on the analyst with one primary, and the timeline
// follows it. Every address is a documentation address.
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { LeadDetail } from './LeadDetail';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getLead: vi.fn(), getNeedsYou: vi.fn(), getHunt: vi.fn(), getEvent: vi.fn(), listMachines: vi.fn() };
});
import { getHunt, getLead, getNeedsYou, listMachines } from '../lib/api';
import { DISMISS_REASONS } from '../components/LeadsStrip';
import { ShellProvider } from '../shell/ShellContext';

const DAY = 86_400_000;
const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();

const HUNTED = {
  id: 22,
  status: 'hunting',
  formed_at: ago(50),
  updated_at: ago(2),
  entities: [['host', '192.0.2.26']],
  kinds: ['alert'],
  weight_at_formation: 1,
  weight_now: 1,
  scope_count: 1,
  hunt_id: 'H-22',
  hunt_status: 'complete',
  hunt_outcome: 'threats',
  hunt_outcome_label: 'Threat found',
  hunt_count: 1,
  hunt_threat_count: 1,
  shadow: false,
  single_signal: false,
  dismissed_reason: null,
  dismissed_at: null,
  investigation_id: null,
  dismiss_reasons: DISMISS_REASONS,
  decisions: [],
  observations: [
    {
      id: 1,
      kind: 'alert',
      summary: 'Example SSH login failure: needs more info at 1.00',
      occurrences: 1,
      born_at: ago(50),
      observed_at: ago(50),
      first_seen_at: ago(50),
      source: 'alert',
      shadow: false,
      evidence: null,
    },
  ],
  hunts: [
    {
      id: 'H-22',
      status: 'complete',
      outcome: 'threats',
      outcome_label: 'Threat found',
      threat_findings: 1,
      steps: 25,
      elapsed_sec: 240,
      started_at: ago(12),
      started_by: 'auto-hunt',
      answer: 'The host ran a reverse shell to 203.0.113.9.',
      not_checked: [],
    },
  ],
  promoted_findings: [],
};

function mount() {
  return render(
    <MemoryRouter initialEntries={['/leads/22']}>
      <ShellProvider>
        <Routes>
          <Route path="/leads/:id" element={<LeadDetail />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getLead).mockReset().mockResolvedValue(HUNTED as never);
  vi.mocked(getHunt).mockReset().mockRejectedValue(new Error('not read'));
  vi.mocked(getNeedsYou).mockReset().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 1, total: 1, lead_auto_hunt: true } as never);
  vi.mocked(listMachines).mockReset().mockResolvedValue({ rows: [], total: 0 } as never);
});

const follows = (a: Node, b: Node) => Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

describe('the brief of the lead page', () => {
  it('states why, what the hunt found and what waits, with one primary', async () => {
    mount();
    const brief = await screen.findByTestId('lead-brief');
    expect(screen.getByTestId('lead-title').tagName).toBe('H1');
    expect(within(brief).getByTestId('lead-why-sentence').textContent).toMatch(/^soc-ai saw 1 /);
    expect(within(brief).getByTestId('lead-found-answer').textContent).toBe('The host ran a reverse shell to 203.0.113.9.');
    const next = within(brief).getByTestId('lead-next');
    expect(next.firstElementChild?.textContent).toBe('What waits on you');
    expect(next).toHaveAttribute('data-waits', 'true');
    const primaries = brief.querySelectorAll('[data-variant="primary"]');
    expect(primaries).toHaveLength(1);
    expect(primaries[0].textContent).toBe('Read hunt');
    // A threat on the hunt of the lead: the rail is red.
    expect(brief).toHaveAttribute('data-tone', 'threat');
    // No explainer line before the brief or in it.
    expect(screen.queryByTestId('lead-action-effects')).toBeNull();
  });

  // Review 2026-12-05, hunt-18: the lead page had no way back.
  // Round 3, H10: the link read "Leads" over the address /hunts. It names
  // the page it opens, as the crumb "Hunts / Lead 22" does.
  it('opens with a way back, to the Hunts page when no page came before', async () => {
    mount();
    await screen.findByTestId('lead-brief');
    const back = screen.getByTestId('lead-back');
    expect(back.getAttribute('href')).toBe('/hunts');
    expect(back.textContent?.trim()).toBe('Hunts');
    expect(back.textContent).not.toContain('Leads');
  });

  it('puts the timeline under the brief, before the hunts and the definitions', async () => {
    mount();
    const brief = await screen.findByTestId('lead-brief');
    const timeline = document.querySelector('[data-tour="lead-timeline"]') as HTMLElement;
    expect(follows(brief, timeline)).toBe(true);
    expect(follows(timeline, screen.getByTestId('lead-hunts'))).toBe(true);
    expect(follows(timeline, screen.getByTestId('lead-legend'))).toBe(true);
  });

  // Review 2026-12-05, hunt-1: the verdicts of the investigations confirmed a
  // threat, and the hunt answered "No malicious indication". The page states
  // each source by name. Round 3, H8: a confirmed threat never reads as no
  // threat, so the rail and the hunt chip wear the threat tone.
  it('names both sources when the verdicts oppose the answer, and keeps the threat tone', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...HUNTED,
      status: 'promoted',
      closed_by_hunt_verdicts: true,
      hunt_outcome: 'threats_confirmed',
      hunt_outcome_label: '1 confirmed · 0 need more info · of 1 threat finding',
      hunt_answer: 'No malicious indication: one failed SSH login attempt.',
      hunts: [
        {
          ...HUNTED.hunts[0],
          outcome: 'threats_confirmed',
          outcome_label: '1 confirmed · 0 need more info · of 1 threat finding',
          answer: 'No malicious indication: one failed SSH login attempt.',
        },
      ],
    } as never);
    mount();
    const brief = await screen.findByTestId('lead-brief');
    expect(within(brief).getByTestId('lead-found-sentence').textContent).toBe(
      'A hunt finding has a true positive verdict.',
    );
    expect(within(brief).getByTestId('lead-found-answer').textContent).toBe(
      'Hunt answer: No malicious indication: one failed SSH login attempt.',
    );
    // The opposing answer is a source, below the verdicts (hunt-w3).
    expect(within(brief).getByTestId('lead-found-answer')).toHaveAttribute('data-weight', 'source');
    expect(brief).toHaveAttribute('data-tone', 'threat');
    expect(screen.getByTestId('lead-hunt-outcome-H-22')).toHaveAttribute('data-tone', 'threat');
  });

  // Lead 17: the hunt report found a threat and its answer reads "No
  // malicious indication". The outcome stays the answer line, and the hunt
  // answer follows as a named, dim source (review 2026-12-06, hunt-w3).
  it('keeps the found threat as the answer line over an answer of no malicious indication', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...HUNTED,
      hunt_answer: 'No malicious indication.',
      hunts: [{ ...HUNTED.hunts[0], answer: 'No malicious indication.' }],
    } as never);
    mount();
    const brief = await screen.findByTestId('lead-brief');
    expect(within(brief).getByTestId('lead-found-sentence').textContent).toMatch(/found a threat\.$/);
    const answer = within(brief).getByTestId('lead-found-answer');
    expect(answer.textContent).toBe('Hunt answer: No malicious indication.');
    expect(answer).toHaveAttribute('data-weight', 'source');
    expect(answer.className).toContain('text-dim');
    expect(brief).toHaveAttribute('data-tone', 'threat');
  });

  it('NEGATIVE CONTROL: an answer that agrees with the found threat keeps the weight of the answer', async () => {
    mount();
    const brief = await screen.findByTestId('lead-brief');
    const answer = within(brief).getByTestId('lead-found-answer');
    expect(answer).toHaveAttribute('data-weight', 'answer');
    expect(answer.className).toContain('text-lead');
  });

  // Decision D-39 of 2026-12-25 reversed the rule that left the tone to the
  // answer of the hunt.
  it('keeps the tone of verdicts that found no threat under a "Malicious" answer', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...HUNTED,
      status: 'dismissed',
      closed_by_hunt_verdicts: true,
      hunt_outcome: 'no_threat_confirmed',
      hunt_outcome_label: 'No threat confirmed',
      hunt_answer: 'Malicious: the host ran a reverse shell.',
      hunts: [
        {
          ...HUNTED.hunts[0],
          outcome: 'no_threat_confirmed',
          outcome_label: 'No threat confirmed',
          answer: 'Malicious: the host ran a reverse shell.',
        },
      ],
    } as never);
    mount();
    await screen.findByTestId('lead-brief');
    expect(screen.getByTestId('lead-hunt-outcome-H-22')).toHaveAttribute('data-tone', 'ok');
  });
});

// Round 3, H5: the lead page said "dismiss it or hunt again" and made Read
// hunt the primary of a lead whose hunt gave no answer. The hunt page made
// Hunt again the primary. Both now call lib/leadWords.ts leadPrimary.
describe('the primary of the lead page', () => {
  const names = () =>
    Array.from(screen.getByTestId('lead-next').querySelectorAll('a, button'))
      .map((el) => el.textContent?.trim())
      .filter((t) => ['Hunt again', 'Dismiss', 'Read hunt'].includes(t ?? ''));

  it('asks for Hunt again first when the newest hunt gave no answer', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...HUNTED,
      hunt_outcome: 'no_answer',
      hunt_outcome_label: 'No answer',
      hunt_threat_count: 0,
      hunts: [{ ...HUNTED.hunts[0], outcome: 'no_answer', outcome_label: 'No answer' }],
    } as never);
    mount();
    await screen.findByTestId('lead-brief');
    expect(names()).toEqual(['Hunt again', 'Dismiss', 'Read hunt']);
    expect(screen.getByRole('button', { name: 'Hunt again' }).className).toContain('bg-accent');
    expect(screen.getByTestId('lead-next').textContent).toContain('The lead waits on your decision: hunt again or dismiss it.');
  });

  it('NEGATIVE CONTROL: a hunt that answered keeps Read hunt as the primary', async () => {
    mount();
    await screen.findByTestId('lead-brief');
    expect(names()).toEqual(['Read hunt', 'Dismiss', 'Hunt again']);
    expect(screen.getByRole('button', { name: 'Hunt again' }).className).not.toContain('bg-accent');
  });
});

// Review 2026-12-05, hunt-9: the flow strip named "Open an investigation" in
// accent, and the lead page holds no such control.
describe('the flow strip of the lead page', () => {
  it('names Read hunt, the control of the brief, and links the hunt', async () => {
    vi.mocked(getHunt).mockResolvedValue({
      id: 'H-22',
      status: 'complete',
      outcome: 'threat_found',
      findings: [{ title: 'Reverse shell', detail: '', severity: 'high', category: 'threat', hosts: [], citations: ['doc-1'] }],
    } as never);
    mount();
    await screen.findByTestId('lead-brief');
    const control = await screen.findByTestId('flow-control-investigations');
    expect(control.textContent).toBe('· Read hunt');
    expect(screen.queryByText(/Open an investigation/)).toBeNull();
    // The link of the step can come with a later render than the control.
    await waitFor(() => {
      const step = screen.getByTestId('flow-step-investigations');
      expect(step.closest('a') ?? step.querySelector('a')).toHaveAttribute('href', '/hunts/H-22');
    });
  });
});

// Review 2026-12-06, N6: Lead 8 stated the earlier threat four times on one
// screen. N5: the browser walk reads lead-state-sentence.
describe('the earlier threat of a lead, once', () => {
  const hunted = (outcome: string, days: number, id: string) => ({
    ...HUNTED.hunts[0],
    id,
    outcome,
    outcome_label: outcome === 'threats' ? 'Threat found' : 'No threat found',
    started_at: ago(days),
    answer: 'The host is a server that is not answering.',
  });
  const EARLIER = {
    ...HUNTED,
    id: 8,
    hunt_id: 'H-8d',
    hunt_outcome: 'clean',
    hunt_outcome_label: 'No threat found',
    hunt_count: 4,
    hunt_threat_count: 3,
    hold_reason: 'earlier_threat',
    hold_sentence: 'An earlier hunt found a threat.',
    hunts: [hunted('clean', 5, 'H-8d'), hunted('threats', 20, 'H-8c'), hunted('threats', 30, 'H-8b'), hunted('threats', 40, 'H-8a')],
  };

  it('states it in the pill and in the record line, and the aside states the decision', async () => {
    vi.mocked(getLead).mockResolvedValue(EARLIER as never);
    mount();
    const brief = await screen.findByTestId('lead-brief');
    expect(within(brief).getByTestId('lead-status').textContent).toBe('Hunted · Earlier threat');
    expect(within(brief).getByTestId('lead-hunt-record').textContent).toContain('3 of 4 hunts found a threat.');
    expect(within(brief).getByTestId('lead-found-sentence').textContent).not.toContain('earlier hunt');
    expect(within(brief).queryByTestId('lead-hold-reason')).toBeNull();
    // The words of the walk: the state of the newest hunt.
    expect(within(brief).getByTestId('lead-state-sentence').textContent).toContain('found no threat');
    const said = (brief.textContent ?? '').match(/[Aa]n earlier hunt found a threat/g) ?? [];
    expect(said.length).toBe(0);
  });

  it('NEGATIVE CONTROL: a lead with one hunt on record keeps the sentence in the found line', async () => {
    vi.mocked(getLead).mockResolvedValue({ ...EARLIER, hunts: [hunted('clean', 5, 'H-8d')] } as never);
    mount();
    const brief = await screen.findByTestId('lead-brief');
    expect(within(brief).getByTestId('lead-found-sentence').textContent).toContain('An earlier hunt found a threat.');
  });
});
