// The assessment of a hunt on the hunt page and on the lead pill (design
// 2026-11-24). A hunt that states a suspicion and holds no threat finding reads
// "Suspicious" in amber. When the chip claims another assessment than the hunt
// states, the server sends one sentence in `outcome_headline`, and the brief
// shows it under the chip in "What the hunt found". Every address is a
// documentation address and every name is invented.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AboutInfo, HuntDetailData, HuntFinding } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt: vi.fn(),
  getHunts: vi.fn().mockResolvedValue([]),
  getLead: vi.fn(),
  promoteFinding: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  postHuntChat: vi.fn(),
  getAbout: vi.fn(),
}));

import { LeadStatePill } from '../components/LeadsStrip';
import { getAbout, getHunt } from '../lib/api';
import { NOTHING_WAITS, SUSPICION_HUNT_AGAIN, SUSPICION_NEXT, findingCardId } from '../lib/huntBrief';
import { DISPOSITION_TITLE } from '../lib/tooltips';
import { HuntDetail } from './HuntDetail';

const about: AboutInfo = {
  version: '1.0.0',
  repo_url: 'https://example.test/soc-ai',
  license: 'MIT',
  update_check_enabled: false,
  general_chat_enabled: true,
  sigma_authoring_enabled: false,
};

const OBSERVATION: HuntFinding = {
  title: 'fs01 sent 3 GB to 203.0.113.9 at night',
  detail: 'The flows go to an address that the profile of fs01 does not hold.',
  severity: 'info',
  category: 'observation',
  hosts: ['192.0.2.10'],
  citations: ['doc-1'],
} as HuntFinding;

const CONFIRMED: HuntFinding = {
  title: 'jump01 ran PsExec against fs01',
  detail: 'The service started at 03:12 UTC.',
  severity: 'high',
  category: 'threat',
  hosts: ['192.0.2.10'],
  citations: ['doc-2'],
  investigationId: 'INV-1',
  investigationStatus: 'complete',
  verdict: 'true_positive',
} as HuntFinding;

const SENTENCE =
  'The hunt states that the activity is suspicious. The verdicts of the investigations decide the outcome.';
/** The part of it that the text of the hunt below does not repeat (HHC2-19). */
const REASON = 'The verdicts of the investigations decide the outcome.';

function hunt(over: Partial<HuntDetailData>): HuntDetailData {
  return {
    id: 'H-1',
    objective: 'Look for data sent out of fs01 this week',
    kind: 'chat',
    status: 'complete',
    narrative: 'Suspicious. fs01 sent 3 GB to an outside address at night. No record shows a process after it.',
    findings: [OBSERVATION],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: 0.55,
    startedBy: 'avery',
    elapsedLabel: '4m 10s',
    elapsedSec: 250,
    ts: '2026-11-24T20:40:00Z',
    timeline: [],
    diff: null,
    ...over,
  };
}

function mount() {
  return render(
    <MemoryRouter initialEntries={['/hunts/H-1']}>
      <Routes>
        <Route path="/hunts/:id" element={<HuntDetail />} />
      </Routes>
    </MemoryRouter>,
  );
}

const count = (text: string, part: string) => text.split(part).length - 1;

describe('the hunt page of a suspicious hunt', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getAbout).mockResolvedValue(about);
  });

  it('reads Suspicious in amber with its hover text and its confidence, and no second fact', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ outcome: 'suspicious', outcome_label: 'Suspicious', outcome_headline: '', assessment: 'suspicious' }),
    );
    mount();
    const chip = await screen.findByTestId('hunt-disposition');
    expect(chip.textContent).toBe('Suspicious');
    expect(chip.getAttribute('title')).toBe(DISPOSITION_TITLE.suspicious);
    // The chip is a StateChip of the design system: the tone names the
    // amber of a wait in place of an inline colour.
    expect(chip.getAttribute('data-tone')).toBe('waits');
    // The hunt tested its objective, so the ring shows.
    expect(screen.getByText('0.55')).toBeInTheDocument();
    // The chip claims what the hunt states: no sentence under it.
    expect(screen.queryByTestId('hunt-outcome-headline')).toBeNull();
    expect(screen.getByTestId('hunt-bottom-line-count').textContent).toBe('1 observation.');
    // The analyst decides on the suspicion. "Nothing waits on you" read under
    // the amber chip of the demo hunt (check of 2026-11-24).
    const next = screen.getByTestId('hunt-next');
    expect(next.textContent).toContain(SUSPICION_NEXT);
    expect(next.textContent).not.toContain(NOTHING_WAITS);
    expect(within(next).getByRole('link', { name: 'Open an investigation' }).getAttribute('href')).toBe(
      `/hunts/H-1#${findingCardId(0)}`,
    );
  });

  it('NEGATIVE CONTROL: a suspicious hunt with no finding to investigate names the hunt again', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ findings: [], outcome: 'suspicious', outcome_label: 'Suspicious', assessment: 'suspicious' }),
    );
    mount();
    await screen.findByTestId('hunt-disposition');
    const next = screen.getByTestId('hunt-next');
    expect(next.textContent).toContain(SUSPICION_HUNT_AGAIN);
    expect(within(next).queryByRole('link', { name: 'Open an investigation' })).toBeNull();
  });

  it('NEGATIVE CONTROL: a clean hunt still says that nothing waits', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ narrative: 'No malicious indication.', outcome: 'no_threat', outcome_label: 'No threat found' }),
    );
    mount();
    await screen.findByTestId('hunt-disposition');
    expect(screen.getByTestId('hunt-next').textContent).toContain(NOTHING_WAITS);
  });

  it('states the assessment once, under the chip of a confirmed threat finding', async () => {
    // The example of the owner: one threat finding that an investigation
    // confirmed, and the hunt states that the activity is suspicious.
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        findings: [CONFIRMED],
        outcome: 'threats_confirmed',
        outcome_label: '1 confirmed, 0 need more info, of 1 threat finding',
        outcome_headline: SENTENCE,
        assessment: 'suspicious',
        findingsTotal: 1,
        findingsInvestigated: 1,
        findingsConfirmed: 1,
        findingsFalsePositive: 0,
        threatFindingCount: 1,
      }),
    );
    mount();
    const chip = await screen.findByTestId('hunt-disposition');
    expect(chip.textContent).toBe('1 threat finding confirmed');
    const found = screen.getByTestId('hunt-found');
    const headline = within(found).getByTestId('hunt-outcome-headline');
    // The text of the hunt starts with "Suspicious", so the line gives the
    // reason of the chip only (HHC2-19).
    expect(headline.textContent).toBe(REASON);
    // The sentence sits between the chip and the bottom line.
    const follows = (a: Node, b: Node) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    expect(follows(chip, headline)).toBe(true);
    expect(follows(headline, screen.getByTestId('hunt-bottom-line'))).toBe(true);
    // One time on the page. It states no count: the support line states it.
    expect(count(document.body.textContent ?? '', REASON)).toBe(1);
    expect(SENTENCE).not.toMatch(/\d/);
    expect(screen.getByTestId('hunt-bottom-line-count').textContent).toBe(
      'Verdicts: 1 confirmed, 0 need more info, of 1 threat finding.',
    );
  });

  it('NEGATIVE CONTROL: a threat finding that the hunt calls malicious shows no sentence', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        findings: [{ ...CONFIRMED, investigationId: undefined, investigationStatus: undefined, verdict: undefined }],
        outcome: 'threat_found',
        outcome_label: 'Threat found',
        outcome_headline: '',
        assessment: 'malicious',
      }),
    );
    mount();
    expect((await screen.findByTestId('hunt-disposition')).textContent).toBe('Threat found');
    expect(screen.queryByTestId('hunt-outcome-headline')).toBeNull();
  });
});

describe('the lead pill of a suspicious lead hunt', () => {
  it('reads Hunted · Suspicious in amber', () => {
    render(
      <MemoryRouter>
        <LeadStatePill
          lead={{ status: 'hunting', hunt_id: 'H-1', hunt_status: 'complete', hunt_outcome: 'suspicious', hunt_outcome_label: 'Suspicious' }}
        />
      </MemoryRouter>,
    );
    const pill = screen.getByTestId('lead-status');
    expect(pill.textContent).toBe('Hunted · Suspicious');
    expect(pill).toHaveAttribute('data-tone', 'waits');
  });
});
