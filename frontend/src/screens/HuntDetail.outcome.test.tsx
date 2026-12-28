// Dogfood 2026-10-06 S1: a hunt that could not run or could not answer read
// "No threat observed". A catalog run that the grid refused wore a green
// "Complete" chip, a "medium" severity chip and an Investigate button on its
// failure record. A free-text hunt whose narrative said the answer "cannot be
// confirmed or ruled out" wore a 0.75 confidence ring.
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AboutInfo, HuntDetailData } from '../lib/types';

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

import { getAbout, getHunt } from '../lib/api';
import { DISPOSITION, DISPOSITION_TITLE } from '../lib/tooltips';
import { HuntDetail, isRunFailure, pageOutcome as huntOutcome } from './HuntDetail';

const about: AboutInfo = {
  version: '1.0.0',
  repo_url: 'https://example.test/soc-ai',
  license: 'MIT',
  update_check_enabled: false,
  general_chat_enabled: true,
  sigma_authoring_enabled: false,
};

const RUN_FAILURE = {
  title: 'Directory replication by a non-machine account: could not run',
  detail: 'The spec failed against the grid. The result is unknown.',
  severity: 'medium',
  category: 'visibility_gap',
  hosts: [] as string[],
  citations: [] as string[],
};

function hunt(over: Partial<HuntDetailData>): HuntDetailData {
  return {
    id: 'H-1',
    objective: '[catalog] identity-4662: Directory replication (now-1440m → now)',
    kind: 'triggered',
    status: 'complete',
    narrative: '',
    findings: [],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: null,
    startedBy: 'hunt-catalog',
    elapsedLabel: '2s',
    elapsedSec: 2,
    ts: '2026-10-06T00:00:00Z',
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

describe('HuntDetail outcome', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getAbout).mockResolvedValue(about);
  });

  // F5: the hunt page read "Could not run" for a hunt that the lead page
  // states as "Stopped with an error after 14 steps".
  it('states the steps of a hunt that stopped after it ran steps', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ status: 'error', findings: [], outcome: 'could_not_run', outcome_label: 'Could not run', steps: 14 }),
    );
    mount();
    const badge = await screen.findByTestId('hunt-disposition');
    expect(badge.textContent).toBe('Stopped with an error after 14 steps');
  });

  it('reads Could not run on a catalog run the grid refused', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        findings: [RUN_FAILURE],
        outcome: 'could_not_run',
        outcome_label: 'Could not run',
        outcome_headline:
          'The grid did not accept a connection. Hunt again when the grid is healthy.',
        title: 'Directory replication, last 24 h',
      }),
    );
    mount();
    const badge = await screen.findByTestId('hunt-disposition');
    expect(badge.textContent).toBe('Could not run');
    expect(screen.getByTestId('hunt-outcome-headline').textContent).toBe(
      'The grid did not accept a connection. Hunt again when the grid is healthy.',
    );
    // The plain title the bell and the list read, with no prefix and no date math.
    expect(screen.getByTestId('hunt-title').textContent).toBe('Directory replication, last 24 h');
    // No green Complete chip, no severity chip, no promotion, no chart.
    expect(screen.queryByText('Complete')).toBeNull();
    expect(screen.queryByTestId('finding-severity')).toBeNull();
    // The one finding is the failed query that the brief states, so the page
    // holds no card of it (review 2026-12-06, hunt-w9, hunt-x11).
    expect(screen.queryByTestId('hunt-findings-section')).toBeNull();
    expect(screen.queryByTestId('finding-could-not-run')).toBeNull();
    expect(screen.queryByRole('button', { name: /Investigate|Promote/ })).toBeNull();
    expect(screen.queryByText('Visual summary')).toBeNull();
    expect(screen.queryByText(/No threat observed/i)).toBeNull();
  });

  // O9: the page drew "Visual summary" with an empty map for a hunt whose
  // one finding names no host.
  describe('the visual summary', () => {
    const NO_HOST = { ...RUN_FAILURE, title: 'DNS lookups', category: 'observation' as const };
    const show = async (over: Partial<HuntDetailData>) => {
      vi.mocked(getHunt).mockResolvedValue(hunt({ findings: [NO_HOST], outcome: 'no_answer', ...over }));
      mount();
      await screen.findByTestId('hunt-findings-section');
    };

    it('does not show with no host and no chart', async () => {
      await show({ charts: [{ kind: 'bar', title: 'Empty', xLabel: '', yLabel: '', series: [] }] });
      expect(screen.queryByText('Visual summary')).toBeNull();
      expect(screen.queryByTestId('hunt-visuals-band')).toBeNull();
    });

    it.each([
      ['a host that a finding names', { findings: [{ ...NO_HOST, hosts: ['10.1.10.5'] }] }],
      ['an affected host that no finding names', { affectedHosts: ['10.1.10.5'] }],
      ['a chart', { charts: [{ kind: 'bar', title: 'Types', xLabel: '', yLabel: '', series: [{ x: 'a', y: 1 }] }] }],
    ] as [string, Partial<HuntDetailData>][])('NEGATIVE CONTROL: shows with %s', async (_name, over) => {
      await show(over);
      expect(screen.getByText('Visual summary')).toBeInTheDocument();
    });
  });

  it('NEGATIVE CONTROL: a hunt with a failed query and a finding keeps its findings', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        findings: [
          RUN_FAILURE,
          { title: 'Beacon to 203.0.113.9', detail: 'd', severity: 'medium', category: 'threat', hosts: ['10.1.10.5'], citations: [] },
        ],
        outcome: 'threat_found',
      }),
    );
    mount();
    expect(await screen.findByTestId('hunt-findings-section')).toBeInTheDocument();
    expect(screen.getByTestId('finding-could-not-run')).toBeInTheDocument();
  });

  it('reads No answer and shows no confidence ring on a hunt that could not answer', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        objective: 'look for traffic to 10.99.0.30',
        kind: 'chat',
        startedBy: 'analyst',
        confidence: 0.75,
        narrative: 'The answer cannot be confirmed or ruled out.',
        outcome: 'no_answer',
        outcome_label: 'No answer',
        outcome_headline: 'The data for 10.99.0.30 is 34 days old. The grid answers 30 days back.',
      }),
    );
    mount();
    expect((await screen.findByTestId('hunt-disposition')).textContent).toBe('No answer');
    expect(screen.getByTestId('hunt-outcome-headline').textContent).toContain('30 days back');
    expect(screen.queryByText('0.75')).toBeNull();
  });

  it('keeps the ring on a clean hunt, and shows no Complete chip beside the outcome', async () => {
    // Negative control: a hunt that tested its objective keeps its ring. The
    // brief shows no status chip on a complete hunt (design of 2026-11-24).
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        objective: 'look for beaconing',
        kind: 'chat',
        startedBy: 'analyst',
        confidence: 0.75,
        outcome: 'no_threat',
        outcome_label: 'No threat found',
      }),
    );
    mount();
    expect((await screen.findByTestId('hunt-disposition')).textContent).toBe('No threat found');
    expect(screen.getByText('0.75')).toBeInTheDocument();
    expect(screen.queryByText('Complete')).toBeNull();
    expect(screen.queryByTestId('hunt-outcome-headline')).toBeNull();
  });

  // Walk of the range 2026-11-23, F5: the chip "No answer" read "What the
  // hunt concluded, from the worst threat finding it reported." No answer
  // comes from the narrative or from the visibility gaps, and from no threat
  // finding.
  it('gives each outcome chip a hover text of its own source', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ narrative: 'I cannot determine whether 10.99.0.30 is malicious.', outcome: 'no_answer' }),
    );
    const view = mount();
    const answer = await screen.findByTestId('hunt-disposition');
    expect(answer.getAttribute('title')).toBe(DISPOSITION_TITLE.no_answer);
    expect(DISPOSITION_TITLE.no_answer).toBe(
      'The hunt ran and did not test its objective. Every finding is a visibility gap, a query ' +
        'failed, or the hunt states that it cannot determine an answer.',
    );
    view.unmount();

    vi.mocked(getHunt).mockResolvedValue(hunt({ findings: [RUN_FAILURE], outcome: 'could_not_run' }));
    const stopped = mount();
    expect((await screen.findByTestId('hunt-disposition')).getAttribute('title')).toBe(
      'The hunt stopped before it finished, or every finding of the hunt records a failed query. ' +
        'The hunt holds no answer.',
    );
    stopped.unmount();

    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_threat' }));
    const clean = mount();
    expect((await screen.findByTestId('hunt-disposition')).getAttribute('title')).toBe(
      'What the hunt concluded. No finding of the hunt claims a threat. ' +
        'A visibility gap among the findings names data that the hunt did not read.',
    );
    clean.unmount();

    // Negative control: a hunt with a threat finding keeps the sentence of
    // the threat finding.
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ findings: [{ ...RUN_FAILURE, category: 'threat', title: 'beacon' }], outcome: 'threat_found' }),
    );
    mount();
    expect((await screen.findByTestId('hunt-disposition')).getAttribute('title')).toBe(DISPOSITION);
  });

  it('names a threat finding only in the hover text of an outcome that one sets', () => {
    for (const [key, text] of Object.entries(DISPOSITION_TITLE)) {
      if (key === 'threat_found') continue;
      expect(text, key).not.toContain('worst threat finding');
    }
    expect(DISPOSITION_TITLE.threat_found).toBe(DISPOSITION);
  });

  it('derives the outcome from the report when an older server sends none', () => {
    expect(huntOutcome({ status: 'complete', findings: [RUN_FAILURE] })).toBe('could_not_run');
    expect(
      huntOutcome({ status: 'complete', findings: [{ ...RUN_FAILURE, title: 'No DNS logs' }] }),
    ).toBe('no_answer');
    expect(huntOutcome({ status: 'cancelled', findings: [] })).toBe('could_not_run');
    expect(huntOutcome({ status: 'complete', findings: [] })).toBe('no_threat');
    expect(
      huntOutcome({
        status: 'complete',
        findings: [{ ...RUN_FAILURE, category: 'threat', title: 'beacon' }],
      }),
    ).toBe('threat_found');
    // Negative control: a threat titled with the suffix is still a threat.
    expect(isRunFailure({ title: 'x: could not run', category: 'threat' })).toBe(false);
  });
});

// HHC-02: a stopped manual hunt printed the window line of the gate, which is
// about other machines, inside the reason of its stop.
describe('HuntDetail: the window line of a stopped hunt', () => {
  it('states the line once, under the reason', async () => {
    const line =
      '**Confirmed activity in the window.** soc-ai holds 1 true positive verdict from the window of this hunt that this ' +
      'report does not name: "ET EXPLOIT Example Attempt" on "192.0.2.30". Read the report below against them.';
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        status: 'error',
        findings: [],
        outcome: 'could_not_run',
        outcome_headline: 'The hunt did not query the network.',
        narrative: `**No grid reads.**\n\n${line}\n\nThe host is quiet.`,
      }),
    );
    mount();
    expect((await screen.findByTestId('hunt-failure-reason')).textContent).toBe('The hunt did not query the network.');
    expect(screen.getByTestId('hunt-window-line').textContent).toBe(
      'Also in this time range: 1 true positive verdict. "ET EXPLOIT Example Attempt" on "192.0.2.30".',
    );
    expect(screen.queryByText(/The host is quiet/)).toBeNull();
  });
});
