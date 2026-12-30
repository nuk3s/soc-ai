// The repairs of the hunt page after the picture review of 1.6.3: the
// control of a finding that waits for a slot (HHC-07), the page of a stopped
// hunt (HHC-34), the page while the findings are investigated (HHC-31), the
// words of the hunt (HHC-16, CI-03) and the focus after Hunt again (obs-10).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AboutInfo, HuntDetailData, HuntFinding } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt: vi.fn(),
  getHunts: vi.fn(),
  getLead: vi.fn(),
  huntLead: vi.fn(),
  startHuntConsole: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getAbout: vi.fn(),
}));

import { getAbout, getHunt, getHunts, getLead, huntLead, startHuntConsole } from '../lib/api';
import { HuntDetail } from './HuntDetail';

const OPEN = 'Open an investigation';
const GRID_NOTE = 'grid unavailable: every grid query in this hunt failed. The hunt checked nothing and ruled out nothing.';

function finding(over: Partial<HuntFinding> = {}): HuntFinding {
  return {
    title: 'Unexplained traffic',
    detail: 'The query returned 8 records.',
    severity: 'low',
    category: 'threat',
    hosts: ['10.20.50.11'],
    citations: ['doc-1'],
    ...over,
  };
}
const blindGap = finding({
  title: 'Grid unavailable. The hunt read nothing',
  detail: 'All 2 Security Onion queries of this hunt failed.',
  severity: 'high',
  category: 'visibility_gap',
  hosts: [],
  citations: [],
  validatorNote: GRID_NOTE,
});

function hunt(over: Partial<HuntDetailData> = {}): HuntDetailData {
  return {
    id: 'H-1',
    objective: 'Does srv-web-01 send data to a rare external address?',
    kind: 'chat',
    status: 'complete',
    narrative: '',
    findings: [finding()],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: 0.7,
    startedBy: 'analyst1',
    elapsedLabel: '24s',
    elapsedSec: 24,
    ts: '2026-12-25T21:51:00Z',
    timeline: [],
    diff: null,
    ...over,
  };
}
const stopped = (over: Partial<HuntDetailData> = {}) =>
  hunt({
    status: 'error',
    outcome: 'could_not_run',
    outcome_headline: 'Grid unavailable. The hunt could not read the network.',
    findings: [blindGap],
    ...over,
  });
const investigating = (over: Partial<HuntDetailData> = {}) =>
  hunt({
    status: 'investigating',
    outcome: 'investigating',
    findingsInvestigated: 0,
    findingsTotal: 1,
    findings: [finding({ investigationStatus: 'queued' })],
    ...over,
  });

/** The shell mounts the page again for each address (AppShell). */
function Page() {
  return <HuntDetail key={useLocation().pathname} />;
}

function mount(data: HuntDetailData) {
  vi.mocked(getHunt).mockResolvedValue(data);
  return render(
    <MemoryRouter initialEntries={['/hunts/H-1']}>
      <Routes>
        <Route path="/hunts/:id" element={<Page />} />
      </Routes>
    </MemoryRouter>,
  );
}
const cardOf = async (n: number) => {
  await screen.findByTestId('hunt-findings-section');
  return document.getElementById(`hunt-finding-${n}`) as HTMLElement;
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAbout).mockResolvedValue({ sigma_authoring_enabled: false } as AboutInfo);
  vi.mocked(getHunts).mockResolvedValue([]);
});

describe('the start control of a finding card', () => {
  it('shows no start control on a finding that waits for a slot (HHC-07)', async () => {
    mount(investigating());
    const card = await cardOf(1);
    expect(within(card).getByText('The investigation waits for a free slot.')).toBeInTheDocument();
    expect(within(card).queryByRole('button', { name: OPEN })).toBeNull();
  });

  it.each(['failed', 'cancelled', 'over_cap'] as const)('NEGATIVE CONTROL: keeps it on a finding with the state %s', async (state) => {
    mount(hunt({ findings: [finding({ investigationStatus: state })] }));
    expect(within(await cardOf(1)).getByRole('button', { name: OPEN })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: keeps it on a queued finding whose earlier finding no longer answers', async () => {
    mount(
      hunt({
        findings: [
          finding({
            investigationStatus: 'queued',
            restates: { huntId: 'H-0', title: 'Earlier', answers: false } as HuntFinding['restates'],
          }),
        ],
      }),
    );
    const card = await cardOf(1);
    expect(within(card).getByText(/Open an investigation on this finding\./)).toBeInTheDocument();
    expect(within(card).getByRole('button', { name: OPEN })).toBeEnabled();
  });

  it('shows none on a visibility gap with no evidence, and keeps it on the other findings (HHC-34)', async () => {
    mount(
      hunt({
        findings: [
          blindGap,
          finding({ category: 'visibility_gap' }),
          finding({ citations: [] }),
        ],
      }),
    );
    expect(within(await cardOf(1)).queryByRole('button', { name: OPEN })).toBeNull();
    expect(within(await cardOf(2)).getByRole('button', { name: OPEN })).toBeEnabled();
    // A threat finding with no evidence keeps the control that states why it is off.
    expect(within(await cardOf(3)).getByRole('button', { name: OPEN })).toBeDisabled();
  });
});

describe('the page of a stopped hunt (HHC-34)', () => {
  it('states the cause once, and names the timeline', async () => {
    mount(stopped());
    const card = await cardOf(1);
    expect(within(card).queryByTestId('finding-validator-note')).toBeNull();
    expect(screen.getByTestId('hunt-stopped-banner')).toHaveTextContent('The findings and the timeline below are partial.');
  });

  it('names the timeline of a stopped hunt with no finding', async () => {
    mount(stopped({ findings: [] }));
    expect(await screen.findByTestId('hunt-stopped-banner')).toHaveTextContent(
      'The timeline below shows how far the hunt got.',
    );
  });

  it('NEGATIVE CONTROL: keeps the note of a threat finding of a stopped hunt', async () => {
    const note = 'partial report: the hunt stopped at its budget or its time limit. Corroborate it before you act.';
    mount(stopped({ findings: [blindGap, finding({ validatorNote: note })] }));
    expect(within(await cardOf(2)).getByTestId('finding-validator-note')).toHaveTextContent(note);
  });

  it('NEGATIVE CONTROL: keeps the note of a gap of a complete hunt', async () => {
    mount(hunt({ findings: [blindGap] }));
    expect(within(await cardOf(1)).getByTestId('finding-validator-note')).toHaveTextContent(GRID_NOTE);
  });
});

describe('the page while the findings are investigated (HHC-31)', () => {
  it('states the count in the brief and not over the cards, and shows the map', async () => {
    mount(investigating());
    const section = await screen.findByTestId('hunt-findings-section');
    expect(section).not.toHaveTextContent('Investigating 0 of 1 finding');
    expect(screen.getByTestId('hunt-found-progress')).toHaveTextContent('Investigating 0 of 1 finding');
    expect(screen.getByTestId('hunt-visuals-band')).toBeInTheDocument();
    expect(await screen.findByText('Host and finding map')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: shows no map while the hunt itself is in progress', async () => {
    mount(hunt({ status: 'running', outcome: 'running' }));
    await screen.findByTestId('hunt-findings-section');
    expect(screen.queryByTestId('hunt-visuals-band')).toBeNull();
  });

  it('shows the map when only the title of a finding names an address (HHC-12)', async () => {
    mount(hunt({ findings: [finding({ title: 'Traffic to 198.51.100.249', hosts: [] })] }));
    expect(await screen.findByText('1 finding · 0 hosts · 1 external address in a title')).toBeInTheDocument();
  });
});

describe('the words of the hunt page', () => {
  it('names a hunt a hunt in the comparison (HHC-16)', async () => {
    const entry = { title: 'New destination', severity: 'info' as const, category: 'observation' as const };
    mount(
      hunt({
        diff: {
          new: [entry],
          persisting: [],
          notReported: [{ ...entry, title: 'Periodic traffic' }],
          previousHuntId: 'H-0',
          previousTs: '2026-12-24T21:51:00Z',
          previousWhen: '1d ago',
        },
      }),
    );
    const strip = await screen.findByTestId('hunt-diff-strip');
    expect(strip).toHaveTextContent('Compared with the last hunt');
    expect(strip).toHaveTextContent('1not reported by this hunt');
    fireEvent.click(within(strip).getByRole('button'));
    expect(within(strip).getByText('New in this hunt')).toBeInTheDocument();
    expect(within(strip).getByText('Not reported by this hunt')).toBeInTheDocument();
    expect(strip.textContent).not.toMatch(/\brun\b/);
  });

  it.each([
    ['failed', 'The investigation failed. Open an investigation to investigate again.'],
    ['cancelled', 'The investigation was cancelled. Open an investigation to investigate again.'],
    ['running', 'Investigation in progress.'],
  ] as const)('states the investigation state %s (CI-03)', async (state, words) => {
    mount(hunt({ findings: [finding({ investigationStatus: state })] }));
    expect(within(await cardOf(1)).getByTestId('finding-investigation')).toHaveTextContent(words);
  });
});

describe('the focus after Hunt again (obs-10)', () => {
  it('goes to the heading of the new hunt', async () => {
    mount(hunt());
    const again = await screen.findByRole('button', { name: 'Hunt again' });
    vi.mocked(getHunt).mockResolvedValue(hunt({ id: 'H-2', status: 'running', outcome: 'running' }));
    vi.mocked(startHuntConsole).mockResolvedValue({ hunt_id: 'H-2' } as never);
    again.focus();
    fireEvent.click(again);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId('hunt-title')));
    expect(getHunt).toHaveBeenLastCalledWith('H-2');
  });

  it('goes to the heading when the new hunt has ended at the first read', async () => {
    mount(hunt());
    const again = await screen.findByRole('button', { name: 'Hunt again' });
    vi.mocked(getHunt).mockResolvedValue(hunt({ id: 'H-2' }));
    vi.mocked(startHuntConsole).mockResolvedValue({ hunt_id: 'H-2' } as never);
    again.focus();
    fireEvent.click(again);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId('hunt-title')));
  });

  it('goes to the heading after the hunt of a lead', async () => {
    vi.mocked(getLead).mockResolvedValue({
      id: 6, status: 'hunting', hunt_id: 'H-1', hunts: [], observations: [], formed_at: '2026-12-25T00:00:00Z',
      updated_at: '2026-12-25T00:00:00Z', entities: [['host', '10.20.50.11']], kinds: ['catalog_match'], weight: 1,
      weight_now: 1, single_signal: true, dismiss_reasons: ['other'],
    } as never);
    mount(hunt({ leadId: 6 } as Partial<HuntDetailData>));
    await screen.findByTestId('hunt-lead-decision');
    fireEvent.click(await screen.findByRole('button', { name: 'Hunt again' }));
    vi.mocked(getHunt).mockResolvedValue(hunt({ id: 'H-2', leadId: 6, status: 'running', outcome: 'running' } as Partial<HuntDetailData>));
    vi.mocked(huntLead).mockResolvedValue({ hunt_id: 'H-2' } as never);
    const start = await screen.findByRole('button', { name: 'Start another hunt' });
    start.focus();
    fireEvent.click(start);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId('hunt-title')));
  });

  it('goes back to the button when the start fails', async () => {
    mount(hunt());
    const again = await screen.findByRole('button', { name: 'Hunt again' });
    let fail: (e: Error) => void = () => undefined;
    vi.mocked(startHuntConsole).mockReturnValue(new Promise((_, no) => (fail = no)));
    again.focus();
    fireEvent.click(again);
    // A browser drops the focus of a button that turns off.
    const other = document.body.appendChild(document.createElement('input'));
    other.focus();
    other.remove();
    expect(document.activeElement).toBe(document.body);
    fail(new Error('The new hunt did not start. Try again.'));
    await screen.findByText('The new hunt did not start. Try again.');
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Hunt again' })));
  });

  it('NEGATIVE CONTROL: a hunt that a link opens takes no focus', async () => {
    mount(hunt());
    await screen.findByTestId('hunt-title');
    expect(document.activeElement).toBe(document.body);
  });
});
