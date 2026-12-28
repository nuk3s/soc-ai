// Dogfood 2026-10-06 W4: the hunt page of a lead hunt offered Re-hunt and
// Delete, and the analyst went back to the lead to decide on it. Delete sat
// beside Re-hunt at the same weight on every hunt page.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AboutInfo, HuntDetailData } from '../lib/types';

const { navigate } = vi.hoisted(() => ({ navigate: vi.fn() }));

vi.mock('react-router-dom', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt: vi.fn(),
  getHunts: vi.fn().mockResolvedValue([]),
  getLead: vi.fn(),
  promoteLead: vi.fn(),
  dismissLead: vi.fn(),
  closeLeadAsPromoted: vi.fn(),
  deleteHunt: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  postHuntChat: vi.fn(),
  getAbout: vi.fn(),
  huntLead: vi.fn(),
  startHuntConsole: vi.fn(),
}));

import {
  closeLeadAsPromoted,
  deleteHunt,
  dismissLead,
  getAbout,
  getHunt,
  getLead,
  huntLead,
  promoteLead,
  startHuntConsole,
} from '../lib/api';
import { LEAD_BAR_NO_ANSWER, LEAD_BAR_NO_THREAT, LEAD_BAR_SUSPICIOUS, LEAD_BAR_THREAT } from '../lib/huntBrief';
import { HuntDetail } from './HuntDetail';

const about: AboutInfo = {
  version: '1.0.0',
  repo_url: 'https://example.test/soc-ai',
  license: 'MIT',
  update_check_enabled: false,
  general_chat_enabled: true,
  sigma_authoring_enabled: false,
};

function hunt(over: Partial<HuntDetailData> = {}): HuntDetailData {
  return {
    id: 'H-6',
    objective: '[lead 6] Investigate domainadmin, 10.1.10.11. The lead formed.',
    kind: 'lead',
    status: 'complete',
    narrative: 'The two events are attribute writes.',
    findings: [],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: 0.6,
    startedBy: 'analyst',
    elapsedLabel: '6m 0s',
    elapsedSec: 360,
    ts: '2026-10-06T00:00:00Z',
    timeline: [],
    diff: null,
    leadId: 6,
    outcome: 'no_threat',
    outcome_label: 'No threat found',
    ...over,
  };
}

function lead(status: string) {
  return {
    id: 6,
    status,
    formed_at: '2026-10-06T00:00:00Z',
    updated_at: '2026-10-06T00:00:00Z',
    entities: [['user', 'domainadmin']],
    kinds: ['catalog_match'],
    weight: 1,
    hunt_id: 'H-6',
    weight_now: 1,
    single_signal: true,
    dismissed_reason: null,
    dismissed_note: null,
    dismissed_by: null,
    dismissed_at: null,
    investigation_id: null,
    dismiss_reasons: ['expected_for_role', 'other'],
    observations: [],
  } as unknown as Awaited<ReturnType<typeof getLead>>;
}

function mount() {
  return render(
    <MemoryRouter initialEntries={['/hunts/H-6']}>
      <Routes>
        <Route path="/hunts/:id" element={<HuntDetail />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('HuntDetail lead decision', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getAbout).mockResolvedValue(about);
  });

  // The hunt investigates what it finds, so the bar offers no investigation
  // of the lead (owner, 2026-10-07). The manual "Open an investigation" sits
  // on a finding with no investigation.
  it('shows "Lead 6 waits on you" with "Dismiss lead" and no investigation control', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    const bar = await screen.findByTestId('hunt-lead-decision');
    expect(bar.textContent).toContain('Lead 6 waits on you.');
    expect(within(bar).getByRole('button', { name: 'Dismiss lead' })).toBeTruthy();
    expect(within(bar).queryByRole('button', { name: /Open an investigation|Promote/ })).toBeNull();
    expect(screen.queryByTestId('hunt-lead-promote')).toBeNull();
    expect(promoteLead).not.toHaveBeenCalled();
    expect(navigate).not.toHaveBeenCalled();
  });

  it('states the wait on auto-hunt for a lead that opened again, and asks for no decision', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockResolvedValue({ ...lead('open'), hunt_id: null, hunt_status: null, hunt_queued: true } as never);
    const { unmount } = mount();
    expect(await screen.findByText('The lead waits on auto-hunt. Its hunt starts within a minute.')).toBeInTheDocument();
    expect(screen.queryByTestId('hunt-lead-decision')).toBeNull();
    expect(screen.queryByText(/Lead 6 waits on you/)).toBeNull();
    unmount();
    // NEGATIVE CONTROL: with auto-hunt off, the same lead waits on the analyst.
    vi.mocked(getLead).mockResolvedValue({ ...lead('open'), hunt_id: null, hunt_status: null, hunt_queued: false } as never);
    mount();
    expect((await screen.findByTestId('hunt-lead-decision')).textContent).toContain('Lead 6 waits on you.');
  });

  it('dismisses through the lead route with a reason', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockResolvedValue(lead('open'));
    vi.mocked(dismissLead).mockResolvedValue(lead('dismissed'));
    mount();
    fireEvent.click(await screen.findByTestId('hunt-lead-dismiss'));
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'expected_for_role' } });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm dismiss' }));
    await waitFor(() =>
      expect(dismissLead).toHaveBeenCalledWith(6, 'expected_for_role', undefined),
    );
  });

  // R3-I4: the analyst dismissed a lead whose hunt had a confirmed threat,
  // and nothing on the form said so.
  it('names the open threat finding on the Dismiss form', async () => {
    const finding = (title: string, verdict: string) => ({
      title,
      detail: 'd',
      severity: 'high',
      category: 'threat',
      hosts: ['192.0.2.11'],
      citations: [],
      investigationId: `inv-${verdict}`,
      investigationStatus: 'complete' as const,
      verdict,
    });
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        findings: [
          finding('RC4 service ticket for svc_sql', 'true_positive'),
          finding('A cleared scan', 'false_positive'),
        ],
      }),
    );
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    fireEvent.click(await screen.findByTestId('hunt-lead-dismiss'));
    expect(screen.getByTestId('dismiss-threat-warning').textContent).toBe(
      'The hunt of this lead found a threat: RC4 service ticket for svc_sql. Dismiss closes the ' +
        'lead. The threat finding stays open on the hunt. ',
    );
    // Escape closes the form (R3-D14).
    fireEvent.keyDown(screen.getByLabelText('Reason'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByLabelText('Reason')).toBeNull());
  });

  it('shows no bar on a closed lead or a running hunt', async () => {
    // Negative controls: a dismissed lead waits on no one, and a running hunt
    // has nothing to decide yet.
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockResolvedValue(lead('dismissed'));
    const { unmount } = mount();
    await screen.findByTestId('hunt-title');
    await waitFor(() => expect(getLead).toHaveBeenCalled());
    expect(screen.queryByTestId('hunt-lead-decision')).toBeNull();
    unmount();

    vi.mocked(getHunt).mockResolvedValue(hunt({ status: 'running', outcome: 'running' }));
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    await screen.findByTestId('hunt-title');
    await waitFor(() => expect(getLead).toHaveBeenCalledTimes(2));
    expect(screen.queryByTestId('hunt-lead-decision')).toBeNull();
  });

  // hunt-f2: the lead page asked "Close the lead on this investigation?" and
  // the hunt page of the same lead offered only Dismiss lead.
  it('asks the verdict question of the lead page, with Close the lead as the primary', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'threat_found', outcome_label: 'Threat found' }));
    vi.mocked(getLead).mockResolvedValue({
      ...lead('hunting'),
      promoted_findings: [
        {
          investigation_id: 'inv-f2',
          hunt_id: 'H-6',
          finding_ordinal: 1,
          finding_title: 'HTTP service runs id as root',
          promoted_by: 'avery',
          promoted_at: '2026-10-06T00:00:00Z',
          status: 'complete',
          verdict: 'true_positive',
          confidence: 0.75,
        },
      ],
    } as never);
    vi.mocked(closeLeadAsPromoted).mockResolvedValue(lead('promoted'));
    mount();
    const ask = await screen.findByTestId('hunt-lead-verdict');
    expect(ask.textContent).toContain(
      "An investigation holds this lead's evidence. Verdict: true positive 0.75. Close the lead on this investigation?",
    );
    const close = within(ask).getByRole('button', { name: 'Close the lead' });
    expect(close.className).toMatch(/bg-accent/);
    expect(within(ask).getByRole('button', { name: 'Keep open' })).toBeTruthy();
    expect(within(ask).getByRole('button', { name: 'Dismiss lead' })).toBeTruthy();
    // The fixed sentence of a threat hunt does not show beside the question.
    expect(screen.queryByTestId('hunt-lead-sentence')).toBeNull();
    fireEvent.click(close);
    await waitFor(() => expect(closeLeadAsPromoted).toHaveBeenCalledWith(6, 'inv-f2'));
  });

  it('NEGATIVE CONTROL: a lead with no verdict to answer asks no question', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'threat_found', outcome_label: 'Threat found' }));
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    await screen.findByTestId('hunt-lead-decision');
    expect(screen.queryByTestId('hunt-lead-verdict')).toBeNull();
    expect(screen.getByTestId('hunt-lead-sentence').textContent).toBe(LEAD_BAR_THREAT);
  });

  // hunt-f3: one fixed sentence asked for the verdicts of investigations on a
  // hunt with no threat finding.
  it.each([
    ['no_answer', LEAD_BAR_NO_ANSWER],
    ['no_threat', LEAD_BAR_NO_THREAT],
    ['suspicious', LEAD_BAR_SUSPICIOUS],
  ])('states the sentence of a %s hunt', async (outcome, sentence) => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: outcome as HuntDetailData['outcome'] }));
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    expect((await screen.findByTestId('hunt-lead-sentence')).textContent).toBe(sentence);
    const bar = screen.getByTestId('hunt-lead-decision');
    // A hunt with no answer holds Hunt again in the bar, and the toolbar
    // holds none. The other outcomes keep it in the toolbar.
    const inBar = within(bar).queryByRole('button', { name: 'Hunt again' });
    expect(Boolean(inBar)).toBe(outcome === 'no_answer');
    expect(screen.getAllByRole('button', { name: 'Hunt again' })).toHaveLength(1);
  });

  // M9: the line said "The hunt could not see the data. Hunt again after the
  // gap closes" on a hunt that read records and named no gap.
  describe('the gap of a hunt with no answer', () => {
    const finding = (category: 'observation' | 'visibility_gap', title: string) => ({
      title,
      detail: 'd',
      severity: 'info',
      category,
      hosts: [] as string[],
      citations: [] as string[],
    });
    const OBSERVATION = finding('observation', 'The host sent DNS lookups');
    const GAP = finding('visibility_gap', 'No process records for the host');
    const RUN_FAILURE = finding('visibility_gap', 'Directory replication: could not run');
    const sentence = async (findings: HuntDetailData['findings'], over: Record<string, unknown> = {}) => {
      vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_answer' as HuntDetailData['outcome'], findings }));
      vi.mocked(getLead).mockResolvedValue({ ...lead('hunting'), ...over } as never);
      mount();
      return (await screen.findByTestId('hunt-lead-sentence')).textContent ?? '';
    };

    it('claims no gap when the hunt holds an observation only', async () => {
      const text = await sentence([OBSERVATION]);
      expect(text).toBe(LEAD_BAR_NO_ANSWER);
      expect(text).not.toMatch(/gap|could not see/);
    });

    it('names the finding that holds the gap, with the number of its card', async () => {
      const text = await sentence([OBSERVATION, GAP], { hunt_status: 'complete', hunt_outcome: 'no_answer' });
      expect(text).toContain('Finding F2 names the gap.');
    });

    it('names the gap on a lead that opened again and holds no hunt', async () => {
      const text = await sentence([OBSERVATION, GAP], {
        status: 'open',
        hunt_id: null,
        hunt_status: null,
        hunt_outcome: null,
        hunt_queued: false,
      });
      expect(text).toContain('Finding F2 names the gap.');
    });

    it('NEGATIVE CONTROL: a failed query names no gap', async () => {
      expect(await sentence([OBSERVATION, RUN_FAILURE])).toBe(LEAD_BAR_NO_ANSWER);
    });

    it('NEGATIVE CONTROL: the answer of another hunt names no finding of this page', async () => {
      const text = await sentence([OBSERVATION, GAP], {
        hunt_id: 'H-7',
        hunt_status: 'complete',
        hunt_outcome: 'no_answer',
      });
      expect(text).toBe(LEAD_BAR_NO_ANSWER);
    });
  });

  // Round 3, H5: the bar follows the newest hunt of the lead, from the one
  // function that the Leads row and the lead page call. An older hunt that
  // found no threat advised from its own result.
  it('asks for Hunt again on an older hunt when the newest hunt of the lead gave no answer', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_threat' as HuntDetailData['outcome'] }));
    vi.mocked(getLead).mockResolvedValue({
      ...lead('hunting'),
      hunt_status: 'complete',
      hunt_outcome: 'no_answer',
    } as never);
    mount();
    expect((await screen.findByTestId('hunt-lead-sentence')).textContent).toBe(LEAD_BAR_NO_ANSWER);
    const bar = screen.getByTestId('hunt-lead-decision');
    expect(within(bar).getByRole('button', { name: 'Hunt again' })).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Hunt again' })).toHaveLength(1);
  });

  // hunt-y1: an older hunt of the lead found a threat, and the bar advised
  // "The hunt found no threat. Dismiss the lead if it is noise." from the
  // newest hunt. The bar names the newest hunt, links it as the primary, and
  // gives no advice.
  it('names the newest hunt on an older hunt, links it as the primary, and gives no advice', async () => {
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ outcome: 'threat_found' as HuntDetailData['outcome'], outcome_label: 'Threat found' }),
    );
    vi.mocked(getLead).mockResolvedValue({
      ...lead('hunting'),
      id: 8,
      hunt_id: 'H-9',
      hunt_status: 'complete',
      hunt_outcome: 'no_threat',
      hunts: [
        { id: 'H-9', status: 'complete', outcome: 'no_threat', started_at: '2026-10-01T11:30:00Z' },
        { id: 'H-6', status: 'complete', outcome: 'threat_found', started_at: '2026-09-28T16:59:00Z' },
      ],
    } as never);
    mount();
    const sentence = await screen.findByTestId('hunt-lead-sentence');
    expect(sentence.textContent).toBe('The newest hunt of Lead 8 found no threat.');
    const bar = screen.getByTestId('hunt-lead-decision');
    expect(bar.textContent).not.toMatch(/Dismiss the lead if it is noise|Read each finding/);
    const primary = within(bar).getByRole('link', { name: 'Read the newest hunt' });
    expect(primary.getAttribute('href')).toBe('/hunts/H-9');
    expect(primary.getAttribute('data-variant')).toBe('primary');
    expect(within(bar).queryByTestId('hunt-lead-read')).toBeNull();
    expect(within(bar).queryByRole('button', { name: 'Hunt again' })).toBeNull();
    // Hunt again stays in the toolbar.
    expect(screen.getAllByRole('button', { name: 'Hunt again' })).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: the newest hunt of the lead keeps the advice of its outcome', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ id: 'H-9', outcome: 'no_threat' as HuntDetailData['outcome'] }));
    vi.mocked(getLead).mockResolvedValue({
      ...lead('hunting'),
      id: 8,
      hunt_id: 'H-9',
      hunt_status: 'complete',
      hunt_outcome: 'no_threat',
      hunts: [
        { id: 'H-9', status: 'complete', outcome: 'no_threat', started_at: '2026-10-01T11:30:00Z' },
        { id: 'H-6', status: 'complete', outcome: 'threat_found', started_at: '2026-09-28T16:59:00Z' },
      ],
    } as never);
    mount();
    expect((await screen.findByTestId('hunt-lead-sentence')).textContent).toBe(LEAD_BAR_NO_THREAT);
    expect(screen.queryByRole('link', { name: 'Read the newest hunt' })).toBeNull();
  });

  // Review hunt-r2: Hunt again of an open lead started a console hunt of the
  // objective with no link to the lead. It now starts the hunt of the lead,
  // after the confirm of the lead page.
  it('starts the hunt of the open lead, after a confirm, and opens it', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_answer' as HuntDetailData['outcome'] }));
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    vi.mocked(huntLead).mockResolvedValue({ hunt_id: 'H-7' });
    mount();
    const bar = await screen.findByTestId('hunt-lead-decision');
    fireEvent.click(within(bar).getByRole('button', { name: 'Hunt again' }));
    const confirm = within(bar).getByTestId('hunt-lead-again-confirm');
    expect(confirm.textContent).toMatch(/^This lead has a hunt/);
    expect(huntLead).not.toHaveBeenCalled();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Start another hunt' }));
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/hunts/H-7'));
    expect(huntLead).toHaveBeenCalledWith(6);
    expect(startHuntConsole).not.toHaveBeenCalled();
  });

  // Skeptic round 4, hunt-r2: no test guarded the aside and the toolbar.
  const pressHuntAgain = async () => {
    fireEvent.click(await screen.findByRole('button', { name: 'Hunt again' }));
    const confirm = await screen.findByTestId('hunt-lead-again-confirm');
    fireEvent.click(within(confirm).getByRole('button', { name: 'Start another hunt' }));
    await waitFor(() => expect(huntLead).toHaveBeenCalledWith(6));
    expect(startHuntConsole).not.toHaveBeenCalled();
  };

  it('starts the hunt of the open lead from the aside of a stopped hunt', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ status: 'cancelled', outcome: null as never }));
    vi.mocked(getLead).mockResolvedValue(lead('open'));
    vi.mocked(huntLead).mockResolvedValue({ hunt_id: 'H-7' });
    mount();
    await screen.findByTestId('hunt-title');
    // The aside holds the button once the read of the lead landed. Before
    // that the toolbar holds it (a8f33db4), and the move drops an open
    // confirm. The loaded runner clicked in the toolbar before the move.
    await screen.findByTestId('hunt-lead-decision');
    await pressHuntAgain();
  });

  it('starts the hunt of the open lead from the toolbar of a complete hunt', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    vi.mocked(huntLead).mockResolvedValue({ hunt_id: 'H-7' });
    mount();
    await screen.findByTestId('hunt-lead-decision');
    await pressHuntAgain();
  });

  // Skeptic round 4, hunt-r2: while the read of the lead was pending, or
  // after it failed, Hunt again started an unlinked console hunt.
  it('starts no console hunt while the read of the lead is pending', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockReturnValue(new Promise(() => {}));
    vi.mocked(huntLead).mockResolvedValue({ hunt_id: 'H-7' });
    mount();
    await screen.findByTestId('hunt-title');
    await pressHuntAgain();
  });

  it('starts no console hunt after the read of the lead failed', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockRejectedValue(new Error('not read'));
    vi.mocked(huntLead).mockResolvedValue({ hunt_id: 'H-7' });
    mount();
    await screen.findByTestId('hunt-title');
    await waitFor(() => expect(getLead).toHaveBeenCalled());
    await pressHuntAgain();
  });

  // Skeptic round 4: Escape or Cancel in the confirm dropped the focus to
  // the body. The lead page puts it back on Hunt again.
  it('puts the focus back on Hunt again after Cancel or Escape in the confirm', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    await screen.findByTestId('hunt-lead-decision');
    fireEvent.click(screen.getByRole('button', { name: 'Hunt again' }));
    fireEvent.click(within(screen.getByTestId('hunt-lead-again-confirm')).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Hunt again' })));
    fireEvent.click(screen.getByRole('button', { name: 'Hunt again' }));
    fireEvent.keyDown(screen.getByTestId('hunt-lead-again-confirm'), { key: 'Escape' });
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Hunt again' })));
  });

  // Review 2026-12-06, hunt-x12: the confirm of the toolbar opened in the
  // flow and moved the brief 26 px. It is a popover under the button now.
  it('opens the confirm of the toolbar as a popover that a press outside closes', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt());
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    await screen.findByTestId('hunt-lead-decision');
    fireEvent.click(screen.getByRole('button', { name: 'Hunt again' }));
    const confirm = await screen.findByTestId('hunt-lead-again-confirm');
    expect(confirm.getAttribute('data-floating')).toBe('true');
    expect(confirm.className).toContain('absolute');
    // NEGATIVE CONTROL: a press inside keeps it open.
    fireEvent.mouseDown(within(confirm).getByRole('button', { name: 'Start another hunt' }));
    expect(screen.getByTestId('hunt-lead-again-confirm')).toBeTruthy();
    fireEvent.mouseDown(screen.getByTestId('hunt-title'));
    await waitFor(() => expect(screen.queryByTestId('hunt-lead-again-confirm')).toBeNull());
    expect(huntLead).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a hunt with no open lead starts a console hunt of its objective', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_answer' as HuntDetailData['outcome'] }));
    // The page holds the button of the lead hunt while the read of the lead
    // is pending (a8f33db4). The test clicks after the read gave the closed
    // lead. A click in the pending state opened the confirm of the lead
    // hunt, and the test failed on a loaded runner.
    let giveLead: (value: ReturnType<typeof lead>) => void = () => undefined;
    vi.mocked(getLead).mockReturnValue(new Promise((resolve) => (giveLead = resolve)) as never);
    vi.mocked(startHuntConsole).mockResolvedValue({ hunt_id: 'H-8' } as never);
    mount();
    await screen.findByTestId('hunt-title');
    await screen.findByTestId('hunt-lead-hunt-again');
    giveLead(lead('dismissed'));
    await waitFor(() => expect(screen.queryByTestId('hunt-lead-hunt-again')).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: 'Hunt again' }));
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/hunts/H-8', { state: { startedHunt: true } }));
    expect(huntLead).not.toHaveBeenCalled();
  });

  // hunt-w14: the bar of a suspicious hunt asked to read the narrative and
  // held only a bordered Dismiss lead. The primary now opens the narrative.
  it('opens the narrative from the primary of a suspicious hunt, and Dismiss lead is quiet', async () => {
    const scroll = vi.fn();
    Element.prototype.scrollIntoView = scroll;
    vi.mocked(getHunt).mockResolvedValue(
      hunt({
        outcome: 'suspicious' as HuntDetailData['outcome'],
        narrative: 'One. Two. Three. Four. The fourth sentence holds the rest of the story.',
      }),
    );
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    const bar = await screen.findByTestId('hunt-lead-decision');
    const read = within(bar).getByRole('button', { name: 'Read the narrative' });
    expect(read).toHaveAttribute('data-variant', 'primary');
    expect(within(bar).getByTestId('hunt-lead-dismiss')).toHaveAttribute('data-variant', 'quiet');
    expect(screen.getByTestId('hunt-narrative')).toHaveAttribute('data-open', 'false');
    fireEvent.click(read);
    await waitFor(() => expect(screen.getByTestId('hunt-narrative')).toHaveAttribute('data-open', 'true'));
    expect(scroll).toHaveBeenCalled();
    expect(bar.querySelectorAll('[data-variant="primary"]')).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: a hunt whose bar asks for Hunt again holds no read primary', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ outcome: 'no_answer' as HuntDetailData['outcome'] }));
    vi.mocked(getLead).mockResolvedValue(lead('hunting'));
    mount();
    const bar = await screen.findByTestId('hunt-lead-decision');
    expect(within(bar).queryByTestId('hunt-lead-read')).toBeNull();
    expect(bar.querySelectorAll('[data-variant="primary"]')).toHaveLength(1);
  });

  it('keeps Delete behind the overflow menu', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ leadId: null, kind: 'chat', objective: 'x' }));
    vi.mocked(deleteHunt).mockResolvedValue({ ok: true } as never);
    mount();
    await screen.findByTestId('hunt-title');
    expect(screen.queryByRole('button', { name: /^Delete/ })).toBeNull();
    fireEvent.click(screen.getByTestId('hunt-more'));
    fireEvent.click(screen.getByRole('menuitem', { name: /Delete hunt/ }));
    // The focus goes to Cancel, and Cancel gives it back to the menu.
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getByTestId('hunt-more')).toHaveFocus();
    fireEvent.click(screen.getByTestId('hunt-more'));
    fireEvent.click(screen.getByRole('menuitem', { name: /Delete hunt/ }));
    fireEvent.click(screen.getByRole('button', { name: /Confirm delete/ }));
    await waitFor(() => expect(deleteHunt).toHaveBeenCalledWith('H-6'));
  });

  // Review 2026-12-06, hunt-x8: the menu stayed open after Escape and after
  // a press outside, until a second press of its button.
  it('closes the overflow menu on Escape and on a press outside', async () => {
    vi.mocked(getHunt).mockResolvedValue(hunt({ leadId: null, kind: 'chat', objective: 'x' }));
    mount();
    await screen.findByTestId('hunt-title');
    const more = screen.getByTestId('hunt-more');
    fireEvent.click(more);
    expect(await screen.findByRole('menu')).toBeTruthy();
    // NEGATIVE CONTROL: a press inside the menu keeps it open.
    fireEvent.mouseDown(screen.getByRole('menuitem', { name: /Delete hunt/ }));
    expect(screen.getByRole('menu')).toBeTruthy();
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    expect(document.activeElement).toBe(more);
    fireEvent.click(more);
    expect(await screen.findByRole('menu')).toBeTruthy();
    fireEvent.mouseDown(screen.getByTestId('hunt-title'));
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    expect(deleteHunt).not.toHaveBeenCalled();
  });
});

// HHC-06: the next step of a stopped older hunt links the newer hunt of the
// lead, and the toolbar kept Hunt again as a primary button beside it.
describe('HuntDetail: Hunt again in the toolbar of a stopped hunt', () => {
  const newest = { id: 'H-9', status: 'complete', outcome: 'no_threat', started_at: '2026-10-06T02:00:00Z' };
  const stopped = { id: 'H-6', status: 'error', outcome: 'could_not_run', started_at: '2026-10-06T00:00:00Z' };
  const show = (status: string, hunts: { id: string; status: string; outcome: string }[]) => {
    vi.clearAllMocks();
    vi.mocked(getAbout).mockResolvedValue(about);
    vi.mocked(getHunt).mockResolvedValue(
      hunt({ status: 'error', outcome: 'could_not_run' as HuntDetailData['outcome'], outcome_label: 'Could not run' }),
    );
    vi.mocked(getLead).mockResolvedValue({
      ...lead(status),
      hunt_id: hunts[0].id,
      hunt_status: hunts[0].status,
      hunt_outcome: hunts[0].outcome,
      hunts,
    } as never);
    mount();
  };

  it.each(['hunting', 'dismissed'])('is secondary on an older hunt of a lead that is %s', async (status) => {
    show(status, [newest, stopped]);
    await screen.findAllByRole('link', { name: /Read the newe(st|r) hunt/ });
    const [button, ...rest] = screen.getAllByRole('button', { name: 'Hunt again' });
    expect(rest).toHaveLength(0);
    expect(button).toHaveAttribute('data-variant', 'secondary');
  });

  it('NEGATIVE CONTROL: stays primary on the newest hunt of the lead', async () => {
    show('hunting', [stopped]);
    await screen.findByTestId('hunt-failure-reason');
    // The colour follows the answer of getLead, which comes after the hunt.
    await waitFor(() => {
      const variants = screen.getAllByRole('button', { name: 'Hunt again' }).map((b) => b.getAttribute('data-variant'));
      expect(variants).toContain('primary');
    });
  });
});
