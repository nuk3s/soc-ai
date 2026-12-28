import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  dismissLead: vi.fn(),
  huntLead: vi.fn(),
  promoteLead: vi.fn(),
  reopenLead: vi.fn(),
}));

import { ApiError, dismissLead, getLeads, huntLead, promoteLead, reopenLead, type Lead } from '../lib/api';
import {
  ACTION_REOPEN,
  PILL_CLOSED_BY_HUNT,
  PILL_CLOSED_BY_HUNT_NO_ANSWER,
  PILL_CLOSED_ON_VERDICTS,
  PILL_DISMISSED,
  PILL_HUNTED,
  PILL_IN_PROGRESS,
  PILL_NEW,
  PILL_PROMOTED,
  TAB_ALL,
  TAB_CLOSED,
  TAB_IN_PROGRESS,
  TAB_NEEDS_DECISION,
  WEIGHT_AT_FORMATION,
} from '../lib/tooltips';
import {
  DISMISS_REASONS,
  HUNT_CLEAN_REASON,
  HUNT_CLOSED_LABEL,
  HUNT_CLOSED_NO_ANSWER_LABEL,
  closedOnVerdictsLabel,
  LEAD_ACTION,
  LeadsStrip,
  REASON_LABEL,
  earlierThreat,
  leadState,
} from './LeadsStrip';
import { anyRow, onRow } from '../test/rowNames';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const LEAD: Lead = {
  id: 7,
  status: 'open',
  formed_at: iso(5 * HOUR),
  updated_at: iso(5 * HOUR),
  entities: [['host', '10.1.10.21']],
  kinds: ['novel_destination', 'off_hours', 'novel_consumed_port'],
  weight_at_formation: 1.066,
  scope_count: 1,
  hunt_id: null,
  shadow: true,
  single_signal: true,
  observations: [
    { kind: 'novel_destination', summary: 'first connection to 140.82.121.4', occurrences: 1, born_at: iso(29 * HOUR), first_seen_at: iso(29 * HOUR), source: 'alert', shadow: false },
    { kind: 'off_hours', summary: 'active at 19:00', occurrences: 1, born_at: iso(29 * HOUR), first_seen_at: iso(29 * HOUR), source: 'profile', shadow: false },
    { kind: 'novel_consumed_port', summary: 'first outbound on tcp/1234', occurrences: 3, born_at: iso(5 * HOUR), first_seen_at: iso(5 * HOUR), source: 'profile', shadow: false },
  ],
};

function LocationProbe() {
  const l = useLocation();
  return <div data-testid="loc">{l.pathname + l.search}</div>;
}

const mount = () =>
  render(
    <MemoryRouter>
      <LeadsStrip />
    </MemoryRouter>,
  );

/** The strip as the Hunts page mounts it: the tab lives in the address. */
const mountBound = (path = '/hunts') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/hunts" element={<LeadsStrip paramBound />} />
      </Routes>
      <LocationProbe />
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(getLeads).mockReset().mockResolvedValue([LEAD]);
  vi.mocked(dismissLead).mockReset().mockResolvedValue({} as never);
  vi.mocked(huntLead).mockReset().mockResolvedValue({ hunt_id: 'H-NEW' });
  vi.mocked(promoteLead).mockReset().mockResolvedValue({ investigation_id: 'INV-9' });
  vi.mocked(reopenLead).mockReset().mockResolvedValue({} as never);
});

describe('LeadsStrip', () => {
  // The row of a lead with no hunt states what soc-ai saw in one sentence:
  // the types by count, the entity and the span. The weight and the list of
  // the observations are on the lead page (review 2026-12-05, hunt-2 and
  // hunt-8).
  it('states the types in its one sentence, and no weight line', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    const sentence = within(row).getByTestId('lead-hunt-result-7').textContent ?? '';
    expect(sentence).toMatch(/^soc-ai saw 1 new destination, 1 off-hours sighting and 1 new outbound port on 10\.1\.10\.21/);
    expect(row.textContent).not.toMatch(/weight at formation/);
    expect(row.textContent).not.toMatch(/a lead forms at/);
  });

  it('leaves the list of the observations to the lead page', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    expect(within(row).queryByText(/tcp\/1234/)).toBeNull();
    expect(within(row).queryByText(/seen on 3 sweeps/)).toBeNull();
  });

  it('shows a shadow lead with its flag rather than hiding it', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    expect(within(row).getByText('shadow')).toBeTruthy();
  });

  it('names a single-signal lead', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    expect(within(row).getByText('one signal, repeated')).toBeTruthy();
  });

  it('states what is absent under the first tab', async () => {
    vi.mocked(getLeads).mockResolvedValue([]);
    mount();
    await waitFor(() => expect(screen.getByText(/No lead waits on a decision/)).toBeTruthy());
  });

  it('counts the leads that wait on a decision', async () => {
    mount();
    // The count stands in the note of the section head (seams Y4).
    await waitFor(() => expect(screen.getByText(/^1 needs a decision ·/)).toBeTruthy());
  });

  // The headline is the machine, and it is the link to the lead page. The
  // row has no second link to the same page.
  it('links each lead to its page and offers the hunt action', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    const head = within(row).getByRole('link', { name: '10.1.10.21 Lead 7' });
    expect(head.getAttribute('href')).toBe('/leads/7');
    const hunt = within(row).getByRole('button', { name: onRow(LEAD_ACTION.hunt) });
    expect(hunt.getAttribute('data-variant')).toBe('primary');
  });
});

// The word "shadow" had two meanings on this strip. The lead carried the chip
// whether or not a shadow analytic wrote anything on it, and an observation
// from an analytic in shadow carried the word "candidate", which is a status
// and not a source. Both readings told an analyst the wrong thing.
describe('a lead formed from a backtest replay', () => {
  it('carries a grey chip on the row', async () => {
    vi.mocked(getLeads).mockResolvedValue([LEAD, { ...LEAD, id: 8, formed_from_backtest: true }]);
    mount();
    const marked = await screen.findByTestId('lead-8');
    expect(within(marked).getByTestId('lead-backtest-chip-8').textContent).toBe(
      'Formed from a backtest replay',
    );
    // Negative control: a live lead carries no chip.
    expect(within(screen.getByTestId('lead-7')).queryByTestId('lead-backtest-chip-7')).toBeNull();
  });
});

describe('LeadsStrip shadow semantics', () => {
  it('leaves the shadow chip off a lead that holds no shadow observation', async () => {
    vi.mocked(getLeads).mockResolvedValue([{ ...LEAD, shadow: false }]);
    mount();
    const row = await screen.findByTestId('lead-7');
    expect(within(row).queryByText('shadow')).toBeNull();
  });

  it('says in the header that a lead starts no hunt by itself', async () => {
    mount();
    const note = await screen.findByTestId('leads-note');
    expect(note.textContent).toBe(
      'soc-ai records leads. It does not start a hunt from a lead by itself.',
    );
    expect(note.getAttribute('title')).toContain('An analyst starts every hunt from a lead');
  });
});

// The tabs read as modes. "Start a hunt" under New and "Open the hunt" under
// Hunting sounded like the same act. The tabs now name what the analyst must
// do, and the block opens on the one that waits.
describe('LeadsStrip tabs', () => {
  it('names the five tabs and opens on Needs decision', async () => {
    mount();
    await screen.findByTestId('lead-7');
    for (const label of ['Needs decision', 'In progress', 'Closed', 'Fleet condition', 'All']) {
      expect(screen.getByRole('button', { name: label })).toBeTruthy();
    }
    expect(
      screen.getByRole('button', { name: 'Needs decision' }).getAttribute('aria-pressed'),
    ).toBe('true');
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('needs_decision'));
  });

  it('asks the server for each tab in its own word', async () => {
    mount();
    await screen.findByTestId('lead-7');
    fireEvent.click(screen.getByRole('button', { name: 'In progress' }));
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('in_progress'));
    fireEvent.click(screen.getByRole('button', { name: 'Closed' }));
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('closed'));
    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('all'));
  });

  it('states the legend under the tabs', async () => {
    mount();
    const legend = await screen.findByTestId('leads-legend');
    // F9: the legend said the analyst decides every close, and every lead on
    // prod read "closed by soc-ai". The words are true for both closers.
    expect(legend.textContent).toBe(
      'Needs decision: the lead is New or Hunted, and it waits on you. ' +
        'In progress: a hunt is running. ' +
        'Closed: an analyst dismissed the lead, or closed it with an investigation. soc-ai also closes ' +
        'a lead when its hunt finds no threat, or when every threat finding of the hunt that names a ' +
        'machine, an address, a user or a domain has a verdict. ' +
        'Fleet condition: one departure is on more than 8 hosts at one time. It waits on no decision.',
    );
  });

  it('names both closers on the Closed tab and in its empty state', async () => {
    vi.mocked(getLeads).mockResolvedValue([]);
    mount();
    const tab = await screen.findByRole('button', { name: 'Closed' });
    expect(tab.getAttribute('title')).toMatch(/a hunt closed when it found no threat/);
    fireEvent.click(tab);
    await waitFor(() =>
      expect(screen.getByText(/soc-ai closed none/)).toBeTruthy(),
    );
  });

  it('names what is absent under each tab', async () => {
    vi.mocked(getLeads).mockResolvedValue([]);
    mount();
    await waitFor(() => expect(screen.getByText(/No lead waits on a decision/)).toBeTruthy());
    fireEvent.click(screen.getByRole('button', { name: 'In progress' }));
    await waitFor(() => expect(screen.getByText(/No hunt is running on a lead/)).toBeTruthy());
    fireEvent.click(screen.getByRole('button', { name: 'Closed' }));
    await waitFor(() => expect(screen.getByText(/No closed leads/)).toBeTruthy());
  });

  it('states all three formation rules on the header', async () => {
    mount();
    // The head is the SectionHead of the console (seams Y4). The name of
    // the list holds the hover.
    await screen.findByTestId('leads-heading');
    const title = screen.getByTestId('leads-title').querySelector('[title]')?.getAttribute('title') ?? '';
    expect(title).toContain('A lead forms in three cases.');
    expect(title).toContain('Two or more types reach a live weight of 0.85.');
    expect(title).toContain('One finding has no benign baseline.');
    expect(title).toContain('marked one signal, repeated');
  });
});

// On the Hunts page the tab lives in the address, so a reload keeps it and the
// Needs-you strip jumps straight to the leads that wait.
describe('LeadsStrip tabs in the address', () => {
  it('writes the tab to the address and drops the default again', async () => {
    mountBound();
    await screen.findByTestId('lead-7');
    fireEvent.click(screen.getByRole('button', { name: 'Closed' }));
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/hunts?leads=closed'));
    fireEvent.click(screen.getByRole('button', { name: 'Needs decision' }));
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/hunts'));
  });

  it('opens on the tab the address names', async () => {
    mountBound('/hunts?leads=all');
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('all'));
    expect(screen.getByRole('button', { name: 'All' }).getAttribute('aria-pressed')).toBe('true');
  });

  it('reads a tab the strip does not know as Needs decision', async () => {
    mountBound('/hunts?leads=nonsense');
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('needs_decision'));
  });

  it('carries an anchor the Needs-you strip can jump to', async () => {
    const { container } = mountBound();
    await screen.findByTestId('lead-7');
    expect(container.querySelector('#leads')).toBeTruthy();
  });
});

// "Dismiss" navigated to the lead page. An analyst clearing three benign leads
// left the strip three times and came back to it three times.
describe('LeadsStrip dismissal in place', () => {
  it('opens the reason form on the row and keeps the link to the page', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    expect(within(row).getByRole('link', { name: '10.1.10.21 Lead 7' }).getAttribute('href')).toBe('/leads/7');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    expect(within(row).getByLabelText('Reason')).toBeTruthy();
  });

  it('posts the reason and reads the leads again', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    fireEvent.change(within(row).getByLabelText('Reason'), {
      target: { value: 'expected_for_role' },
    });
    fireEvent.change(within(row).getByLabelText('Note'), {
      target: { value: 'the backup agent' },
    });
    fireEvent.click(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
    await waitFor(() =>
      expect(dismissLead).toHaveBeenCalledWith(7, 'expected_for_role', 'the backup agent'),
    );
    await waitFor(() => expect(vi.mocked(getLeads).mock.calls.length).toBeGreaterThan(1));
  });

  it('will not post without a reason', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    const confirm = within(row).getByRole('button', { name: onRow('Confirm dismiss') }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
  });

  // Walk 2 2026-12-06, decide-w14: the select was 34 px tall beside 28 px
  // buttons, and Cancel was a bare text button.
  it('holds the controls of the form on one line of 28 px', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    expect(within(row).getByTestId('dismiss-reason-select').className).toMatch(/\bh-7\b/);
    expect(within(row).getByTestId('dismiss-note-input').className).toMatch(/\bh-7\b/);
    expect(within(row).getByRole('button', { name: onRow('Confirm dismiss') })).toHaveAttribute('data-size', 'sm');
    const cancel = within(row).getByRole('button', { name: onRow('Cancel') });
    expect(cancel).toHaveAttribute('data-size', 'sm');
    expect(cancel).toHaveAttribute('data-variant', 'quiet');
  });
});

// The pill is the state. The tab is a filter. The actions follow the state.
describe('LeadsStrip state pills', () => {
  const RUNNING: Lead = { ...LEAD, id: 8, status: 'hunting', hunt_id: 'H-LEAD-1', hunt_status: 'running' };
  const HUNTED: Lead = {
    ...LEAD,
    id: 14,
    status: 'hunting',
    hunt_id: 'H-LEAD-4',
    hunt_status: 'complete',
    hunt_outcome_label: 'No threat observed',
  };
  const DISMISSED: Lead = { ...LEAD, id: 9, status: 'dismissed', dismissed_reason: 'expected_for_role' };
  const PROMOTED: Lead = { ...LEAD, id: 11, status: 'promoted', investigation_id: 'INV-7' };

  // S3: three earlier hunts found a threat and the newest found none. The
  // pill read the newest hunt alone and said "No threat observed".
  it('states the worst hunt outcome on record in the pill', async () => {
    vi.mocked(getLeads).mockResolvedValue([
      { ...HUNTED, hunt_outcome: 'clean', hunt_count: 4, hunt_threat_count: 3 },
    ]);
    mount();
    const row = await screen.findByTestId('lead-14');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('Hunted · An earlier hunt found a threat');
    expect(pill).toHaveAttribute('data-tone', 'threat');
    // The row pill wears the word of the lead page pill. "Threat found" over
    // "found no threat" repeated the hunt-1 contradiction (review 2026-12-06, N1).
    expect(pill.textContent).toBe('Earlier threat');
  });

  // Negative controls: no threat on record, and a newest hunt that found one.
  it.each([
    [{ hunt_outcome: 'clean', hunt_count: 2, hunt_threat_count: 0 }, 'Hunted · No threat found', 'ok'],
    [
      { hunt_outcome: 'threats', hunt_count: 2, hunt_threat_count: 2 },
      'Hunted · Threat found',
      'danger',
    ],
  ])('keeps the newest outcome when it is the worst on record (%#)', async (extra, words, tone) => {
    vi.mocked(getLeads).mockResolvedValue([{ ...HUNTED, ...extra }]);
    mount();
    const row = await screen.findByTestId('lead-14');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe(words);
    // The colour comes from lib/labels.ts. A threat is never green.
    expect(pill).toHaveAttribute('data-tone', tone === 'danger' ? 'threat' : 'ok');
  });

  // The hunt routes send the public key threat_found. The rule compared the
  // lead store code 'threats' alone, so a newest hunt with a threat read as an
  // earlier one.
  it('reads the newest threat through lib/labels.ts in both vocabularies', () => {
    expect(earlierThreat({ hunt_outcome: 'threat_found', hunt_threat_count: 2 })).toBe(false);
    expect(earlierThreat({ hunt_outcome: 'threats', hunt_threat_count: 2 })).toBe(false);
    expect(earlierThreat({ hunt_outcome: 'no_threat', hunt_threat_count: 2 })).toBe(true);
    expect(earlierThreat({ hunt_outcome: 'clean', hunt_threat_count: 0 })).toBe(false);
    // A newest hunt whose investigation confirmed the threat is no earlier
    // threat (review hunt-r1). A newest hunt that confirmed no threat keeps
    // the earlier threat on record.
    expect(earlierThreat({ hunt_outcome: 'threats_confirmed', hunt_threat_count: 1 })).toBe(false);
    expect(earlierThreat({ hunt_outcome: 'no_threat_confirmed', hunt_threat_count: 1 })).toBe(true);
    // The closure words name the lead hunt, in the words of the one
    // outcome map of a lead (F12).
    expect(HUNT_CLOSED_LABEL).toBe('Closed. The lead hunt found no threat.');
  });

  // F12, shot i05: the pill read "Closed. No threat confirmed." above an
  // investigation with a true positive on the card. The pill names whose
  // conclusion it is.
  it('names the lead hunt in the pill of a close on the verdicts', () => {
    expect(closedOnVerdictsLabel('No threat confirmed')).toBe('Closed. The lead hunt found no threat.');
    // Negative controls: a count sentence keeps its counts, and no label
    // states the rule.
    expect(closedOnVerdictsLabel('1 confirmed · 0 need more info · of 1 threat finding')).toBe(
      'Closed. 1 confirmed · 0 need more info · of 1 threat finding.',
    );
    expect(closedOnVerdictsLabel(null)).toMatch(/^Closed\. /);
  });

  it('derives the state from the record', () => {
    expect(leadState(LEAD)).toBe('new');
    expect(leadState(RUNNING)).toBe('in_progress');
    expect(leadState(HUNTED)).toBe('hunted');
    expect(leadState(DISMISSED)).toBe('dismissed');
    expect(leadState(PROMOTED)).toBe('promoted');
  });

  it('reads a lead nobody has acted on as New, and offers two actions', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('New');
    expect(pill.getAttribute('title')).toBe(PILL_NEW);
    for (const action of [LEAD_ACTION.hunt, LEAD_ACTION.dismiss]) {
      expect(within(row).getByRole('button', { name: onRow(action) })).toBeTruthy();
    }
    expect(LEAD_ACTION.hunt).toBe('Hunt this lead');
  });

  it('starts the hunt from the New pill', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.hunt) }));
    await waitFor(() => expect(huntLead).toHaveBeenCalledWith(7));
  });

  it('states a refusal of the demo as a status, and another refusal as an alert', async () => {
    const note = 'The demo is read-only. It replays stored investigations. This action is off.';
    vi.mocked(huntLead).mockRejectedValueOnce(new ApiError(note, 403, 'demo_mode'));
    mount();
    const row = await screen.findByTestId('lead-7');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.hunt) }));
    expect((await within(row).findByTestId('demo-refusal')).textContent).toBe(note);
    expect(within(row).queryByRole('alert')).toBeNull();
    // NEGATIVE CONTROL: a refusal of a live deployment stays an alert.
    vi.mocked(huntLead).mockRejectedValueOnce(new ApiError('The lead changed.', 409, 'conflict'));
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.hunt) }));
    expect((await within(row).findByRole('alert')).textContent).toBe('The lead changed.');
    expect(within(row).queryByTestId('demo-refusal')).toBeNull();
  });

  // The hunt investigates what it finds and brings back the verdicts, so a
  // lead offers no investigation of its own (owner, 2026-10-07). The row
  // offered "Promote" beside "Hunt", and the owner could not tell them apart.
  it('offers no investigation of its own, before or after the hunt', async () => {
    vi.mocked(getLeads).mockResolvedValue([LEAD, HUNTED]);
    mount();
    for (const id of ['lead-7', 'lead-14']) {
      const row = await screen.findByTestId(id);
      expect(
        within(row).queryByRole('button', { name: /Open an investigation|Promote/ }),
      ).toBeNull();
    }
    expect(promoteLead).not.toHaveBeenCalled();
  });

  it('reads a running hunt as In progress and offers only the hunt', async () => {
    vi.mocked(getLeads).mockResolvedValue([RUNNING]);
    mount();
    const row = await screen.findByTestId('lead-8');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('In progress');
    expect(pill.getAttribute('title')).toBe(PILL_IN_PROGRESS);
    expect(within(row).getByRole('link', { name: onRow(LEAD_ACTION.viewHunt) }).getAttribute('href')).toBe('/hunts/H-LEAD-1');
    expect(within(row).queryByRole('button', { name: anyRow(LEAD_ACTION.hunt) })).toBeNull();
    expect(within(row).queryByRole('button', { name: anyRow(LEAD_ACTION.dismiss) })).toBeNull();
  });

  it('reads a finished hunt as Hunted, names the outcome and offers three actions', async () => {
    vi.mocked(getLeads).mockResolvedValue([HUNTED]);
    mount();
    const row = await screen.findByTestId('lead-14');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('Hunted · No threat observed');
    expect(pill.getAttribute('title')).toBe(PILL_HUNTED);
    expect(within(row).getByRole('link', { name: onRow(LEAD_ACTION.readHunt) }).getAttribute('href')).toBe('/hunts/H-LEAD-4');
    for (const action of [LEAD_ACTION.dismiss, LEAD_ACTION.huntAgain]) {
      expect(within(row).getByRole('button', { name: onRow(action) })).toBeTruthy();
    }
  });

  it('confirms a second hunt on a lead that already has one', async () => {
    vi.mocked(getLeads).mockResolvedValue([HUNTED]);
    mount();
    const row = await screen.findByTestId('lead-14');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.huntAgain) }));
    // R3-I5: the confirm links the hunt on record and names the close.
    expect(within(row).getByTestId('lead-hunt-again-confirm-14').textContent).toBe(
      'This lead has a hunt. Read that hunt first. soc-ai closes the lead when the new hunt ' +
        'finds no threat, or when every threat finding of the hunt that names a machine, an address, a user or a domain has a verdict.',
    );
    expect(huntLead).not.toHaveBeenCalled();
    fireEvent.click(within(row).getByRole('button', { name: onRow('Start another hunt') }));
    await waitFor(() => expect(huntLead).toHaveBeenCalledWith(14));
  });

  // Walk of the range 2026-11-23, F3: soc-ai closes no lead that an analyst
  // reopened. The confirm states the wait on the analyst.
  it('states the wait in the Hunt again confirm of a lead that an analyst reopened', async () => {
    vi.mocked(getLeads).mockResolvedValue([{ ...HUNTED, analyst_decides: true }]);
    mount();
    const row = await screen.findByTestId('lead-14');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.huntAgain) }));
    const confirm = within(row).getByTestId('lead-hunt-again-confirm-14');
    expect(confirm.textContent).toBe(
      'This lead has a hunt. Read that hunt first. After the new hunt, the lead waits on your ' +
        'decision. soc-ai does not close a lead that an analyst reopened.',
    );
    expect(confirm.textContent).not.toContain('soc-ai closes the lead');
  });

  // V1-H4: Escape closed the Dismiss form and left the Hunt again confirm open.
  it('closes the Hunt again confirm on Escape', async () => {
    vi.mocked(getLeads).mockResolvedValue([HUNTED]);
    mount();
    const row = await screen.findByTestId('lead-14');
    const again = within(row).getByRole('button', { name: onRow(LEAD_ACTION.huntAgain) });
    fireEvent.click(again);
    // The keyboard lands in the confirm, on the control that starts nothing.
    expect(document.activeElement).toBe(within(row).getByRole('button', { name: onRow('Cancel') }));
    fireEvent.keyDown(document.activeElement as Element, { key: 'Escape' });
    expect(within(row).queryByTestId('lead-hunt-again-confirm-14')).toBeNull();
    // The confirm opened in place of the buttons, so the focus goes to the
    // Hunt again button that is back on the row.
    expect(document.activeElement).toBe(within(row).getByRole('button', { name: onRow(LEAD_ACTION.huntAgain) }));
    expect(huntLead).not.toHaveBeenCalled();
  });

  // C9: the form chose "A benign repeat" after a clean hunt, and one click
  // then dismissed a lead with a reason the analyst had not read.
  it('opens the dismissal with no reason chosen after a hunt found no threat', async () => {
    vi.mocked(getLeads).mockResolvedValue([HUNTED]);
    mount();
    const row = await screen.findByTestId('lead-14');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    const select = within(row).getByLabelText('Reason') as HTMLSelectElement;
    expect(select.value).toBe('');
    expect(
      (within(row).getByRole('button', { name: onRow('Confirm dismiss') }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it('offers the four reasons an analyst uses besides the baseline ones', async () => {
    vi.mocked(getLeads).mockResolvedValue([HUNTED]);
    mount();
    const row = await screen.findByTestId('lead-14');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    const select = within(row).getByLabelText('Reason') as HTMLSelectElement;
    const words = Array.from(select.options).map((o) => o.textContent);
    for (const word of [
      'Authorized test or scan',
      'Duplicate of another lead or investigation',
      'The analytic logic is wrong',
      'Lab or test host',
    ]) {
      expect(words).toContain(word);
    }
    // Other stays last.
    expect(words[words.length - 1]).toBe('Other');
  });

  it('leaves the reason unchosen when the hunt found threats', async () => {
    vi.mocked(getLeads).mockResolvedValue([{ ...HUNTED, hunt_outcome_label: 'Threat findings' }]);
    mount();
    const row = await screen.findByTestId('lead-14');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    expect((within(row).getByLabelText('Reason') as HTMLSelectElement).value).toBe('');
  });

  it('reads a dismissed lead as Dismissed, names the reason and offers Reopen', async () => {
    vi.mocked(getLeads).mockResolvedValue([DISMISSED]);
    mount();
    const row = await screen.findByTestId('lead-9');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('Dismissed');
    expect(pill.getAttribute('title')).toBe(PILL_DISMISSED);
    expect(within(row).getByText(/reason: Expected for this role/)).toBeTruthy();
    expect(within(row).queryByRole('button', { name: anyRow(LEAD_ACTION.dismiss) })).toBeNull();
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) }));
    await waitFor(() => expect(reopenLead).toHaveBeenCalledWith(9));
  });

  // The hit filter chips beside them carried a sentence each and the four lead
  // tabs carried none. A tab is a filter, and a filter with no sentence is one
  // an analyst guesses at.
  it('carries one sentence per tab', async () => {
    mount();
    await screen.findByTestId('leads-strip');
    expect(screen.getByRole('button', { name: 'Needs decision' }).getAttribute('title')).toBe(
      TAB_NEEDS_DECISION,
    );
    expect(screen.getByRole('button', { name: 'In progress' }).getAttribute('title')).toBe(
      TAB_IN_PROGRESS,
    );
    expect(screen.getByRole('button', { name: 'Closed' }).getAttribute('title')).toBe(TAB_CLOSED);
    expect(screen.getByRole('button', { name: 'All' }).getAttribute('title')).toBe(TAB_ALL);
  });

  it('reads a promoted lead as Promoted and links the investigation it became', async () => {
    vi.mocked(getLeads).mockResolvedValue([PROMOTED]);
    mount();
    const row = await screen.findByTestId('lead-11');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('Promoted');
    expect(pill.getAttribute('title')).toBe(PILL_PROMOTED);
    expect(within(row).getByRole('link', { name: onRow(LEAD_ACTION.viewInvestigation) }).getAttribute('href')).toBe(
      '/investigation/INV-7',
    );
    expect(within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) })).toBeTruthy();
  });

  // A lead kept the id of an investigation the store no longer holds. The link
  // promised a page and landed on "No such investigation". A link goes to a
  // page, so where there is no page there is no link.
  it('says the investigation is gone instead of promising a page that answers 404', async () => {
    vi.mocked(getLeads).mockResolvedValue([{ ...PROMOTED, investigation_exists: false }]);
    mount();
    const row = await screen.findByTestId('lead-11');
    expect(within(row).getByText('The investigation no longer exists')).toBeTruthy();
    expect(within(row).queryByText(LEAD_ACTION.viewInvestigation)).toBeNull();
    expect(within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) })).toBeTruthy();
  });

  it('keeps the link when the server says nothing about the investigation', async () => {
    vi.mocked(getLeads).mockResolvedValue([PROMOTED]);
    mount();
    const row = await screen.findByTestId('lead-11');
    expect(within(row).getByText(LEAD_ACTION.viewInvestigation)).toBeTruthy();
    expect(within(row).queryByText('The investigation no longer exists')).toBeNull();
  });

  it('reads the one Reopen sentence the lead page reads', async () => {
    vi.mocked(getLeads).mockResolvedValue([DISMISSED]);
    mount();
    const row = await screen.findByTestId('lead-9');
    expect(
      within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) }).getAttribute('title'),
    ).toBe(ACTION_REOPEN);
  });

  // The weight is scoring, and it gives the analyst nothing to decide on.
  // The row states no weight. The lead page states it behind Scoring
  // (review 2026-12-05, hunt-8).
  it('states no weight on an open or a closed lead', async () => {
    vi.mocked(getLeads).mockResolvedValue([LEAD, PROMOTED]);
    mount();
    for (const id of [7, 11]) {
      const row = await screen.findByTestId(`lead-${id}`);
      expect(within(row).queryByText(/weight at formation/)).toBeNull();
      expect(within(row).queryByText(/weight now/)).toBeNull();
    }
    expect(WEIGHT_AT_FORMATION).toBeTruthy();
  });
});

// One word for one thing: the shadow chip said one thing on the strip and
// another on the lead page.
describe('LeadsStrip shadow wording', () => {
  it('says on the shadow chip that no hunt starts from the lead', async () => {
    mount();
    const row = await screen.findByTestId('lead-7');
    expect(within(row).getByText('shadow').getAttribute('title')).toBe(
      'Recorded in shadow. No hunt starts from this lead by itself.',
    );
  });
});

// A user account is not a host. The strip linked every entity to the host
// dossier, which is keyed on an address and 404s a name.
describe('LeadsStrip user entities', () => {
  // The headline names the entity, and it links the lead page. The lead page
  // links each entity to its own page, a user to the entity page and an
  // address to the host page.
  it('names a user entity in the headline, and links the lead page', async () => {
    vi.mocked(getLeads).mockResolvedValue([{ ...LEAD, id: 21, entities: [['user', 'svc_sql']] }]);
    mount();
    const row = await screen.findByTestId('lead-21');
    expect(within(row).getByRole('link', { name: 'svc_sql Lead 21' }).getAttribute('href')).toBe('/leads/21');
    expect(within(row).queryByRole('link', { name: 'svc_sql' })).toBeNull();
  });

  it('names the thing it is mounted on in the heading, and keeps its own tab', async () => {
    render(
      <MemoryRouter initialEntries={['/entity/svc_sql?leads=closed']}>
        <LeadsStrip entityKey="svc_sql" noun="entity" status="all" />
      </MemoryRouter>,
    );
    // The address of a host page describes the host, so the strip there does
    // not read the leads parameter of another screen.
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('all', { entity: 'svc_sql' }));
  });
});

// The page holds the fold, because a Needs-you link opens this block before it
// scrolls there. The strip draws the chevron only when the page offers it.
describe('the fold', () => {
  const mountFolded = (collapsed: boolean) =>
    render(
      <MemoryRouter initialEntries={['/hunts']}>
        <LeadsStrip paramBound collapsed={collapsed} onToggleCollapsed={() => {}} />
      </MemoryRouter>,
    );

  it('keeps the heading, the count and the definition while it is folded', async () => {
    mountFolded(true);
    // The heading renders while the leads load. The count comes with them.
    await waitFor(() => expect(screen.getByTestId('leads-heading').textContent).toContain('1 needs a decision'));
    expect(screen.getByTestId('define-lead')).toBeTruthy();
    expect(screen.queryByTestId('lead-7')).toBeNull();
    // The tabs filter a list nobody can see.
    expect(screen.queryByRole('button', { name: 'Needs decision' })).toBeNull();
    // N8: the definition and the legend sit in one closed disclosure, which
    // stays while the section is folded.
    const how = screen.getByTestId('how-leads-work');
    expect(how.hasAttribute('open')).toBe(false);
    expect(how).toContainElement(screen.getByTestId('define-lead'));
    expect(how).toContainElement(screen.getByTestId('leads-legend'));
  });

  it('draws the rows and the tabs again when it is open', async () => {
    mountFolded(false);
    expect(await screen.findByTestId('lead-7')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Needs decision' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Collapse Leads' })).toBeTruthy();
  });

  it('carries no chevron on a host page, which offers no fold', async () => {
    mount();
    await screen.findByTestId('lead-7');
    expect(screen.queryByRole('button', { name: /^Collapse /})).toBeNull();
  });
});

describe('a lead the hunt closed', () => {
  const CLOSED_BY_HUNT: Lead = {
    ...LEAD,
    id: 21,
    status: 'dismissed',
    hunt_id: 'H-LEAD-21',
    hunt_status: 'complete',
    hunt_outcome_label: 'No threat observed',
    dismissed_reason: 'hunt_clean',
    dismissed_at: iso(2 * HOUR),
  };

  it('reads Closed with the sentence, names soc-ai, and offers Reopen only', async () => {
    vi.mocked(getLeads).mockResolvedValue([CLOSED_BY_HUNT]);
    mount();
    const row = await screen.findByTestId('lead-21');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('Closed. The lead hunt found no threat.');
    expect(pill.getAttribute('title')).toBe(PILL_CLOSED_BY_HUNT);
    expect(pill.getAttribute('data-lead-state')).toBe('dismissed');
    // The compact pill is one neutral word, and the row states the outcome of
    // the close (review 2026-12-06, N3).
    expect(pill.textContent).toBe('Closed');
    expect(pill).toHaveAttribute('data-tone', 'neutral');
    expect(within(row).getByTestId('lead-closed-by-21').textContent).toBe('closed by soc-ai: no threat');
    expect(within(row).queryByText(/reason:/)).toBeNull();
    expect(within(row).queryByText(/hunt_clean/)).toBeNull();
    expect(within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) })).toBeTruthy();
    expect(within(row).queryByRole('button', { name: anyRow(LEAD_ACTION.dismiss) })).toBeNull();
    expect(within(row).queryByRole('button', { name: anyRow(LEAD_ACTION.huntAgain) })).toBeNull();
  });

  // An earlier build closed a lead on a hunt that now reads "No answer"
  // (owner decision 2026-11-23). The lead stays closed, and the pill names
  // the result of its hunt.
  it('reads Closed with the no-answer sentence', async () => {
    vi.mocked(getLeads).mockResolvedValue([
      { ...CLOSED_BY_HUNT, hunt_outcome: 'no_answer', hunt_outcome_label: 'No answer' },
      // Negative control: a clean hunt keeps the clean close.
      { ...CLOSED_BY_HUNT, id: 22, hunt_outcome: 'clean', hunt_outcome_label: 'No threat found' },
    ]);
    mount();
    const row = await screen.findByTestId('lead-21');
    const pill = within(row).getByTestId('lead-status');
    expect(HUNT_CLOSED_NO_ANSWER_LABEL).toBe('Closed. The lead hunt gave no answer.');
    expect(pill.getAttribute('data-label')).toBe(HUNT_CLOSED_NO_ANSWER_LABEL);
    expect(pill.getAttribute('title')).toBe(PILL_CLOSED_BY_HUNT_NO_ANSWER);
    expect(within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) })).toBeTruthy();
    const clean = within(screen.getByTestId('lead-22')).getByTestId('lead-status');
    expect(clean.getAttribute('data-label')).toBe(HUNT_CLOSED_LABEL);
    expect(clean.getAttribute('title')).toBe(PILL_CLOSED_BY_HUNT);
  });

  it('a waiting lead whose hunt gave no answer', async () => {
    vi.mocked(getLeads).mockResolvedValue([
      {
        ...LEAD,
        id: 23,
        status: 'hunting',
        hunt_id: 'H-LEAD-23',
        hunt_status: 'complete',
        hunt_outcome: 'no_answer',
        hunt_outcome_label: 'No answer',
        hunt_answer: 'I cannot determine whether 10.20.30.5 is malicious',
      },
    ]);
    mount();
    const row = await screen.findByTestId('lead-23');
    const pill = within(row).getByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('Hunted · No answer');
    expect(pill).toHaveAttribute('data-tone', 'waits');
    // The row sentence is the answer of the hunt. The pill states the result.
    expect(within(row).getByTestId('lead-hunt-result-23').textContent).toBe(
      'I cannot determine whether 10.20.30.5 is malicious.',
    );
    expect(pill.textContent).toBe('No answer');
  });

  it('keeps the analyst reasons the server accepts and never offers the closure as one', () => {
    expect(DISMISS_REASONS).toEqual([
      'expected_for_role',
      'known_change',
      'benign_repeat',
      'bad_baseline',
      'authorized_test',
      'duplicate',
      'bad_analytic_logic',
      'lab_host',
      'other',
    ]);
    expect(HUNT_CLEAN_REASON in REASON_LABEL).toBe(false);
  });

  it('reads every terminal hunt status as Hunted', () => {
    expect(leadState({ status: 'hunting', hunt_status: 'cancelled' })).toBe('hunted');
    expect(leadState({ status: 'hunting', hunt_status: 'interrupted' })).toBe('hunted');
    expect(leadState({ status: 'open', hunt_status: 'error', hunt_id: 'H-1' })).toBe('hunted');
  });
});

// R3-D5: a lead soc-ai closed on its hunt's verdicts read "Promoted", the
// word of an analyst's act, and the row named no closer.
describe('a lead soc-ai closed on the verdicts of its hunt', () => {
  const closed: Lead = {
    ...LEAD,
    status: 'promoted',
    shadow: false,
    hunt_id: 'H-5',
    hunt_status: 'complete',
    hunt_outcome: 'threats',
    hunt_outcome_label: '2 confirmed · 0 need more info · of 2 threat findings',
    investigation_id: 'INV-1',
    closed_by_hunt_verdicts: true,
  } as Lead;

  it('names the reason on the pill and soc-ai on the row', async () => {
    vi.mocked(getLeads).mockResolvedValue([closed]);
    mount();
    const pill = await screen.findByTestId('lead-status');
    expect(pill.getAttribute('data-label')).toBe('Closed. 2 confirmed · 0 need more info · of 2 threat findings.');
    expect(pill.getAttribute('title')).toBe(PILL_CLOSED_ON_VERDICTS);
    // One word, one tone: a red "Closed" beside a grey and a green one read
    // as three states (review 2026-12-06, N3). The row states the outcome.
    expect(pill.textContent).toBe('Closed');
    expect(pill).toHaveAttribute('data-tone', 'neutral');
    expect(screen.getByTestId(`lead-closed-by-${closed.id}`).textContent).toBe('closed by soc-ai: threat found');
  });

  // Control: an analyst's promotion keeps its word.
  it('keeps Promoted on a lead an analyst closed', async () => {
    vi.mocked(getLeads).mockResolvedValue([{ ...closed, closed_by_hunt_verdicts: false }]);
    mount();
    expect((await screen.findByTestId('lead-status')).textContent).toBe('Promoted');
    expect(screen.queryByText(/closed by soc-ai/)).toBeNull();
  });
});

// R3-D14 and R3-I4: the Dismiss form did not close on Escape, and its confirm
// row did not say that the lead's hunt found a threat.
describe('the Dismiss form of a lead row', () => {
  const hunted: Lead = {
    ...LEAD,
    shadow: false,
    status: 'hunting',
    hunt_id: 'H-9',
    hunt_status: 'complete',
    hunt_outcome: 'threats',
    hunt_outcome_label: 'Threat found',
    hunt_threat_count: 1,
  } as Lead;

  it('closes on Escape', async () => {
    vi.mocked(getLeads).mockResolvedValue([hunted]);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    const select = await screen.findByLabelText('Reason');
    expect(document.activeElement).toBe(select);
    fireEvent.keyDown(select, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByLabelText('Reason')).toBeNull());
    expect(screen.getByRole('button', { name: onRow(LEAD_ACTION.dismiss) })).toHaveFocus();
  });

  it('names the threat the hunt found before the analyst dismisses', async () => {
    vi.mocked(getLeads).mockResolvedValue([hunted]);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    const warning = await screen.findByTestId('dismiss-threat-warning');
    expect(warning.textContent).toBe(
      'The hunt of this lead found a threat. Dismiss closes the lead. The threat finding stays ' +
        'open on the hunt. Open the hunt',
    );
    expect(within(warning).getByRole('link', { name: 'Open the hunt' }).getAttribute('href')).toBe(
      '/hunts/H-9',
    );
  });

  // Control: a clean hunt carries no warning.
  it('carries no warning after a clean hunt', async () => {
    vi.mocked(getLeads).mockResolvedValue([
      { ...hunted, hunt_outcome: 'clean', hunt_outcome_label: 'No threat found', hunt_threat_count: 0 },
    ]);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    await screen.findByLabelText('Reason');
    expect(screen.queryByTestId('dismiss-threat-warning')).toBeNull();
  });
});
