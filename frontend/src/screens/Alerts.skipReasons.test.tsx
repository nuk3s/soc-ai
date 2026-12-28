// The auto-triage completion toast spells out WHY work was skipped, from the
// backend's per-reason tally. Two things are pinned here:
//
//   1. "no_ip" is RETIRED. The planner used to DROP every alert with no
//      source/destination IP under that reason, which made the scheduled sweep
//      network-flow-only — endpoint/process-shaped detections (Sigma host rules
//      carry no source.*/destination.*) were seen and discarded on every sweep,
//      forever. autotriage.py::_cluster_events now degrades the cluster key
//      instead of dropping, so nothing can emit the code. The label describing
//      that behaviour must be gone with it.
//   2. Historical status rows can still hold a retired (or a not-yet-known)
//      code, so the fallback has to stay legible: humanized words, never a raw
//      snake_case token leaking the wire format into the toast.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';

const GROUP = vi.hoisted(() => ({
  id: 'g1',
  name: 'ET SCAN Test Detection',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'untriaged',
  conf: null,
  latest: '2m ago',
  inherited: false,
  events: [],
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [GROUP], truncated: false, other_docs: 0 }),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  startAutoTriage: vi.fn(),
  getAutoTriageStatus: vi.fn(),
}));

import { type AutoTriageStatus, startAutoTriage } from '../lib/api';
import { Alerts, bulkInvestigateSummary } from './Alerts';

/** A batch that has already wrapped up, so the click resolves straight to the
 *  completion toast without needing the 2 s status poll. */
const finished = (reasons: Record<string, number>): AutoTriageStatus => ({
  active: false,
  total: 2,
  hunted: 2,
  skipped: Object.values(reasons).reduce((a, b) => a + b, 0),
  failed: 0,
  finished_at: null,
  severities: ['critical', 'high'],
  note: null,
  current: null,
  tool_calls: 0,
  skipped_reasons: reasons,
});

/** Click the header's global sweep button and wait for its completion toast. */
async function sweep(): Promise<void> {
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findByText(GROUP.name);
  fireEvent.click(screen.getByRole('button', { name: /Bulk Investigate/ }));
  // The button opens the confirm of the scope. The confirm starts it.
  fireEvent.click(screen.getByRole('button', { name: 'Start the sweep' }));
}

describe('auto-triage skip-reason labels', () => {
  beforeEach(() => {
    vi.mocked(startAutoTriage).mockReset();
  });

  it('no longer claims a skip was for want of a source/dest IP', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(finished({ already_triaged: 2, no_ip: 1 }));
    await sweep();

    await screen.findByText('The sweep of the last 24 hours investigated 2 alerts and skipped 3. 2 are already triaged. 1 has the reason "no ip".');
    expect(screen.queryByText(/no source\/dest IP/)).toBeNull();
  });

  it('humanizes an unrecognized reason code instead of leaking the raw code', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(finished({ some_new_reason: 3 }));
    await sweep();

    await screen.findByText('The sweep of the last 24 hours investigated 2 alerts and skipped 3. 3 have the reason "some new reason".');
  });

  // "not_found" carried a hand-written label whose text the humanizing fallback
  // now reproduces exactly, so the entry was dropped as redundant. This pins the
  // rendering that made the removal free.
  it('reads "not found" for a code with no hand-written label', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(finished({ not_found: 3 }));
    await sweep();

    await screen.findByText('The sweep of the last 24 hours investigated 2 alerts and skipped 3. 3 have the reason "not found".');
  });

  it('names the retry reasons in the Bulk Investigate summary', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(finished({ retry_wait: 1 }));
    await sweep();

    await screen.findByText('The sweep of the last 24 hours investigated 2 alerts and skipped 1. 1 waits to retry.');
    expect(screen.queryByText(/retry wait/)).toBeNull();
  });

  it('reads the retry limit as a count of alerts at the limit', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(finished({ retry_limit: 2 }));
    await sweep();

    await screen.findByText('The sweep of the last 24 hours investigated 2 alerts and skipped 2. 2 are at the retry limit.');
    expect(screen.queryByText(/retry limit reached/)).toBeNull();
  });

  // Walk 2026-12-12, state D: the toast said "2 covered by a prior verdict"
  // and nothing of the 10 alerts that waited for automatic acknowledge.
  it('names the alerts that wait for automatic acknowledge', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue({
      ...finished({ inherited: 2 }),
      inherited_refused: { ack_paused: 10 },
      ack_paused_since: new Date(Date.now() - 600_000).toISOString(),
    });
    await sweep();

    await screen.findByText(
      'The sweep of the last 24 hours investigated 2 alerts and skipped 2. A prior verdict covers 2. 10 alerts wait for automatic acknowledge.',
    );
  });

  it('still spells out the reasons the planner does emit', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(
      finished({ already_triaged: 2, running: 1, inherited: 1 }),
    );
    await sweep();

    await screen.findByText(
      'The sweep of the last 24 hours investigated 2 alerts and skipped 4. 2 are already triaged. 1 is in progress. A prior verdict covers 1.',
    );
  });
});

// Review 2026-12-12, round 3: the toast read "Last 24 hours: 0 investigated ·
// 6 skipped (3 already triaged, 2 covered by a prior verdict, 1 waiting to
// retry) · 10 alerts wait for automatic acknowledge", with a parenthetical
// aside and no full stop. It now states each fact as a sentence.
describe('the summary of a Bulk Investigate batch', () => {
  const status = (o: Partial<AutoTriageStatus>): AutoTriageStatus => ({
    ...finished({}),
    total: 0,
    hunted: 0,
    skipped: 0,
    ...o,
  });

  it('states the counts, the skip reasons and the waiting alerts as sentences', () => {
    expect(
      bulkInvestigateSummary(
        status({
          skipped: 6,
          skipped_reasons: { already_triaged: 3, inherited: 2, retry_wait: 1 },
          inherited_refused: { ack_paused: 10 },
          ack_paused_since: new Date(Date.now() - 600_000).toISOString(),
        }),
        true,
      ),
    ).toBe(
      'The sweep of the last 24 hours investigated 0 alerts and skipped 6. 3 are already triaged. ' +
        'A prior verdict covers 2. 1 waits to retry. 10 alerts wait for automatic acknowledge.',
    );
  });

  it('states what the plan of the sweep left out (review 3, Q11)', () => {
    expect(
      bulkInvestigateSummary(status({ hunted: 20, events_not_read: 40, pairs_over_cap: 5 }), true),
    ).toBe(
      'The sweep of the last 24 hours investigated 20 alerts. ' +
        'This sweep left out 40 older alerts of these rules. A sweep reads the newest 20 alerts of each rule. ' +
        'The limit of one sweep left out 5 alerts, one for each rule and pair of machines. The next sweep can take them.',
    );
  });

  it('names soc-ai as the subject of a selection, and states a failure', () => {
    expect(
      bulkInvestigateSummary(
        status({ total: 3, hunted: 1, skipped: 1, failed: 2, skipped_reasons: { already_triaged: 1, retry_limit: 0 } }),
        false,
      ),
    ).toBe('soc-ai investigated 1 of 3 alerts and skipped 1. 1 is already triaged. The investigation of 2 alerts failed.');
  });

  it('holds no aside, no middle dot and ends with a full stop', () => {
    const text = bulkInvestigateSummary(
      status({ hunted: 3, skipped: 4, skipped_reasons: { running: 2, retry_limit: 1, not_found: 1 } }),
      true,
    );
    expect(text).not.toMatch(/[()·]/);
    expect(text.endsWith('.')).toBe(true);
    expect(text).toBe(
      'The sweep of the last 24 hours investigated 3 alerts and skipped 4. 2 are in progress. ' +
        '1 is at the retry limit. 1 has the reason "not found".',
    );
  });

  // Panel 1.6.2, M3: a covered alert is in the total and in no other count, and
  // a sweep that read a part of the grid read as a whole one.
  it('states the alerts of earlier verdicts and the failed queries of a sweep', () => {
    const s = status({
      total: 25,
      hunted: 20,
      prior_covered: 5,
      degraded: true,
      grid_errors: ['severity critical'],
    });
    expect(bulkInvestigateSummary(s, true)).toBe(
      'The sweep of the last 24 hours investigated 20 of 25 alerts. ' +
        'Earlier verdicts of their rule gave 5 alerts a verdict with no model. ' +
        'The sweep could not read the grid for 1 of its queries. More alerts can wait.',
    );
    // The mark stays from the last sweep, so it says nothing of a selection.
    expect(bulkInvestigateSummary(s, false)).not.toContain('could not read the grid');
  });

  it('NEGATIVE CONTROL: a batch with no skip states only what it investigated', () => {
    expect(bulkInvestigateSummary(status({ hunted: 5 }), true)).toBe(
      'The sweep of the last 24 hours investigated 5 alerts.',
    );
  });
});
