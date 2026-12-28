// A promoted hunt finding (kind='hunt') has no Security Onion alert behind
// it — the anchor is telemetry, not a detector doc, and the backend refuses
// every SO write for it (Task 6). These tests pin the honest-UI half: every
// affordance that would end in a refused write is hidden or disabled, and
// the finding's provenance (which hunt, which objective) is always visible.
//
// The fixtures below carry no promotedFinding: the run names no finding of a
// hunt the store still holds, so the page has no finding to re-run and points
// at the hunt. A finding run with its finding has Re-run (the promote route
// with rerun true). Investigation.findingRerun.test.tsx pins that half.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
}));

import { Investigation } from './Investigation';

const ackAction: RecommendedAction = {
  id: 'act-1',
  title: 'Acknowledge the alert',
  tag: 'ack',
  rationale: 'The evidence supports a clean close-out.',
};

const baseInv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Beaconing to rare external IP',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.8,
    rationale: 'promoted finding',
    summary: [{ t: 'text', v: 'evidence' }],
    status: 'complete',
    elapsedLabel: '4m 5s',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

describe('hunt-kind settled bar', () => {
  it('suppresses the settled bar for a promoted finding', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ kind: 'hunt', huntId: '01HUNT0000000000000000000000' })} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.queryByText('No automatic action')).toBeNull();
  });

  it('keeps the settled bar for a suricata-kind run', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ kind: 'suricata' })} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.getByText('No automatic action')).toBeTruthy();
  });
});

describe('hunt-kind provenance strip', () => {
  it('renders the objective and links to the hunt', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'hunt',
            huntId: '01HUNTABC000000000000000000',
            huntObjective: 'Sweep for beaconing to rare external IPs',
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByText('Promoted from hunt')).toBeTruthy();
    const link = screen.getByRole('link', { name: 'Sweep for beaconing to rare external IPs' });
    expect(link).toHaveAttribute('href', '/hunts/01HUNTABC000000000000000000');
  });

  it('falls back to the hunt id as the link text when the hunt was deleted (huntObjective null)', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ kind: 'hunt', huntId: '01HUNTDELETED0000000000000', huntObjective: null })}
          layout="page"
        />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: '01HUNTDELETED0000000000000' });
    expect(link).toHaveAttribute('href', '/hunts/01HUNTDELETED0000000000000');
  });

  it('does not render the strip for a non-hunt investigation', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ kind: 'suricata' })} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.queryByText('Promoted from hunt')).toBeNull();
  });
});

describe('hunt-kind toolbar gates', () => {
  it('hides Investigate again and the start with the read tools for a finding run with no finding to re-run', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ kind: 'hunt', huntId: '01HUNT0000000000000000000000', meta: { model: 'x', ranBy: 'a', ranAt: 't', toolCalls: 0, pivots: 0 } })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: /^Investigate again$/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Investigate again with the read tools/ })).toBeNull();
  });

  it('keeps Investigate again for a suricata-kind run', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ kind: 'suricata' })} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.getByRole('button', { name: /^Investigate again$/ })).toBeTruthy();
  });

  it('hides Request more info for a promoted finding, even when the fixture otherwise qualifies', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'hunt',
            huntId: '01HUNT0000000000000000000000',
            verdict: 'needs_more_info',
            openQuestions: ['Is this host normally this chatty at night?'],
            fallback: null,
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: /Investigate again with these questions/i })).toBeNull();
    // The rest of the open-questions block still renders — only the re-run
    // affordance is gated.
    expect(screen.getByText(/Is this host normally this chatty at night\?/i)).toBeTruthy();
  });

  it('shows Request more info for a suricata-kind run with open questions', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            verdict: 'needs_more_info',
            openQuestions: ['Is this host normally this chatty at night?'],
            fallback: null,
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByRole('button', { name: /Investigate again with these questions/i })).toBeTruthy();
  });
});

describe('hunt-kind error-state re-run', () => {
  // An errored/interrupted/cancelled run is exactly when an analyst reaches
  // for Re-run. POST /hunt refuses it (409 hunt_kind_no_rerun) once
  // promotion owns the anchor, and a run with no finding on record cannot
  // use the promote route. failedEl points to the hunt instead of offering
  // a dead-end button.
  it('replaces Investigate again with a re-promote pointer to the hunt on a failed run', () => {
    const { container } = render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'hunt',
            huntId: '01HUNTERR00000000000000000',
            huntObjective: 'Sweep for beaconing to rare external IPs',
            status: 'error',
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: /^Investigate again$/ })).toBeNull();
    expect(container.textContent).toContain('Open an investigation on this finding again from its hunt.');
    // The prose right above that pointer must not ALSO instruct "re-run it" —
    // two different meanings ("click a button" vs "go re-promote from the
    // hunt") stacked at the same spot is the bug under test here.
    expect(container.textContent).toContain(
      'soc-ai recorded no cause. Open an investigation on it again from its hunt.',
    );
    expect(container.textContent).not.toMatch(/Investigate again to get a (new )?verdict\./);
    const link = screen.getByRole('link', { name: 'Sweep for beaconing to rare external IPs' });
    expect(link).toHaveAttribute('href', '/hunts/01HUNTERR00000000000000000');
  });

  it('keeps the Investigate again button on a failed suricata-kind run', () => {
    const { container } = render(
      <MemoryRouter>
        <Investigation inv={baseInv({ kind: 'suricata', status: 'error' })} layout="page" />
      </MemoryRouter>,
    );
    // Two: the toolbar's own Re-run plus failedEl's — both are ordinary for
    // a suricata-kind run; only the count (not zero) is under test here.
    expect(screen.getAllByRole('button', { name: /^Investigate again$/ }).length).toBeGreaterThan(0);
    expect(container.textContent).not.toContain('Open an investigation on this finding again');
    // The suricata copy names the missing cause and keeps the advice. The
    // report of this investigation holds a verdict, so the advice names a new one.
    expect(container.textContent).toContain(
      'soc-ai recorded no cause. Investigate again to get a new verdict.',
    );
  });
});

describe('hunt-kind pipeline-fallback re-run', () => {
  // Task 9's fallback panel offers the same startHunt('reRun') path as
  // failedEl — must gate identically, and must NOT gate the Dismiss button
  // beside it (dismissing a pipeline error is a soc-ai-only write, not SO).
  it('replaces Investigate again with a re-promote pointer in the fallback panel, keeps Dismiss', () => {
    const { container } = render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'hunt',
            huntId: '01HUNTFB000000000000000000',
            status: 'complete',
            fallback: { provenance: 'pipeline_fallback' },
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: /^Investigate again$/ })).toBeNull();
    expect(container.textContent).toContain('Open an investigation on this finding again from its hunt.');
    // Same copy-tension fix as failedEl: the sentence above the pointer must
    // agree with it instead of also saying "re-run it".
    expect(container.textContent).toContain(
      'soc-ai recorded the verdict Needs more info as a placeholder. Open an investigation on it again from its hunt.',
    );
    expect(container.textContent).not.toContain('placeholder. Investigate again to get a verdict.');
    // Two identical links here by design: the fallback panel's own pointer AND
    // the always-present provenance strip both target the same hunt — assert
    // on the href existing rather than a single unique match.
    expect(container.querySelectorAll('a[href="/hunts/01HUNTFB000000000000000000"]').length).toBeGreaterThan(
      0,
    );
    expect(screen.getByRole('button', { name: /Dismiss/i })).toBeTruthy();
  });

  it('keeps the Investigate again button in the fallback panel for a suricata-kind run', () => {
    const { container } = render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'suricata',
            status: 'complete',
            fallback: { provenance: 'pipeline_fallback' },
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    // Two: the toolbar's own Re-run plus the fallback panel's — both are
    // ordinary for a suricata-kind run; only the count (not zero) is under
    // test here.
    expect(screen.getAllByRole('button', { name: /^Investigate again$/ }).length).toBeGreaterThan(0);
    // Suricata prose is byte-identical to before this polish pass.
    expect(container.textContent).toContain(
      'soc-ai recorded the verdict Needs more info as a placeholder. Investigate again to get a verdict.',
    );
  });
});

describe('hunt-kind inconclusive/needs_more_info wayfinding', () => {
  // F13 (1.3 dogfood): a complete hunt-kind run that lands inconclusive (or
  // needs_more_info) with no finding to re-run has every re-run affordance
  // hidden, yet the inconclusive copy said "dig deeper with a focused
  // re-investigation". That names a path that does not exist on this
  // screen. The hunt-kind copy now says what refines the finding.
  it('replaces the focused-re-investigation copy with re-promote wayfinding on an inconclusive promoted finding', () => {
    const { container } = render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'hunt',
            huntId: '01HUNTINC00000000000000000',
            huntObjective: 'Sweep for beaconing to rare external IPs',
            verdict: 'inconclusive',
            fallback: null,
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(container.textContent).toContain(
      'Open an investigation on this finding again from its hunt to refine it. You can also ask a follow-up in Ask soc-ai. This page cannot start a new investigation of the finding.',
    );
    expect(container.textContent).not.toContain('Start a new investigation');
    // No re-run affordance anywhere on this shape — the copy and the buttons
    // must agree.
    expect(screen.queryByRole('button', { name: /^Investigate again$/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Investigate again with these questions/i })).toBeNull();
  });

  it('keeps the focused-re-investigation copy for a suricata-kind inconclusive run', () => {
    const { container } = render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ kind: 'suricata', verdict: 'inconclusive', fallback: null })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(container.textContent).toContain('The model could not reach a verdict.');
    expect(container.textContent).toContain(
      'Start a new investigation. You can also resolve the verdict in chat.',
    );
    expect(container.textContent).not.toContain('This page cannot start a new investigation of the finding');
  });

  it('adds the wayfinding line beside the open questions on a hunt-kind needs_more_info run', () => {
    const { container } = render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'hunt',
            huntId: '01HUNTNMI00000000000000000',
            verdict: 'needs_more_info',
            openQuestions: ['Is this host normally this chatty at night?'],
            fallback: null,
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByText(/Is this host normally this chatty at night\?/i)).toBeTruthy();
    expect(container.textContent).toContain(
      'Open an investigation on this finding again from its hunt to refine it. You can also ask a follow-up in Ask soc-ai. This page cannot start a new investigation of the finding.',
    );
    expect(screen.queryByRole('button', { name: /Investigate again with these questions/i })).toBeNull();
  });
});

// The server states why a write is off, from the one action rule
// (V3-N2). The card shows that reason. The fixture carries it as the
// server sends it.
const promotedAck: RecommendedAction = {
  ...ackAction,
  blockedReason: 'A promoted finding has no Security Onion alert to act on.',
};

describe('hunt-kind recommended actions', () => {
  it('offers no write button, states the reason, and leaves Dismiss clickable (no SO write)', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ kind: 'hunt', huntId: '01HUNT0000000000000000000000', actions: [promotedAck] })}
          layout="page"
        />
      </MemoryRouter>,
    );
    // A blocked write is no button. The reason line states it (shell-f1).
    // The blocked card folds under one toggle (triage-x7).
    fireEvent.click(within(screen.getByTestId('locked-actions-fold')).getByRole('button'));
    expect(screen.queryByRole('button', { name: /^Acknowledge$/i })).toBeNull();
    expect(screen.getByTestId('action-blocked').textContent).toBe(
      'A promoted finding has no Security Onion alert to act on.',
    );
    const reject = screen.getByRole('button', { name: /Reject|Dismiss/i });
    expect(reject).not.toBeDisabled();
  });

  it('leaves action buttons enabled for a suricata-kind run', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ kind: 'suricata', actions: [ackAction] })} layout="page" />
      </MemoryRouter>,
    );
    const approve = screen.getByRole('button', { name: 'Acknowledge this alert' });
    expect(approve).not.toBeDisabled();
  });

  // Review 2026-11-13, D2. A true positive finding had one action, and it was
  // off. The escalate of a finding opens a case from the finding, so the
  // server sends no reason and the card offers the write for the finding.
  it('offers the escalate of a finding, and names the finding', () => {
    const escalate: RecommendedAction = {
      id: 'act-2',
      title: 'Escalate to case',
      tag: 'escalate',
      rationale: 'The confirmed responses show a working exploit chain.',
    };
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            kind: 'hunt',
            promotedKind: 'finding',
            huntId: '01HUNT0000000000000000000000',
            actions: [escalate, promotedAck],
            writeBlockedReason: 'A promoted finding has no Security Onion alert to act on.',
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    const open = screen.getByRole('button', { name: /^Escalate to case$/i });
    expect(open).not.toBeDisabled();
    expect(screen.getByTestId('action-card-0').textContent).toContain(
      'Open one Security Onion case for this finding.',
    );
    // Negative control: the acknowledge beside it offers no write.
    expect(screen.queryByRole('button', { name: /^Acknowledge$/i })).toBeNull();
  });

  // The server says what a finding run is (promotedKind). The console read
  // the kind of the run on its own, and the two could disagree.
  it('obeys the server field, and not the kind of the run', () => {
    const escalate: RecommendedAction = {
      id: 'act-2',
      title: 'Escalate to case',
      tag: 'escalate',
      rationale: 'The beacon matches a known C2 address.',
    };
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ kind: 'hunt', promotedKind: null, actions: [escalate] })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('action-card-0').textContent).toContain(
      'Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The next step states the count.',
    );
  });

  it('names the alert on the escalate of an alert run', () => {
    const escalate: RecommendedAction = {
      id: 'act-2',
      title: 'Escalate to case',
      tag: 'escalate',
      rationale: 'The beacon matches a known C2 address.',
    };
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ kind: 'suricata', actions: [escalate] })} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('action-card-0').textContent).toContain(
      'Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The next step states the count.',
    );
  });

  it('offers no write that a press can start on a blocked card', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ kind: 'hunt', huntId: '01HUNT0000000000000000000000', actions: [promotedAck] })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: /^Acknowledge$/i })).toBeNull();
    // No "Writing to Security Onion" transition.
    expect(screen.queryByText(/Writing to Security Onion/i)).toBeNull();
  });
});
