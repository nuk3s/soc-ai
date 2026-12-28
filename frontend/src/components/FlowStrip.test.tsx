// The flow strip: one line under the page header that names where the object
// sits in the flow (owner, 2026-10-07: "What is the user flow?").
//
// These tests pin the state of each step from the object's real data, the
// control the next step names, the links of the done steps, and the negative
// control: a failed run names Re-run and never reads its verdict as done.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import type { LeadDetail } from '../lib/api';
import {
  type FlowHunt,
  type FlowStep,
  findingInvestigation,
  huntFlow,
  investigationFlow,
  leadFlow,
} from '../lib/flowSteps';
import type { HuntFinding, Investigation, RecommendedAction } from '../lib/types';
import { FlowStrip } from './FlowStrip';

function mount(steps: FlowStep[]) {
  return render(
    <MemoryRouter>
      <FlowStrip steps={steps} />
    </MemoryRouter>,
  );
}

/** "key:state" for every step, in order. */
const shape = (steps: FlowStep[]) => steps.map((s) => `${s.key}:${s.state}`);
const step = (steps: FlowStep[], key: string) => {
  const s = steps.find((x) => x.key === key);
  if (!s) throw new Error(`no step ${key}`);
  return s;
};

// ── fixtures ────────────────────────────────────────────────────────────────

type LeadFields = Pick<
  LeadDetail,
  'status' | 'hunt_id' | 'hunt_status' | 'hunt_queued' | 'investigation_id' | 'dismissed_reason'
>;

const NEW_LEAD: LeadFields = {
  status: 'open',
  hunt_id: null,
  hunt_status: null,
  hunt_queued: false,
  investigation_id: null,
  dismissed_reason: null,
};

const HUNTED_LEAD: LeadFields = { ...NEW_LEAD, hunt_id: 'H-1', hunt_status: 'complete' };

const threat = (over: Partial<HuntFinding> & Record<string, unknown> = {}): HuntFinding =>
  ({
    title: 'Beaconing to a rare external address',
    detail: 'd',
    severity: 'high',
    category: 'threat',
    hosts: ['10.0.0.5'],
    citations: ['doc-1'],
    ...over,
  }) as HuntFinding;

function hunt(over: Partial<FlowHunt> = {}): FlowHunt {
  return {
    id: 'H-1',
    objective: '[lead 12] Investigate 10.0.0.5.',
    kind: 'lead',
    status: 'complete',
    narrative: 'n',
    findings: [],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: 0.8,
    startedBy: 'auto-hunt',
    elapsedLabel: '2m',
    elapsedSec: 120,
    ts: '2026-10-07T09:00:00Z',
    timeline: [],
    ...over,
  } as FlowHunt;
}

const action = (over: Partial<RecommendedAction> = {}): RecommendedAction => ({
  id: 'a1',
  title: 'Acknowledge the alert',
  tag: 'ack',
  rationale: 'r',
  ...over,
});

function inv(over: Partial<Investigation> = {}): Investigation {
  return {
    id: 'INV-1',
    groupId: 'g',
    name: 'ET POLICY curl user agent',
    kind: 'suricata',
    host: '10.0.0.5',
    ip: '203.0.113.9',
    verdict: 'false_positive',
    conf: 0.9,
    rationale: 'r',
    summary: [],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  } as Investigation;
}

// ── the strip itself ────────────────────────────────────────────────────────

describe('FlowStrip', () => {
  it('marks the current step, links a done step and names the next control', () => {
    mount(leadFlow(HUNTED_LEAD, hunt({ findings: [threat()] })));
    const strip = screen.getByTestId('flow-strip');
    expect(strip.tagName).toBe('NAV');
    const lead = screen.getByTestId('flow-step-lead');
    expect(lead.getAttribute('aria-current')).toBe('step');
    expect(lead.dataset.state).toBe('current');
    const huntStep = screen.getByTestId('flow-step-hunt');
    expect(huntStep.dataset.state).toBe('done');
    expect(within(huntStep).getByRole('link', { name: 'Hunt' }).getAttribute('href')).toBe(
      '/hunts/H-1',
    );
    // An older server: no investigation phase, so the analyst opens one.
    expect(screen.getByTestId('flow-control-investigations').textContent).toBe(
      '· Open an investigation',
    );
    // Exactly one current step and at most one next step.
    expect(strip.querySelectorAll('[data-state="current"]')).toHaveLength(1);
    expect(strip.querySelectorAll('[data-state="next"]')).toHaveLength(1);
  });

  it('wraps on a narrow window and never cuts a word', () => {
    mount(investigationFlow(inv({ actions: [action()] })));
    const list = screen.getByTestId('flow-strip').querySelector('ol');
    expect(list?.className).toContain('flex-wrap');
    const html = screen.getByTestId('flow-strip').outerHTML;
    expect(html).not.toMatch(/truncate|text-ellipsis|line-clamp/);
    expect(screen.getByTestId('flow-strip').textContent).not.toMatch(/…|\.\.\./);
  });

  it('states each state to a screen reader', () => {
    mount(investigationFlow(inv({ status: 'error', verdict: 'untriaged' })));
    expect(screen.getByTestId('flow-step-alert').textContent).toContain('done');
    expect(screen.getByTestId('flow-step-investigation').textContent).toContain('current step');
    expect(screen.getByTestId('flow-step-verdict').textContent).toContain('next');
    expect(screen.getByTestId('flow-step-action').textContent).toContain('not yet');
  });

  it('renders nothing for no steps', () => {
    const { container } = mount([]);
    expect(container.textContent).toBe('');
  });
});

// ── the lead ────────────────────────────────────────────────────────────────

describe('leadFlow', () => {
  it('a lead with no hunt: the lead is current and the next control is Hunt this lead', () => {
    const steps = leadFlow(NEW_LEAD, null);
    expect(shape(steps)).toEqual([
      'hit:done',
      'lead:current',
      'hunt:next',
      'investigations:not_yet',
      'verdicts:not_yet',
      'actions:not_yet',
    ]);
    expect(step(steps, 'hunt').control).toBe('Hunt this lead');
  });

  it('a lead whose hunt is queued names no control: auto-hunt starts it', () => {
    const steps = leadFlow({ ...NEW_LEAD, hunt_queued: true }, null);
    expect(step(steps, 'hunt').state).toBe('next');
    expect(step(steps, 'hunt').note).toBe('queued');
    expect(step(steps, 'hunt').control).toBeUndefined();
  });

  it('a lead with a running hunt: the hunt is next, running, and links to the hunt', () => {
    const steps = leadFlow({ ...NEW_LEAD, status: 'hunting', hunt_id: 'H-1', hunt_status: 'running' }, null);
    expect(step(steps, 'hunt')).toMatchObject({ state: 'next', note: 'running', to: '/hunts/H-1' });
    expect(step(steps, 'investigations').state).toBe('not_yet');
  });

  it('a lead with a finished hunt shows Hunt done, and counts the investigations', () => {
    const steps = leadFlow(
      HUNTED_LEAD,
      hunt({
        findingsInvestigated: 2,
        findingsTotal: 3,
        findings: [
          threat({ investigationId: 'I-1', investigationStatus: 'complete', verdict: 'true_positive' }),
          threat({ investigationId: 'I-2', investigationStatus: 'complete', verdict: 'false_positive' }),
          threat({ investigationId: 'I-3', investigationStatus: 'running' }),
        ],
      }),
    );
    expect(step(steps, 'hunt').state).toBe('done');
    expect(step(steps, 'investigations')).toMatchObject({ state: 'next', note: '2 of 3 findings' });
    // The hunt investigates its findings, so the step names no control.
    expect(step(steps, 'investigations').control).toBeUndefined();
    expect(step(steps, 'verdicts').state).toBe('not_yet');
  });

  it('a lead whose findings are all investigated shows the verdicts and the actions that wait', () => {
    const steps = leadFlow(
      HUNTED_LEAD,
      hunt({
        findingsInvestigated: 2,
        findingsTotal: 2,
        findings: [
          threat({ investigationId: 'I-1', investigationStatus: 'complete', verdict: 'true_positive', pendingActions: 1 }),
          threat({ investigationId: 'I-2', investigationStatus: 'complete', verdict: 'false_positive', pendingActions: 0 }),
        ],
      }),
    );
    expect(shape(steps)).toEqual([
      'hit:done',
      'lead:current',
      'hunt:done',
      'investigations:done',
      'verdicts:done',
      'actions:next',
    ]);
    expect(step(steps, 'investigations').note).toBe('2 of 2 findings');
    expect(step(steps, 'verdicts').note).toBe(
      '1 confirmed · 1 false positive · 0 need more info · of 2 threat findings',
    );
    expect(step(steps, 'actions')).toMatchObject({
      note: '1 action waits on you',
      control: 'View investigation',
    });
  });

  // L1: the strip read "Investigations 4 of 4" with a check and "Verdicts 3
  // of 4 threats" beside a card that read "Investigation failed, re-run."
  it('a failed investigation leaves the Investigations step amber and not done', () => {
    const steps = leadFlow(
      HUNTED_LEAD,
      hunt({
        findingsInvestigated: 4,
        findingsTotal: 4,
        findingsConfirmed: 3,
        findingsFalsePositive: 0,
        threatFindingCount: 4,
        findings: [
          threat({ investigationId: 'I-1', investigationStatus: 'complete', verdict: 'true_positive' }),
          threat({ investigationId: 'I-2', investigationStatus: 'complete', verdict: 'true_positive' }),
          threat({ investigationId: 'I-3', investigationStatus: 'complete', verdict: 'true_positive' }),
          threat({ investigationId: 'I-4', investigationStatus: 'failed' }),
        ],
      }),
    );
    expect(step(steps, 'investigations')).toMatchObject({
      state: 'next',
      tone: 'warn',
      note: '3 of 4 findings with a verdict',
      control: 'Open an investigation',
    });
    expect(step(steps, 'verdicts')).toMatchObject({
      state: 'not_yet',
      tone: 'warn',
      // A failed investigation has no verdict yet (round 3, H1).
      note: '3 confirmed · 1 with no verdict yet · of 4 threat findings',
    });
    expect(steps.filter((s) => s.state === 'done').map((s) => s.key)).not.toContain('investigations');
  });

  // hunt-w1: lead 19 closed on two observation findings that the server
  // planned and investigated. The strip read "Investigations 0 of 2 findings
  // with a verdict" and "of 2 threat findings" in amber on a closed lead.
  it('a hunt with no threat finding states no threat finding and no amber step', () => {
    const steps = leadFlow(
      { ...HUNTED_LEAD, status: 'promoted' },
      hunt({
        findingsInvestigated: 2,
        findingsTotal: 2,
        findingsConfirmed: 0,
        threatFindingCount: 0,
        findings: [
          threat({ category: 'observation', investigationId: 'I-1', investigationStatus: 'complete', verdict: 'false_positive' }),
          threat({ category: 'observation', investigationId: 'I-2', investigationStatus: 'complete', verdict: 'true_positive' }),
        ],
      }),
    );
    expect(step(steps, 'investigations')).toMatchObject({ note: 'no threat finding' });
    expect(steps.some((s) => s.tone === 'warn')).toBe(false);
    expect(step(steps, 'verdicts').note).toBeUndefined();
  });

  it('NEGATIVE CONTROL: a planned threat finding with no verdict keeps the amber step', () => {
    const steps = leadFlow(
      HUNTED_LEAD,
      hunt({
        findingsInvestigated: 2,
        findingsTotal: 2,
        findingsConfirmed: 0,
        threatFindingCount: 1,
        findings: [
          threat({ investigationId: 'I-1', investigationStatus: 'failed' }),
          threat({ category: 'observation', investigationId: 'I-2', investigationStatus: 'complete', verdict: 'true_positive' }),
        ],
      }),
    );
    expect(step(steps, 'investigations')).toMatchObject({ tone: 'warn', note: '0 of 1 finding with a verdict' });
  });

  // Skeptic round 4, hunt-w1: the observation investigation ended first.
  // The server count of investigated findings held it, so "1 of 1" read as
  // done while the threat investigation still ran. The strip read amber
  // "0 of 1 finding with a verdict" and offered "Open an investigation".
  for (const threatInv of [
    { investigationId: 'I-1', investigationStatus: 'running' },
    {},
  ] as Record<string, unknown>[]) {
    it(`waits on the threat investigation while an observation ended first (${threatInv.investigationId ? 'running' : 'not started'})`, () => {
      const steps = leadFlow(
        HUNTED_LEAD,
        hunt({
          findingsInvestigated: 1,
          findingsTotal: 2,
          findingsConfirmed: 0,
          threatFindingCount: 1,
          findings: [
            threat(threatInv),
            threat({ category: 'observation', investigationId: 'I-2', investigationStatus: 'complete', verdict: 'false_positive' }),
          ],
        }),
      );
      const investigations = step(steps, 'investigations');
      expect(investigations).toMatchObject({ state: 'next', title: 'soc-ai investigates each threat finding.' });
      expect(investigations.control).toBeUndefined();
      expect(steps.some((s) => s.tone === 'warn')).toBe(false);
    });
  }

  it('a restated finding counts the verdict that answers for it', () => {
    // F2 restates an earlier finding. It has no run of its own, and the
    // earlier true positive answers for it. The parts still add up.
    const steps = leadFlow(
      HUNTED_LEAD,
      hunt({
        findingsInvestigated: 2,
        findingsTotal: 2,
        findingsConfirmed: 2,
        threatFindingCount: 2,
        findings: [
          threat({ investigationId: 'I-1', investigationStatus: 'complete', verdict: 'true_positive' }),
          threat({
            investigationId: 'I-OLD',
            investigationStatus: 'complete',
            verdict: 'true_positive',
            restates: { huntId: 'H-0', ordinal: 0, title: 'earlier', verdict: 'true_positive', answers: true },
          }),
        ],
      }),
    );
    expect(step(steps, 'investigations').state).toBe('done');
    expect(step(steps, 'verdicts')).toMatchObject({
      state: 'done',
      note: '2 confirmed · 0 need more info · of 2 threat findings',
    });
    expect(step(steps, 'verdicts').tone).toBeUndefined();
  });

  it('a needs more info verdict leaves the Verdicts step open', () => {
    const steps = leadFlow(
      HUNTED_LEAD,
      hunt({
        findingsInvestigated: 2,
        findingsTotal: 2,
        findings: [
          threat({ investigationId: 'I-1', investigationStatus: 'complete', verdict: 'true_positive', pendingActions: 0 }),
          threat({ investigationId: 'I-2', investigationStatus: 'complete', verdict: 'needs_more_info', pendingActions: 0 }),
        ],
      }),
    );
    // Control: each investigation ended with a verdict, so the step is done.
    expect(step(steps, 'investigations').state).toBe('done');
    expect(step(steps, 'verdicts')).toMatchObject({
      state: 'next',
      tone: 'warn',
      note: '1 confirmed · 1 needs more info · of 2 threat findings',
      control: 'View investigation',
    });
  });

  it('reads the older investigation block when the new fields are absent', () => {
    const steps = leadFlow(
      HUNTED_LEAD,
      hunt({
        findings: [
          threat({ investigation: { id: 'I-9', status: 'complete', verdict: 'false_positive', conf: 0.8 } }),
          // A visibility gap names no evidence, so it is not a subject.
          threat({ category: 'visibility_gap', title: 'dce_rpc: could not run' }),
        ],
      }),
    );
    expect(step(steps, 'investigations')).toMatchObject({
      state: 'done',
      note: '1 of 1 finding',
      to: '/investigation/I-9',
    });
    expect(step(steps, 'verdicts').note).toBe(
      '0 confirmed · 1 false positive · 0 need more info · of 1 threat finding',
    );
    // The older server does not count the actions that wait.
    expect(step(steps, 'actions')).toMatchObject({ state: 'next', control: 'View investigation' });
  });

  it('a lead closed as promoted links its investigation and names no next step', () => {
    const steps = leadFlow({ ...HUNTED_LEAD, status: 'promoted', investigation_id: 'INV-7' }, null);
    // An analyst promoted the lead: the step states the word of its pill,
    // "Promoted" (review 2026-12-06, hunt-w2).
    expect(step(steps, 'lead')).toMatchObject({ state: 'current', note: 'promoted' });
    expect(step(steps, 'hunt').state).toBe('done');
    expect(step(steps, 'investigations')).toMatchObject({ state: 'done', to: '/investigation/INV-7' });
    // The lead waits on nothing, so no step is the next one (hunt-x3).
    expect(step(steps, 'verdicts')).toMatchObject({ state: 'not_yet' });
    expect(step(steps, 'verdicts').control).toBeUndefined();
    expect(steps.some((s) => s.state === 'next')).toBe(false);
    expect(step(steps, 'actions').state).toBe('not_yet');
  });

  // hunt-w10: the trail offered "View investigation" for an investigation
  // that the API reports as gone.
  it('a promoted lead whose investigation no longer exists links nowhere and asks nothing', () => {
    const steps = leadFlow(
      { ...HUNTED_LEAD, status: 'promoted', investigation_id: 'INV-7', investigation_exists: false },
      null,
    );
    const inv = step(steps, 'investigations');
    expect(inv).toMatchObject({ note: 'deleted' });
    expect(inv.to).toBeUndefined();
    expect(inv.control).toBeUndefined();
    expect(step(steps, 'verdicts')).toMatchObject({ state: 'not_yet' });
    expect(step(steps, 'verdicts').control).toBeUndefined();
    expect(steps.some((s) => s.state === 'next')).toBe(false);
    // NEGATIVE CONTROL: a flag of true keeps the link.
    const kept = leadFlow(
      { ...HUNTED_LEAD, status: 'promoted', investigation_id: 'INV-7', investigation_exists: true },
      null,
    );
    expect(step(kept, 'investigations').to).toBe('/investigation/INV-7');
  });

  // Round 3, H9: the strip named "Investigations · Reopen" as the next step
  // of a dismissed lead. A dismissed lead waits on nothing, and the receipt of
  // the page holds Reopen the lead.
  it('a dismissed lead names no next step', () => {
    const steps = leadFlow(
      { ...NEW_LEAD, status: 'dismissed', dismissed_reason: 'benign_repeat' },
      null,
    );
    expect(step(steps, 'lead').note).toBe('dismissed');
    expect(step(steps, 'hunt')).toMatchObject({ state: 'not_yet' });
    expect(step(steps, 'hunt').control).toBeUndefined();
    expect(steps.filter((s) => s.state === 'next')).toHaveLength(0);
    // NEGATIVE CONTROL: the same lead, open, names its next step.
    const open = leadFlow({ ...NEW_LEAD, status: 'open' }, null);
    expect(open.filter((s) => s.state === 'next').length).toBeGreaterThan(0);
  });

  it('a lead a clean hunt closed ends at its hunt, with no findings to investigate', () => {
    const steps = leadFlow(
      { ...HUNTED_LEAD, status: 'dismissed', dismissed_reason: 'hunt_clean' },
      hunt({ findings: [] }),
    );
    expect(step(steps, 'lead').note).toBe('closed');
    expect(step(steps, 'investigations')).toMatchObject({ state: 'not_yet', note: 'no findings' });
    expect(steps.some((s) => s.state === 'next')).toBe(false);
  });

  it('a lead its hunt closed on finding verdicts reads the verdicts and the actions', () => {
    const inv = {
      investigationId: 'I-9',
      investigationStatus: 'complete' as const,
      verdict: 'true_positive',
      pendingActions: 2,
    };
    const steps = leadFlow(
      { ...HUNTED_LEAD, status: 'promoted', investigation_id: 'I-9', closed_by_hunt_verdicts: true },
      hunt({ findings: [threat(inv), threat(inv)], findingsTotal: 2, findingsInvestigated: 2 }),
    );
    expect(step(steps, 'lead').note).toBe('closed');
    // An older server sends no flag. The close decision of soc-ai answers.
    const older = leadFlow(
      {
        ...HUNTED_LEAD,
        status: 'promoted',
        investigation_id: 'I-9',
        decisions: [{ action: 'promoted', by: 'system:hunt', reason: 'finding_verdict' }],
      },
      null,
    );
    expect(step(older, 'lead').note).toBe('closed');
    expect(step(steps, 'investigations')).toMatchObject({ state: 'done', note: '2 of 2 findings' });
    expect(step(steps, 'verdicts').state).toBe('done');
    expect(step(steps, 'actions').state).toBe('next');
    // Control: the same lead with a hunt that investigated nothing keeps the
    // manual path: the Investigations step links the investigation, and the
    // closed lead names no next step (hunt-x3).
    const manual = leadFlow({ ...HUNTED_LEAD, status: 'promoted', investigation_id: 'I-9' }, hunt());
    expect(step(manual, 'investigations')).toMatchObject({ state: 'done', to: '/investigation/I-9' });
    expect(step(manual, 'verdicts')).toMatchObject({ state: 'not_yet' });
  });

  it('a hunt whose findings name no threat says so, not "no findings"', () => {
    const steps = leadFlow(
      { ...HUNTED_LEAD, status: 'dismissed', dismissed_reason: 'hunt_clean' },
      hunt({ findings: [threat({ category: 'observation', severity: 'info' })] }),
    );
    expect(step(steps, 'investigations')).toMatchObject({ state: 'not_yet', note: 'no threat finding' });
    expect(steps.some((s) => s.state === 'next')).toBe(false);
  });
});

// ── the hunt ────────────────────────────────────────────────────────────────

describe('huntFlow', () => {
  it('a lead hunt: the hunt is current, the lead links back', () => {
    const steps = huntFlow(hunt({ findings: [threat()] }), 12);
    expect(shape(steps).slice(0, 3)).toEqual(['hit:done', 'lead:done', 'hunt:current']);
    expect(step(steps, 'lead').to).toBe('/leads/12');
    expect(step(steps, 'investigations')).toMatchObject({
      state: 'next',
      control: 'Open an investigation',
    });
  });

  it('a manual hunt starts at its objective', () => {
    const steps = huntFlow(hunt({ kind: 'chat', starter: 'analyst', findings: [] }));
    expect(shape(steps)).toEqual([
      'objective:done',
      'hunt:current',
      'investigations:not_yet',
      'verdicts:not_yet',
      'actions:not_yet',
    ]);
  });

  it('a running hunt says soc-ai investigates when it ends, with no control', () => {
    const steps = huntFlow(hunt({ status: 'running', findings: [threat()] }), 12);
    expect(step(steps, 'hunt').note).toBe('running');
    expect(step(steps, 'investigations').state).toBe('next');
    expect(step(steps, 'investigations').control).toBeUndefined();
  });

  it('a hunt that investigates its findings says so on the hunt step', () => {
    const steps = huntFlow(
      hunt({ findingsInvestigated: 1, findingsTotal: 3, findings: [threat(), threat(), threat()] }),
      12,
    );
    expect(step(steps, 'hunt').note).toBe('investigating');
    expect(step(steps, 'investigations').note).toBe('1 of 3 findings');
  });

  // R3-D8: the server sends findingsTotal 0 on every hunt it did not plan.
  it('a running hunt with a zero plan count does not read "no findings"', () => {
    const steps = huntFlow(hunt({ status: 'running', findings: [], findingsTotal: 0, findingsInvestigated: 0 }), 12);
    const s = step(steps, 'investigations');
    expect(s.state).toBe('next');
    expect(s.note).toBeUndefined();
    expect(s.title).toBe('soc-ai investigates the findings when the hunt ends.');
  });

  it('a hunt with threat findings and no plan offers the manual control, not "no threat finding"', () => {
    const steps = huntFlow(
      hunt({ findings: [threat(), threat({ category: 'observation' })], findingsTotal: 0, findingsInvestigated: 0 }),
      9,
    );
    expect(step(steps, 'investigations')).toMatchObject({
      state: 'next',
      note: '0 of 1 finding',
      control: 'Open an investigation',
    });
  });

  it('a hunt whose every query failed reads could not run and names Hunt again', () => {
    const failed = threat({ category: 'visibility_gap', title: 'DCSync by a non-machine: could not run' });
    const steps = huntFlow(
      hunt({ kind: 'triggered', starter: 'catalog', outcome: 'could_not_run', findings: [failed], findingsTotal: 0 }),
    );
    expect(step(steps, 'hunt').note).toBe('could not run');
    // The Hunt step names the stop. Investigations waits, with no control:
    // the brief holds Hunt again (review 2026-12-06, hunt-x11).
    expect(step(steps, 'investigations')).toMatchObject({ state: 'not_yet' });
    expect(step(steps, 'investigations').control).toBeUndefined();
    expect(step(steps, 'investigations').note).toBeUndefined();
    // An older server sends no outcome. The findings answer.
    const legacy = huntFlow(hunt({ kind: 'triggered', starter: 'catalog', findings: [failed] }));
    expect(step(legacy, 'hunt').note).toBe('could not run');
    expect(step(legacy, 'investigations')).toMatchObject({ state: 'not_yet' });
  });

  it('two findings that share one investigation count its actions once', () => {
    const shared = {
      investigationId: 'I-9',
      investigationStatus: 'complete' as const,
      verdict: 'true_positive',
      pendingActions: 1,
    };
    const steps = huntFlow(
      hunt({ findings: [threat(shared), threat(shared)], findingsTotal: 2, findingsInvestigated: 2 }),
      5,
    );
    expect(step(steps, 'actions').note).toBe('1 action waits on you');
    // One investigation: the step links it.
    expect(step(steps, 'investigations').to).toBe('/investigation/I-9');
  });

  // Negative control: a stopped hunt is never a hunt with findings.
  it('a stopped hunt names its stop on the Hunt step and no investigation', () => {
    const steps = huntFlow(hunt({ status: 'error', findings: [] }), 12);
    expect(step(steps, 'hunt').note).toBe('stopped');
    expect(step(steps, 'investigations')).toMatchObject({ state: 'not_yet' });
    expect(steps.some((s) => s.control === 'Hunt again')).toBe(false);
    expect(step(steps, 'verdicts').state).toBe('not_yet');
  });
});

// ── the investigation ──────────────────────────────────────────────────────

describe('investigationFlow', () => {
  it('an investigation with a verdict and no action: Verdict done, Action next', () => {
    const steps = investigationFlow(inv({ actions: [] }));
    expect(shape(steps)).toEqual([
      'alert:done',
      'investigation:current',
      'verdict:done',
      'action:next',
    ]);
    expect(step(steps, 'verdict').note).toBe('false positive');
    // The settled bar offers the two writes.
    expect(step(steps, 'action').control).toBe('Acknowledge or Escalate to case');
    expect(step(steps, 'action').label).toBe('Action in Security Onion');
  });

  it('names the control of the action that waits', () => {
    const steps = investigationFlow(
      inv({ verdict: 'true_positive', actions: [action({ tag: 'escalate' })] }),
    );
    expect(step(steps, 'action')).toMatchObject({ state: 'next', control: 'Escalate to case' });
  });

  it('an investigation with an executed action: Action done', () => {
    const steps = investigationFlow(
      inv({ actions: [action({ applied: true, appliedBy: 'auto-ack' })] }),
    );
    expect(shape(steps)).toEqual([
      'alert:done',
      'investigation:current',
      'verdict:done',
      'action:done',
    ]);
    expect(steps.some((s) => s.state === 'next')).toBe(false);
  });

  it('reads an action executed in this tab as done before the next read', () => {
    const steps = investigationFlow(inv({ actions: [action()] }), { actedHere: true });
    expect(step(steps, 'action').state).toBe('done');
  });

  it('reads an alert Security Onion holds as acknowledged as done', () => {
    const steps = investigationFlow(inv({ actions: [], alertAcked: true }));
    expect(step(steps, 'action').state).toBe('done');
  });

  // Negative control: the failed run reached no verdict. The strip names
  // Re-run as the next control and never reads Verdict as done.
  it('a failed run shows Investigation current and Investigate again next, not Verdict', () => {
    for (const status of ['error', 'cancelled', 'interrupted'] as const) {
      const steps = investigationFlow(inv({ status, verdict: 'untriaged' }));
      expect(step(steps, 'investigation')).toMatchObject({ state: 'current', note: 'no verdict' });
      expect(step(steps, 'verdict').state).toBe('next');
      expect(step(steps, 'verdict').state).not.toBe('done');
      expect(step(steps, 'verdict').control).toBe('Investigate again');
      expect(step(steps, 'action').state).toBe('not_yet');
    }
  });

  // R2-D4 (dogfood 2026-10-19): the failure panel said a re-run cannot change
  // the recorded cause, and the strip still named Re-run as the next control.
  it('a permanent failure names no Investigate again', () => {
    const steps = investigationFlow(
      inv({
        status: 'error',
        verdict: 'untriaged',
        failure: { cause: 'alert_not_found', hint: null, permanent: true },
      }),
    );
    expect(step(steps, 'verdict').control).toBeUndefined();
    expect(step(steps, 'verdict').title).toBe('A new investigation cannot change the recorded cause.');
  });

  // R2-D22: after an override to true positive the strip read the old
  // auto-ack as the action, while the escalate waited.
  it('an escalate that waits keeps the action open on an acknowledged alert', () => {
    const steps = investigationFlow(
      inv({
        verdict: 'true_positive',
        alertAcked: true,
        actions: [action({ tag: 'escalate', title: 'Escalate to case' })],
      }),
    );
    expect(step(steps, 'action')).toMatchObject({ state: 'next', control: 'Escalate to case' });
  });

  it('control: a waiting ack on an acknowledged alert reads as done', () => {
    const steps = investigationFlow(inv({ alertAcked: true, actions: [action()] }));
    expect(step(steps, 'action').state).toBe('done');
  });

  it('a stuck run the page gave up on reads as failed', () => {
    const steps = investigationFlow(inv({ status: 'investigating', verdict: 'untriaged' }), {
      failed: true,
    });
    expect(step(steps, 'verdict').control).toBe('Investigate again');
  });

  it('a running investigation: the verdict is next, and soc-ai reaches it', () => {
    const steps = investigationFlow(inv({ status: 'investigating', verdict: 'untriaged' }));
    expect(step(steps, 'investigation').note).toBe('in progress');
    expect(step(steps, 'verdict').state).toBe('next');
    expect(step(steps, 'verdict').control).toBeUndefined();
  });

  it('a verdict that needs more info names the start with its recorded questions', () => {
    const steps = investigationFlow(inv({ verdict: 'needs_more_info', openQuestions: ['Who logged in?'] }));
    expect(step(steps, 'verdict')).toMatchObject({
      state: 'next',
      note: 'needs more info',
      control: 'Investigate again with these questions',
    });
  });

  // Walk 2026-11-23, Q13: an analyst verdict with no open question offers
  // no questions, so the strip names the plain start.
  it('an analyst verdict that needs more info and states no question names Investigate again', () => {
    const analyst = {
      resolved_via: 'manual',
      resolved_by: 'anonymous',
      resolved_at: '2026-11-23T07:05:00Z',
      original_verdict: 'false_positive',
    } as const;
    expect(step(investigationFlow(inv({ verdict: 'needs_more_info', resolution: analyst })), 'verdict').control).toBe(
      'Investigate again',
    );
    // NEGATIVE CONTROL: a question on the analyst verdict keeps the control.
    expect(
      step(
        investigationFlow(inv({ verdict: 'needs_more_info', resolution: analyst, openQuestions: ['Who logged in?'] })),
        'verdict',
      ).control,
    ).toBe('Investigate again with these questions');
  });

  it('a replaced record that needs more info names no control (V1-A7)', () => {
    // A locked replay offered "Request more info" next to "Its actions are off".
    const steps = investigationFlow(
      inv({ verdict: 'needs_more_info', supersededBy: 'INV-NEW' }),
      { noWrites: true },
    );
    const verdict = step(steps, 'verdict');
    expect(verdict.control).toBeUndefined();
    expect(verdict.note).toBe('needs more info');
    expect(verdict.title).toBe('A newer investigation replaced this one. Its actions are off.');
    // No step waits on a replaced record: the step is not the next step.
    expect(verdict.state).toBe('not_yet');
    // NEGATIVE CONTROL: the newest record that needs more info keeps it next.
    expect(step(investigationFlow(inv({ verdict: 'needs_more_info' })), 'verdict').state).toBe('next');
    mount(steps);
    expect(screen.queryByTestId('flow-control-verdict')).toBeNull();
  });

  it('an investigation of a hunt finding starts at its lead and its hunt', () => {
    const steps = investigationFlow(
      inv({
        kind: 'hunt',
        huntId: 'H-1',
        subject: {
          type: 'hunt',
          hunt_id: 'H-1',
          objective: 'o',
          finding_ordinals: [0],
          lead_id: 12,
          document_ids: [],
          observation_ids: [],
        },
      }),
    );
    expect(shape(steps).slice(0, 3)).toEqual(['lead:done', 'hunt:done', 'investigation:current']);
    expect(step(steps, 'hunt').to).toBe('/hunts/H-1');
    // No alert to act on and no recommendation: no write waits.
    expect(step(steps, 'action')).toMatchObject({ state: 'not_yet', note: 'none recommended' });
  });

  it('a failed run of a hunt finding names Open an investigation, on its hunt', () => {
    const steps = investigationFlow(inv({ kind: 'hunt', huntId: 'H-1', status: 'error', verdict: 'untriaged' }));
    expect(step(steps, 'verdict').control).toBe('Open an investigation');
  });

  it('a backtest replay writes nothing, so no write waits', () => {
    const steps = investigationFlow(inv({ actions: [] }), { noWrites: true });
    expect(step(steps, 'action').state).toBe('not_yet');
  });
});

describe('findingInvestigation', () => {
  it('prefers the new fields and reads queued as running', () => {
    expect(
      findingInvestigation(threat({ investigationId: 'I-1', investigationStatus: 'queued' })),
    ).toEqual({ id: 'I-1', status: 'running', verdict: null, pendingActions: null });
  });

  it('falls back to the older block, and to null', () => {
    expect(
      findingInvestigation(threat({ investigation: { id: 'I-2', status: 'error', verdict: null } })),
    ).toMatchObject({ id: 'I-2', status: 'error' });
    expect(findingInvestigation(threat())).toBeNull();
  });
});

// ── the round 2 verify of 2026-10-19 ────────────────────────────────────────

describe('the hunt tail after the round 2 verify', () => {
  // V1-H1: the hunt of lead 9 offered "Open an investigation" while the card
  // of F1 turned that control off. F1 cites no event.
  it('offers no Open an investigation when no open threat finding cites an event', () => {
    const steps = huntFlow(
      hunt({
        findings: [threat({ citations: [] }), threat({ category: 'observation', citations: ['doc-2'] })],
        findingsTotal: 0,
        findingsInvestigated: 0,
      }),
      9,
    );
    const s = step(steps, 'investigations');
    expect(s.control).toBeUndefined();
    expect(s).toMatchObject({ state: 'not_yet', note: '0 of 1 finding' });
    expect(s.title).toBe(
      'No threat finding without an investigation cites an event. An investigation needs at least one event.',
    );
    expect(steps.some((x) => x.control === 'Open an investigation')).toBe(false);
  });

  it('keeps the control when one open threat finding cites an event', () => {
    const steps = huntFlow(
      hunt({
        findings: [
          threat({ citations: [] }),
          threat({ citations: ['doc-3'] }),
          // A threat finding with its own investigation needs no control.
          threat({ citations: [], investigationId: 'I-1', investigationStatus: 'complete', verdict: 'false_positive' }),
        ],
        findingsTotal: 0,
        findingsInvestigated: 0,
      }),
      9,
    );
    expect(step(steps, 'investigations')).toMatchObject({
      state: 'next',
      note: '1 of 3 findings',
      control: 'Open an investigation',
    });
  });

  // R3-D4 residual: the hunt of lead 5 read "Investigations 2 of 2 done" over
  // one investigation that F1 and F2 share.
  it('counts findings and names an investigation that two findings share', () => {
    const shared = {
      investigationId: 'I-5',
      investigationStatus: 'complete' as const,
      verdict: 'true_positive',
      pendingActions: 1,
    };
    const steps = huntFlow(
      hunt({
        findings: [threat(shared), threat(shared), threat({ category: 'observation' })],
        findingsTotal: 2,
        findingsInvestigated: 2,
      }),
      5,
    );
    expect(step(steps, 'investigations')).toMatchObject({
      state: 'done',
      note: '2 of 2 findings',
      title: '2 findings share 1 investigation.',
    });
    // Control: two findings with their own investigations share nothing.
    const own = huntFlow(
      hunt({
        findings: [threat({ ...shared, investigationId: 'I-6' }), threat({ ...shared, investigationId: 'I-7' })],
        findingsTotal: 2,
        findingsInvestigated: 2,
      }),
      5,
    );
    expect(step(own, 'investigations').title).toBeUndefined();
  });
});
