// The answer block, the header and the cited evidence of the investigation
// page (visual dogfood 2026-12-24). Each group names its finding.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { DOCUMENT_TITLE } from '../components/DocumentDrawer';
import { UNRESOLVED_DOCUMENT } from '../lib/citations';
import { Investigation } from './Investigation';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET SCAN Example Scan in Progress',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '192.0.2.20',
    verdict: 'true_positive',
    conf: 0.85,
    rationale: 'The host scanned the target.',
    summary: [{ t: 'text', v: 'The host scanned the target.' }],
    status: 'complete',
    elapsedLabel: '1m 5s',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const mount = (over: Partial<Inv> = {}, layout: 'page' | 'drawer' = 'page') =>
  render(
    <MemoryRouter>
      <Investigation inv={inv(over)} layout={layout} />
    </MemoryRouter>,
  );

const cite = (text: string, kind: string, resolved: boolean | null) => ({ text, kind, target: text, resolved });

afterEach(cleanup);

describe('CI-43: a dot of the meta line stays with the words after it', () => {
  it.each(['page', 'drawer'] as const)('puts each dot in one block with its words in the %s', (layout) => {
    mount({ meta: { ranBy: 'auto-triage:scheduler', eventAt: '2026-01-02T19:19:00+00:00' } as Inv['meta'] }, layout);
    const meta = screen.getByTestId('investigation-meta');
    const parts = [...meta.querySelectorAll('[data-meta-part]')].map((el) => el.textContent);
    expect(parts).toEqual(['Investigation of a Suricata alert', '\u00b7 event 2026-01-02 19:19 UTC', '\u00b7 complete in 1m 5s', '\u00b7 started by the automatic sweep']);
    // The line reads as before for a reader of the whole text.
    expect(meta.textContent).toBe(
      'Investigation of a Suricata alert \u00b7 event 2026-01-02 19:19 UTC \u00b7 complete in 1m 5s \u00b7 started by the automatic sweep',
    );
  });
});

describe('CI-06: the impact in the words of the stage of the campaign', () => {
  const LINE = 'True positive. Impact: succeeded. 192.0.2.10 to 192.0.2.20.';
  const at = (stage: string | null) =>
    ({
      firstLine: LINE,
      impact: 'succeeded',
      campaign: stage === null ? null : { id: 2, title: 'A campaign', status: 'open', stage, differs: false },
    }) as unknown as Partial<Inv>;

  it.each([
    ['reconnaissance', 'The scan got answers.'],
    ['attempt', 'The target answered.'],
  ])('at the stage %s the first line reads "%s"', (stage, words) => {
    mount(at(stage));
    expect(screen.getByTestId('first-line').textContent).toBe(`True positive. ${words} 192.0.2.10 to 192.0.2.20.`);
  });

  it.each(['access', 'action', 'movement', null])('NEGATIVE CONTROL: at the stage %s it keeps "Attack succeeded"', (stage) => {
    mount(at(stage));
    expect(screen.getByTestId('first-line').textContent).toBe(
      'True positive. Attack succeeded. 192.0.2.10 to 192.0.2.20.',
    );
  });
});

describe('CI-50: one time on the card of an investigation in progress', () => {
  const live = { status: 'investigating', verdict: 'untriaged', elapsedSec: 5 } as Partial<Inv>;

  it.each(['page', 'drawer'] as const)('states the elapsed time one time in the brief of the %s', (layout) => {
    mount(live, layout);
    const brief = screen.getByTestId('investigation-brief');
    expect(within(brief).getByTestId('running-block').textContent).toContain('elapsed 00:05');
    expect(screen.getByTestId('investigation-meta').textContent).toBe('Investigation of a Suricata alert');
    expect(brief.textContent).not.toMatch(/\b5s\b/);
  });

  it('names the bell in the sentence on the end', () => {
    mount(live);
    expect(screen.getByTestId('running-estimate').textContent).toContain(
      'You can close this page. The bell lists the investigation when it ends.',
    );
    expect(document.body.textContent).not.toContain('Notifications tells');
  });

  it('NEGATIVE CONTROL: a complete investigation keeps its time in the meta line', () => {
    mount();
    expect(screen.getByTestId('investigation-meta').textContent).toContain('complete in 1m 5s');
  });
});

describe('CI-49: the evidence of soc-ai beside an analyst verdict', () => {
  const cited = { citations: [cite('alert.rule_name', 'path', true)] } as Partial<Inv>;
  const label = () => screen.getByTestId('cited-evidence').parentElement!.querySelector('h2')!.textContent;

  it.each(['manual', 'chat'] as const)('names soc-ai as the author after a verdict by %s', (via) => {
    mount({
      ...cited,
      resolution: { resolved_via: via, resolved_by: 'analyst1', original_verdict: 'false_positive', resolved_at: '2026-01-02T10:00:00' },
    });
    expect(label()).toBe('Evidence that soc-ai cited');
  });

  it('NEGATIVE CONTROL: the verdict of soc-ai keeps the label', () => {
    mount(cited);
    expect(label()).toBe('Cited evidence');
  });
});

describe('CI-42: the verdict stands above the buttons on a narrow page', () => {
  const width = (px: number) =>
    vi.spyOn(window, 'matchMedia').mockImplementation(
      (query: string) =>
        ({
          matches: px >= Number(/min-width: (\d+)px/.exec(query)?.[1] ?? 0),
          media: query,
          addEventListener: () => {},
          removeEventListener: () => {},
        }) as unknown as MediaQueryList,
    );
  let spy: ReturnType<typeof width> | null = null;
  afterEach(() => spy?.mockRestore());
  const verdictFirst = () =>
    Boolean(
      screen.getByTestId('investigation-answer').compareDocumentPosition(screen.getByTestId('verdict-toolbar')) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    );

  it.each(['complete', 'error'] as const)('at 390 px an investigation with the status %s has one toolbar, after the answer', (status) => {
    spy = width(390);
    mount({ status });
    expect(screen.getAllByTestId('verdict-toolbar')).toHaveLength(1);
    expect(verdictFirst()).toBe(true);
  });

  it('NEGATIVE CONTROL: at 640 px the toolbar stays in the head', () => {
    spy = width(640);
    mount();
    expect(screen.getAllByTestId('verdict-toolbar')).toHaveLength(1);
    expect(verdictFirst()).toBe(false);
  });
});

describe('CI-34: an investigation that has no alert facts yet', () => {
  const none = { host: '\u2014', ip: '\u2014', srcIp: null, dstIp: null, reportedBy: null } as unknown as Partial<Inv>;

  it('states that soc-ai reads the facts', () => {
    mount({ ...none, status: 'investigating', verdict: 'untriaged' });
    expect(screen.getByTestId('investigation-why').textContent).toContain('soc-ai reads the facts of the alert.');
    expect(screen.queryByText('An alert fired.')).toBeNull();
  });

  it('NEGATIVE CONTROL: a complete one keeps "An alert fired."', () => {
    mount(none);
    expect(screen.getByText('An alert fired.')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: with the facts present it shows the facts', () => {
    mount({ status: 'investigating', verdict: 'untriaged', sev: 'high' });
    expect(screen.queryByText('soc-ai reads the facts of the alert.')).toBeNull();
    expect(screen.getByTestId('verdict-context')).toBeTruthy();
  });
});

describe('CI-19: the reason in the place of the word High', () => {
  const bad = (n: number) => ({
    citations: [cite('alert.rule_name', 'path', true), ...Array.from({ length: n }, (_, i) => cite(`alert.x${i}`, 'path', false))],
  });

  it.each([
    [1, '1 citation is not in the evidence'],
    [3, '3 citations are not in the evidence'],
  ])('with %s citation not found it reads "%s"', (n, words) => {
    mount(bad(n));
    expect(screen.getByTestId('confidence-reason').textContent).toBe(words);
    expect(screen.queryByTestId('confidence-word')).toBeNull();
    expect(screen.getByTestId('investigation-aside').textContent).not.toContain('High');
  });

  it('NEGATIVE CONTROL: a lower word stays, with no reason', () => {
    mount({ ...bad(1), conf: 0.62 });
    expect(screen.getByTestId('confidence-word').textContent).toBe('Low confidence');
    expect(screen.queryByTestId('confidence-reason')).toBeNull();
  });

  it('NEGATIVE CONTROL: High stays when each citation is in the evidence', () => {
    mount(bad(0));
    expect(screen.getByTestId('confidence-word').textContent).toBe('High confidence');
    expect(screen.queryByTestId('confidence-reason')).toBeNull();
  });
});

describe('CI-12: each citation of the count has a chip', () => {
  const chips = () => screen.getByTestId('cited-evidence').querySelectorAll('.rounded-chip');

  it('draws a chip for a found citation that names no field, document or tool', () => {
    const citations = [
      cite('alert.rule_name', 'path', true),
      cite('t_prevalence', 'tool', true),
      cite('classtype=trojan-activity', 'unknown', true),
      cite('alert.src_ip', 'path', false),
      cite('a claim with no record', 'unknown', false),
    ];
    mount({ citations });
    const chip = screen.getByText('classtype=trojan-activity');
    expect(chip).toHaveAttribute('data-resolved', 'true');
    expect(screen.getByTestId('unresolved-citations').contains(chip)).toBe(false);
    expect(chips()).toHaveLength(citations.length);
  });

  it('shows the block when that citation is the only one', () => {
    mount({ citations: [cite('classtype=trojan-activity', 'unknown', true)] });
    expect(screen.getByText('classtype=trojan-activity')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a citation that the check did not find stays in its group', () => {
    mount({ citations: [cite('classtype=trojan-activity', 'unknown', false)] });
    expect(screen.getByTestId('unresolved-citations').textContent).toContain('classtype=trojan-activity');
    expect(chips()).toHaveLength(1);
  });
});

describe('CI-44: a document id that is not in the evidence is dim in the text', () => {
  const GOOD = 'v08vkqEB6RQ6BUvoLzu6';
  const BAD = '9d6cTp8BwxVkvmc70vru';
  const TEXT = `The record ${GOOD} shows the scan. The record ${BAD} shows the answer (${GOOD}).`;

  it.each(['verdict-headline', 'verdict-body'])('draws the two chips apart in the %s', (place) => {
    const text = place === 'verdict-headline' ? `The records ${GOOD} and ${BAD} show the scan.` : TEXT;
    mount({
      rationale: text,
      summary: [{ t: 'text', v: text }],
      citations: [cite(GOOD, 'id', true), cite(BAD, 'id', false)],
    });
    const box = within(screen.getByTestId(place));
    const bad = box.getByRole('button', { name: BAD });
    expect(bad).toHaveAttribute('title', UNRESOLVED_DOCUMENT);
    expect(bad.className.split(/\s+/)).toContain('text-faint');
    expect(bad.className.split(/\s+/)).not.toContain('text-accent');
    // NEGATIVE CONTROL: an id that the check found keeps the accent color.
    const good = box.getAllByRole('button', { name: GOOD })[0];
    expect(good).toHaveAttribute('title', DOCUMENT_TITLE);
    expect(good.className.split(/\s+/)).toContain('text-accent');
  });
});

describe('CI-04: the note when no citation is in the evidence', () => {
  const NONE = 'No citation of this verdict is in the evidence of this investigation.';
  const note = () => screen.getByTestId('headline-unresolved').textContent;

  it.each([1, 2])('with 0 of %s citations found it says that no citation is in the evidence', (n) => {
    mount({ citations: Array.from({ length: n }, (_, i) => cite(`alert.x${i}`, 'path', false)) });
    expect(note()).toBe(NONE);
  });

  it('keeps the sentence that names the field of the headline', () => {
    const text = 'The rule has the severity Major (event_raw.signature_severity).';
    mount({
      rationale: text,
      summary: [{ t: 'text', v: text }],
      citations: [cite('event_raw.signature_severity', 'path', false)],
    });
    expect(note()).toMatch(/^No citation of this verdict is in the evidence of this investigation\. The headline names a field among them: .+\.$/);
  });

  it.each([true, null])('NEGATIVE CONTROL: "in part" stays when the other citation reads %s', (other) => {
    mount({ citations: [cite('alert.rule_name', 'path', other), cite('alert.src_ip', 'path', false)] });
    expect(note()).toBe('This verdict rests in part on 1 citation that is not in the evidence of this investigation.');
  });
});

describe('CI-41: the fold of a locked action names the campaign', () => {
  const locked = (id: string, blockedCode: string) => ({
    id,
    title: 'Escalate to case',
    tag: 'escalate' as const,
    rationale: 'Open a case.',
    blockedReason: 'Open the case on the campaign.',
    blockedCode,
    waits: false,
  });
  const fold = () => within(screen.getByTestId('locked-actions-fold')).getAllByRole('button')[0];

  it('names the campaign when the campaign locks the one action', () => {
    mount({ actions: [locked('a0', 'campaign')] });
    expect(fold().textContent).toBe('Show the action that the campaign covers');
    fireEvent.click(fold());
    expect(fold().textContent).toBe('Hide the action that the campaign covers');
  });

  it('counts two actions, also a comment that waits on the case of the campaign', () => {
    mount({ actions: [locked('a0', 'campaign'), { ...locked('a1', 'no_campaign_case'), tag: 'comment' as const }] });
    expect(fold().textContent).toBe('Show the 2 actions that the campaign covers');
  });

  it('NEGATIVE CONTROL: another lock keeps the words of the glossary', () => {
    mount({ actions: [locked('a0', 'alert_gone')] });
    expect(fold().textContent).toBe('Show the locked action');
    cleanup();
    mount({ actions: [locked('a0', 'campaign'), locked('a1', 'alert_gone')] });
    expect(fold().textContent).toBe('Show the 2 locked actions');
  });
});

describe('CI-41: the tick of the step Investigation', () => {
  const ticks = () => screen.getByTestId('flow-step-investigation').querySelectorAll('svg.text-success');

  it('has a tick and keeps the box when the investigation is complete', () => {
    mount();
    expect(ticks()).toHaveLength(1);
    expect(screen.getByTestId('flow-step-investigation')).toHaveAttribute('data-state', 'current');
    expect(screen.getByTestId('flow-step-investigation').textContent).toContain('current step, complete');
  });

  it.each([
    ['in progress', { status: 'investigating', verdict: 'untriaged' }],
    ['failed', { status: 'error', verdict: 'untriaged' }],
    ['stopped by a pipeline error', { verdict: 'needs_more_info', fallback: { hint: 'x' } }],
  ])('NEGATIVE CONTROL: an investigation %s has no tick', (_name, over) => {
    mount(over as unknown as Partial<Inv>);
    expect(ticks()).toHaveLength(0);
  });
});

describe('CI-36: an investigation that failed', () => {
  const alert = {
    id: 'ev-1',
    rule: 'ET SCAN Example Scan in Progress',
    sid: '2000001',
    src: '192.0.2.10:40000',
    dst: '192.0.2.20:80',
    proto: 'TCP',
    action: 'allowed',
    time: '2026-01-02T19:19:00+00:00',
    count: 1,
  } as unknown as Inv['alert'];
  const failed = { status: 'error', verdict: 'untriaged', conf: 0, rationale: '', alert } as Partial<Inv>;
  const step = { id: 's1', group: 'Error', title: 'Error', time: '', detail: '' };
  const button = (name: string) => screen.queryByRole('button', { name });

  it.each(['page', 'drawer'] as const)('shows the alert details in the %s, with a timeline and with none', (layout) => {
    mount(failed, layout);
    expect(screen.getByRole('heading', { name: 'Alert details' })).toBeTruthy();
    cleanup();
    mount({ ...failed, timeline: [step] } as Partial<Inv>, layout);
    expect(screen.getAllByRole('heading', { name: 'Alert details' })).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: an answer with no alert shows no panel', () => {
    mount({ ...failed, alert: undefined });
    expect(screen.queryByRole('heading', { name: 'Alert details' })).toBeNull();
  });

  it.each([
    ['failed', failed],
    ['pipeline error', { verdict: 'needs_more_info', fallback: { hint: 'x' } }],
  ])('names the button and its dialog "Set a verdict" after a %s', (_name, over) => {
    mount(over as Partial<Inv>);
    expect(button('Override verdict')).toBeNull();
    fireEvent.click(button('Set a verdict')!);
    const dialog = screen.getByRole('dialog', { name: 'Set a verdict' });
    expect(within(dialog).getByTestId('override-note').textContent).toBe(
      'soc-ai reached no verdict. This change sets a verdict and replaces the recommended actions. ' +
        'soc-ai records the change with your name. You can change it later.',
    );
    expect(within(dialog).getByRole('button', { name: 'Set the verdict' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a verdict of soc-ai or of an analyst keeps "Override verdict"', () => {
    mount();
    expect(button('Override verdict')).not.toBeNull();
    cleanup();
    mount({
      ...failed,
      verdict: 'false_positive',
      resolution: { resolved_via: 'manual', resolved_by: 'analyst1', original_verdict: 'untriaged', resolved_at: '2026-01-02T10:00:00' },
    });
    expect(button('Override verdict')).not.toBeNull();
    expect(button('Set a verdict')).toBeNull();
  });
});

describe('CI-37: the count under a cut list of the Host context', () => {
  const sig = (label: string) => ({ time: '', label, tone: 'low' as const, w: 50, sev: '2x' });
  const six = Array.from({ length: 6 }, (_, i) => sig(`ET INFO Example ${i}`));
  const lines = () => screen.queryAllByTestId('host-context-cut').map((el) => el.textContent);

  it('states the shown count and the total beside the list that is cut', () => {
    mount({
      hostContexts: [
        {
          ip: '192.0.2.10',
          end: 'source',
          asSource: six,
          asDestination: [sig('ET SCAN Example')],
          hostSignalsTotal: { asSource: 12, asDestination: 1 },
        },
      ],
    });
    expect(lines()).toEqual(['The list shows 6 of 12 rules.']);
  });

  it('states it on the list of both ends', () => {
    mount({ hostContext: six, hostSignalsTotal: 9 });
    expect(lines()).toEqual(['The list shows 6 of 9 rules.']);
  });

  it('NEGATIVE CONTROL: a whole list and an older server show no line', () => {
    mount({ hostContext: six, hostSignalsTotal: 6 });
    expect(lines()).toEqual([]);
    cleanup();
    mount({ hostContext: six });
    expect(lines()).toEqual([]);
  });
});

describe('CI-28: the Dismiss of a failed investigation names its object', () => {
  it('reads "Dismiss this investigation"', () => {
    mount({ status: 'error', verdict: 'untriaged' });
    expect(screen.getByRole('button', { name: 'Dismiss this investigation' })).toBeEnabled();
    expect(screen.queryByRole('button', { name: 'Dismiss' })).toBeNull();
  });
});

describe('CI-36: an analyst verdict on an investigation that failed', () => {
  const card = (tag: 'ack' | 'escalate', title: string) =>
    ({ id: 'a0', tag, title, rationale: 'analyst1 set the verdict.', applied: false, waits: false }) as unknown as Inv['actions'][number];
  const set = (over: Partial<Inv> = {}): Partial<Inv> => ({
    status: 'error',
    verdict: 'false_positive',
    conf: 1,
    rationale: 'Verdict set by analyst1: The scanner is ours.',
    summary: [{ t: 'text', v: '' }],
    actions: [card('ack', 'Acknowledge the alert')],
    resolution: {
      resolved_via: 'manual',
      resolved_by: 'analyst1',
      original_verdict: null,
      resolved_at: '2026-01-02T10:00:00',
    } as unknown as Inv['resolution'],
    ...over,
  });
  const strip = (key: string) => screen.getByTestId(`flow-step-${key}`);

  it.each(['page', 'drawer'] as const)('states the verdict, the reason and the receipt in the %s', (layout) => {
    mount(set(), layout);
    const answer = screen.getByTestId('investigation-answer');
    expect(screen.getByTestId('verdict-source').textContent).toBe('Analyst verdict');
    expect(answer.querySelector('[data-verdict="false_positive"]')).not.toBeNull();
    expect(screen.getByTestId('verdict-headline').textContent).toBe('The scanner is ours.');
    expect(screen.getByTestId('override-receipt').textContent).toContain('analyst1 set the verdict to false positive.');
    expect(screen.getByTestId('override-receipt').textContent).not.toContain('The verdict before');
    expect(screen.getByTestId('override-change-hint')).toBeTruthy();
    // The error run holds no text of soc-ai, so no empty fold shows.
    expect(screen.queryByTestId('pre-override-summary')).toBeNull();
  });

  it.each([
    ['error', 'soc-ai reached no verdict.'],
    ['cancelled', 'soc-ai reached no verdict. A person cancelled this investigation before it finished.'],
    ['interrupted', 'soc-ai reached no verdict. The service restarted during the investigation.'],
  ])('keeps the failure under the verdict after the status %s', (status, words) => {
    mount(set({ status } as unknown as Partial<Inv>));
    const failure = screen.getByTestId('failed-run-card');
    expect(failure.textContent).toContain(words);
    expect(failure.textContent).not.toMatch(/There is no verdict|to get a verdict/);
    const answer = screen.getByTestId('investigation-answer');
    expect(answer.compareDocumentPosition(failure) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('marks the verdict step as done, and no step reads "no verdict"', () => {
    mount(set());
    expect(strip('verdict')).toHaveAttribute('data-state', 'done');
    expect(strip('verdict').textContent).toContain('false positive');
    expect(strip('investigation').textContent).toContain('did not finish');
    expect(screen.getByTestId('investigation-brief').textContent).not.toContain('Investigation no verdict');
  });

  it('shows the actions that the verdict set', () => {
    mount(set());
    expect(screen.getByTestId('recommended-actions')).toBeTruthy();
    expect(screen.getByTestId('action-card-0')).toBeTruthy();
  });

  it('states the close of a verdict that is not settled one time', () => {
    mount(set({ verdict: 'needs_more_info', actions: [], canCloseNoVerdict: true }));
    expect(screen.getByTestId('analyst-close')).toBeTruthy();
    expect(screen.getAllByRole('button', { name: /Close with no verdict/ })).toHaveLength(1);
  });

  it('is a record when a newer investigation replaced it', () => {
    mount(set({ supersededBy: 'INV-2' }));
    expect(screen.getByTestId('earlier-verdict').textContent).toBe('Earlier verdict: false positive');
    expect(screen.getByTestId('superseded-open-newer')).toBeTruthy();
    expect(screen.queryByTestId('superseded-by')).toBeNull();
    expect(screen.getByRole('button', { name: 'Override verdict' })).toBeDisabled();
  });

  it('NEGATIVE CONTROL: with no analyst verdict the page states no verdict and no action', () => {
    mount({ status: 'error', verdict: 'untriaged', actions: [card('ack', 'Acknowledge the alert')] });
    expect(screen.queryByTestId('verdict-source')).toBeNull();
    expect(screen.queryByTestId('override-receipt')).toBeNull();
    expect(screen.queryByTestId('recommended-actions')).toBeNull();
    expect(strip('investigation').textContent).toContain('no verdict');
  });

  it('NEGATIVE CONTROL: a failed investigation that holds a verdict of soc-ai shows none', () => {
    mount({ status: 'error', verdict: 'true_positive' });
    expect(screen.queryByTestId('verdict-source')).toBeNull();
    expect(strip('verdict')).toHaveAttribute('data-state', 'next');
  });

  it('offers each verdict in the dialog when no verdict stands', () => {
    mount({ verdict: 'needs_more_info', fallback: { hint: 'x' } } as unknown as Partial<Inv>);
    fireEvent.click(screen.getByRole('button', { name: 'Set a verdict' }));
    const options = within(screen.getByRole('dialog')).getAllByRole('option').slice(1);
    expect(options.map((o) => o.textContent)).toEqual(['True positive', 'False positive', 'Needs more info']);
    options.forEach((o) => expect(o).toBeEnabled());
  });
});

describe('CI-36: an investigation that failed after its report keeps the verdict of soc-ai', () => {
  const text = [{ t: 'text', v: 'The model wrote this text.' }] as Inv['summary'];
  const kept = (over: object = {}) =>
    ({ status: 'error', verdict: 'needs_more_info', summary: text, ...over }) as Partial<Inv>;
  const by = (original: string | null, over: object = {}) =>
    kept({
      verdict: 'false_positive',
      rationale: 'Verdict set by analyst1: The scanner is ours.',
      resolution: { resolved_via: 'manual', resolved_by: 'analyst1', original_verdict: original, resolved_at: '2026-01-02T10:00:00' },
      ...over,
    });
  const card = () => screen.getByTestId('failed-run-card').textContent ?? '';
  const NONE = /no verdict|before it reached a verdict|before a verdict|get a verdict/;

  it.each(['error', 'cancelled', 'interrupted'])('keeps "Override verdict" and its dialog after the status %s', (status) => {
    mount(kept({ status }));
    expect(screen.queryByRole('button', { name: 'Set a verdict' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Override verdict' }));
    const dialog = screen.getByRole('dialog', { name: 'Override verdict' });
    expect(within(dialog).getByTestId('override-note').textContent).toMatch(/^This override replaces the current verdict/);
    expect(within(dialog).getByRole('option', { name: 'Needs more info (the current verdict)' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Confirm override' })).toBeTruthy();
  });

  it.each([
    ['error', {}, 'The investigation failed after its report. The verdict of the report is needs more info.'],
    ['cancelled', {}, 'The investigation stopped after its report. The verdict of the report is needs more info.'],
    ['interrupted', {}, 'The investigation stopped after its report. The verdict of the report is needs more info.'],
    ['error', { supersededBy: 'INV-2' }, 'The investigation failed after its report. The verdict of the report is needs more info.'],
    ['error', { failure: { cause: 'x', kind: 'gateway' } }, 'Investigate again when the gateway answers again.'],
    ['error', { failure: { cause: 'x', kind: 'other' } }, 'Investigate again to get a new verdict.'],
    ['error', { failure: { cause: 'x', permanent: true } }, 'A new investigation cannot change the recorded cause.'],
  ])('states the verdict of the report after the status %s with %j', (status, over, words) => {
    mount(kept({ status, ...over }));
    expect(card()).toContain(words);
    expect(card()).toContain('after its report. The verdict of the report is needs more info.');
    expect(card()).not.toMatch(NONE);
    expect(screen.getByTestId('flow-step-investigation').textContent).toContain('did not finish');
    expect(screen.getByTestId('flow-step-verdict').textContent).toContain('needs more info');
  });

  it.each(['stopped', 'time_limit'])('shows no hint that denies the verdict for the cause %s', (kind) => {
    mount(kept({ failure: { cause: 'x', kind, hint: 'This investigation stopped before a verdict.' } }));
    fireEvent.click(screen.getByRole('button', { name: 'Show the technical detail' }));
    expect(screen.getByTestId('failure-cause')).toBeTruthy();
    expect(card()).not.toMatch(NONE);
  });

  it.each([
    ['error', 'The investigation failed after its report.'],
    ['cancelled', 'The investigation stopped after its report.'],
    ['interrupted', 'The investigation stopped after its report.'],
  ])('says so on the failure card after an override, with the status %s', (status, words) => {
    mount(by('needs_more_info', { status }));
    expect(card()).toContain(words);
    expect(card()).not.toMatch(NONE);
    expect(screen.getByTestId('override-receipt').textContent).toContain('The verdict before was needs more info.');
    expect(screen.getByTestId('pre-override-summary')).toBeTruthy();
  });

  it('offers the close with no verdict one time, on the failure card', () => {
    mount(kept({ canCloseNoVerdict: true }));
    const closes = screen.getAllByRole('button', { name: 'Close with no verdict' });
    expect(closes).toHaveLength(1);
    expect(screen.getByTestId('failed-run-card').contains(closes[0])).toBe(true);
    cleanup();
    mount(kept({ status: 'complete', canCloseNoVerdict: true }));
    expect(screen.getAllByRole('button', { name: 'Close with no verdict' })).toHaveLength(1);
  });

  it('shows no hint to get a verdict beside the verdict of an analyst', () => {
    const hint = 'This investigation stopped before a verdict. Re-run it to get a verdict.';
    mount(by(null, { summary: [], failure: { cause: 'x', kind: 'stopped', hint } }));
    fireEvent.click(screen.getByRole('button', { name: 'Show the technical detail' }));
    expect(screen.getByTestId('failure-cause')).toBeTruthy();
    expect(card()).not.toContain('get a verdict');
  });

  // The second override stores the verdict of the first as the original one.
  it('NEGATIVE CONTROL: two overrides of an investigation with no report', () => {
    mount(by('true_positive', { summary: [{ t: 'text', v: '' }] }));
    expect(card()).toContain('soc-ai reached no verdict.');
    expect(card()).not.toContain('after its report');
  });

  it('NEGATIVE CONTROL: the report of a pipeline error is no verdict', () => {
    const v = 'Synth-first pipeline fallback: synth raised ValueError.';
    mount(kept({ fallback: { provenance: 'pipeline_fallback', hint: 'x' } }));
    expect(screen.getByRole('button', { name: 'Set a verdict' })).toBeTruthy();
    expect(card()).not.toContain('after its report');
    cleanup();
    mount(by('needs_more_info', { summary: [{ t: 'text', v }] }));
    expect(card()).toContain('soc-ai reached no verdict.');
  });
});

describe('CI-12: a found citation has the bright look', () => {
  it('draws each found chip in one tone, and a chip that is not found dim', () => {
    mount({
      citations: [
        cite('classtype=trojan-activity', 'other', true),
        cite('alert.rule_name', 'path', true),
        cite('t_enrich_ip', 'tool', true),
        cite('classtype=other', 'other', false),
      ],
    } as Partial<Inv>);
    const box = screen.getByTestId('cited-evidence');
    const missing = screen.getByTestId('unresolved-citations');
    const chips = [...box.querySelectorAll('[data-testid^="cited-"]')];
    const found = chips.filter((c) => !missing.contains(c));
    expect(found).toHaveLength(3);
    found.forEach((c) => expect(c.className).toMatch(/(^| )text-text-2( |$)/));
    chips.filter((c) => missing.contains(c)).forEach((c) => expect(c.className).toContain('text-faint'));
  });
});
