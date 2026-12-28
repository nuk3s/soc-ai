// The brief of an investigation (design system, 2026-12-05: system-5,
// triage-4, triage-7).
//
// Three framed blocks and a row of four equal buttons stood before the
// answer, the title showed three times, and no control said what waited on
// the analyst. The page and the drawer now open with one brief: why the
// investigation exists, the answer with its confidence and evidence in the
// right column, and what waits on the analyst. The flow strip closes it.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { Investigation, analystNote, investigationTypeWords } from './Investigation';

const base = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: 'ET EXPLOIT Example Upload Request',
  kind: 'suricata',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  sev: 'high',
  verdict: 'true_positive',
  conf: 0.85,
  rationale: 'ws-1 uploaded a web shell to 198.51.100.7.',
  summary: [{ t: 'text', v: 'ws-1 uploaded a web shell to 198.51.100.7. The server answered 200.' }],
  status: 'complete',
  elapsedLabel: '4m 5s',
  actions: [
    {
      id: 'a0',
      tag: 'escalate',
      title: 'Escalate to case',
      detail: 'The upload succeeded.',
      status: 'pending',
      executable: true,
      waits: true,
    },
  ],
  openQuestions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
} as unknown as Inv;

const mount = (inv: Inv, layout: 'page' | 'drawer' = 'page') =>
  render(
    <MemoryRouter>
      <Investigation inv={inv} layout={layout} />
    </MemoryRouter>,
  );

const follows = (first: Element, second: Element) =>
  Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);

describe('the brief of an investigation', () => {
  it.each(['page', 'drawer'] as const)('opens with one frame and one title in the %s', (layout) => {
    mount(base, layout);
    const brief = screen.getByTestId('investigation-brief');
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(within(brief).getByRole('heading', { level: 1 }).textContent).toBe(base.name);
    // Why, then the answer, then what waits on the analyst, then the trail.
    const why = screen.getByTestId('investigation-why');
    const answer = screen.getByTestId('investigation-answer');
    const waits = screen.getByTestId('investigation-waits');
    expect(follows(why, answer)).toBe(true);
    expect(follows(answer, waits)).toBe(true);
    expect(follows(waits, screen.getByTestId('flow-strip'))).toBe(true);
    expect(brief.contains(screen.getByTestId('flow-strip'))).toBe(true);
  });

  // Panel 1.6.2, U2: the whole summary stood above the action in the narrow
  // drawer, so the action sat at the bottom edge of the window.
  describe('the place of the summary', () => {
    const long = {
      ...base,
      gateSummary: 'The verdict passed the evidence check.',
      validatorNote: 'The check lowered the confidence.',
    } as unknown as Inv;

    it('stands below the action in the drawer, with the validator note', () => {
      mount(long, 'drawer');
      const waits = screen.getByTestId('investigation-waits');
      expect(follows(screen.getByTestId('verdict-headline'), waits)).toBe(true);
      const summary = screen.getByTestId('investigation-summary');
      expect(within(summary).getByText('Summary')).toBeInTheDocument();
      expect(within(summary).getByTestId('verdict-body')).toHaveTextContent('The server answered 200.');
      expect(within(summary).getByTestId('validator-note')).toBeInTheDocument();
      expect(follows(waits, summary)).toBe(true);
      expect(follows(summary, screen.getByTestId('confidence-word'))).toBe(true);
      expect(screen.getAllByTestId('verdict-body')).toHaveLength(1);
    });

    it('keeps the limits of the verdict above the action in the drawer', () => {
      mount(
        {
          ...long,
          citations: [{ kind: 'path', text: 'alert.x', target: 'alert.x', resolved: false }],
        } as unknown as Inv,
        'drawer',
      );
      expect(follows(screen.getByTestId('headline-unresolved'), screen.getByTestId('investigation-waits'))).toBe(true);
    });

    // NEGATIVE CONTROLS.
    it('stays in the answer on the page', () => {
      mount(long, 'page');
      expect(screen.getByTestId('investigation-answer').contains(screen.getByTestId('verdict-body'))).toBe(true);
      expect(screen.queryByTestId('investigation-summary')).toBeNull();
    });

    it('stays above the action in the drawer when the investigation has no headline', () => {
      mount({ ...long, rationale: '', summary: [{ t: 'cite', n: 1 }, { t: 'text', v: 'x' }] } as unknown as Inv, 'drawer');
      expect(screen.queryByTestId('verdict-headline')).toBeNull();
      expect(screen.getByTestId('investigation-answer').contains(screen.getByTestId('verdict-body'))).toBe(true);
    });
  });

  // Panel of 1.6.2, L15: the labels of the brief were no headings, so a
  // screen reader could not jump to the answer.
  it.each([
    ['complete', ['Why soc-ai investigated', 'soc-ai verdict', 'What waits on you', 'Confidence', 'Cited evidence']],
    ['error', ['Why soc-ai investigated', 'soc-ai verdict']],
  ])('draws each label of the brief as a level 2 heading, status %s', (status, labels) => {
    mount({
      ...base,
      status,
      citations: [{ kind: 'id', text: 'doc-1', target: 'doc-1', resolved: true }],
    } as unknown as Inv);
    const brief = within(screen.getByTestId('investigation-brief'));
    const heads = brief.getAllByRole('heading', { level: 2 }).map((h) => h.textContent);
    for (const label of labels) expect(heads).toContain(label);
    expect(brief.getAllByRole('heading', { level: 1 })).toHaveLength(1);
  });

  it('puts the confidence and the cited evidence beside the answer', () => {
    mount({ ...base, citations: [{ kind: 'id', text: 'doc-1', target: 'doc-1', resolved: true }] } as unknown as Inv);
    const aside = screen.getByTestId('investigation-aside');
    expect(within(aside).getByTestId('confidence-word').textContent).toBe('High confidence');
    expect(aside.contains(screen.getByTestId('cited-evidence'))).toBe(true);
  });

  it('holds no row of equal buttons before the answer: one quiet group and a menu', () => {
    mount(base);
    const toolbar = screen.getByTestId('verdict-toolbar');
    const buttons = within(toolbar).getAllByRole('button');
    expect(buttons.map((b) => b.getAttribute('aria-label') ?? b.textContent)).toEqual([
      'Override verdict',
      'Investigate again',
      'More actions',
    ]);
    expect(buttons.slice(0, 2).every((b) => b.getAttribute('data-variant') === 'quiet')).toBe(true);
    expect(screen.queryByRole('button', { name: /Export decision record/ })).toBeNull();
    fireEvent.click(screen.getByTestId('investigation-more'));
    const menu = screen.getByRole('menu', { name: 'More actions' });
    expect(within(menu).getAllByRole('menuitem').map((m) => m.textContent)).toEqual([
      'Record authorized activity',
      'Export decision record',
      'Copy the investigation idINV-1',
    ]);
  });

  it('wears the red rail of a threat and the amber wash of a wait', () => {
    mount(base);
    expect(screen.getByTestId('investigation-brief').getAttribute('data-tone')).toBe('threat');
    const waits = screen.getByTestId('investigation-waits').firstElementChild as HTMLElement;
    expect(waits.getAttribute('data-waits')).toBe('true');
    expect(waits.className).toContain('bg-warn/[0.06]');
    expect(screen.getByTestId('investigation-waits').textContent).toContain('1 action waits on you');
  });

  // NEGATIVE CONTROL. A false positive whose one action is done waits on no
  // one: a neutral rail, no wash, and the count says so.
  it('states that nothing waits when no step is open', () => {
    mount({
      ...base,
      verdict: 'false_positive',
      actions: [{ ...base.actions[0], tag: 'ack', title: 'Acknowledge alert', applied: true, waits: false }],
    } as unknown as Inv);
    expect(screen.getByTestId('investigation-brief').getAttribute('data-tone')).toBe('neutral');
    const waits = screen.getByTestId('investigation-waits').firstElementChild as HTMLElement;
    expect(waits.getAttribute('data-waits')).toBe('false');
    expect(screen.getByTestId('investigation-waits').textContent).toContain('Nothing waits on you.');
  });

  // Review N4: the escalate of the rule sat under "Nothing waits on you."
  // and read as a wait. It now has its own label after the block.
  it('puts a write of the drawer under Other actions, after what waits', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={{ ...base, kind: 'hunt', verdict: 'false_positive', actions: [] } as unknown as Inv}
          layout="drawer"
          waitsExtra={<button type="button">Open cases</button>}
        />
      </MemoryRouter>,
    );
    expect(screen.getByRole('heading', { level: 2, name: 'Other actions' })).toBeInTheDocument();
    const nothing = screen.getByTestId('nothing-waits');
    const other = screen.getByTestId('other-actions');
    expect(other.textContent).toBe('Other actionsOpen cases');
    expect(nothing.parentElement!.contains(other)).toBe(false);
    expect(follows(nothing, other)).toBe(true);
  });

  it('says "Nothing waits on you" when the brief holds no step at all', () => {
    mount({ ...base, kind: 'hunt', verdict: 'false_positive', actions: [] } as unknown as Inv);
    expect(screen.getByTestId('nothing-waits').textContent).toBe('Nothing waits on you.');
  });

  it('puts the toolbar of the drawer in the body of the brief, where it wraps', () => {
    mount(base, 'drawer');
    const toolbar = screen.getByTestId('verdict-toolbar');
    expect(toolbar.className).toContain('flex-wrap');
    expect(screen.getByTestId('investigation-brief').querySelector('h1')!.parentElement!.parentElement!.contains(toolbar)).toBe(
      false,
    );
  });
});

describe('the words of the brief', () => {
  it('takes the words "Verdict set by" off the note of an analyst', () => {
    expect(analystNote('Verdict set by alice: PCAP shows exfiltration.', 'alice')).toBe('PCAP shows exfiltration.');
    expect(analystNote('Verdict set by j.chen: a known scanner.', 'j.chen')).toBe('A known scanner.');
    expect(analystNote('Verdict set by alice.', 'alice')).toBeNull();
    // NEGATIVE CONTROL: a note in other words stays whole.
    expect(analystNote('The owner approved the scanner.', 'alice')).toBe('The owner approved the scanner.');
  });

  it('names the type of the investigation in words', () => {
    expect(investigationTypeWords('suricata', false)).toBe('Investigation of a Suricata alert');
    expect(investigationTypeWords('hunt', true)).toBe('Investigation of a hunt finding');
    expect(investigationTypeWords('alert', false)).toBe('Investigation of an alert');
  });
});
