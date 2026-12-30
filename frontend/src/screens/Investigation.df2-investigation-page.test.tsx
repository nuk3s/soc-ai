// The investigation page and drawer, second repair wave of the visual dogfood.
// Each group names its finding.
import { cleanup, screen, within } from '@testing-library/react';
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

import { FlowStrip } from '../components/FlowStrip';
import { renderOpen as render } from '../test/openFolds';
import { Investigation, stepTitle } from './Investigation';

const inv = (over: object = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET SCAN Example Scan in Progress',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '192.0.2.20',
    sev: 'high',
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
  }) as unknown as Inv;

const LAYOUTS = ['page', 'drawer'] as const;
type Layout = (typeof LAYOUTS)[number];
const mount = (over: object = {}, layout: Layout = 'page') =>
  render(
    <MemoryRouter>
      <Investigation inv={inv(over)} layout={layout} />
    </MemoryRouter>,
  );
const headings = () => screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent);
const again = () => screen.queryAllByRole('button', { name: 'Investigate again' });
const cancelled = { status: 'cancelled', verdict: 'untriaged', summary: [], rationale: '' };
const error = { ...cancelled, status: 'error' };
const byAnalyst = {
  verdict: 'false_positive',
  rationale: 'Verdict set by analyst1: The scanner is ours.',
  resolution: { resolved_via: 'manual', resolved_by: 'analyst1', original_verdict: null, resolved_at: '2026-01-02T10:00:00' },
};
const PERSON = 'A person cancelled this investigation before it finished.';

afterEach(cleanup);

describe('CI2-03: a cancelled investigation states one cause', () => {
  it.each([
    ['an alert', cancelled, `${PERSON} Investigate again to get a verdict.`],
    [
      'a finding with no finding to investigate again',
      { ...cancelled, kind: 'hunt', huntId: 'H-1' },
      `${PERSON} Open an investigation on it again from its hunt.`,
    ],
    ['an analyst verdict', { ...cancelled, ...byAnalyst }, `soc-ai reached no verdict. ${PERSON}`],
    [
      'a report that stands',
      { ...cancelled, verdict: 'needs_more_info', summary: [{ t: 'text', v: 'A report.' }] },
      `The verdict of the report is needs more info. ${PERSON}`,
    ],
  ])('after a cancel of %s', (_what, over, words) => {
    mount(over);
    const card = screen.getByTestId('failed-run-card').textContent ?? '';
    expect(card).toContain(words);
    expect(card).not.toMatch(/restart|operator/);
  });

  it('NEGATIVE CONTROL: a restart names the restart and no person', () => {
    mount({ ...cancelled, status: 'interrupted' });
    const card = screen.getByTestId('failed-run-card').textContent ?? '';
    expect(card).toContain('The service restarted during the investigation.');
    expect(card).not.toContain('person');
  });
});

describe('AL2-13: an investigation that did not finish', () => {
  it.each([
    ['error', error, 'page'],
    ['cancelled', cancelled, 'drawer'],
    ['interrupted', { ...cancelled, status: 'interrupted' }, 'page'],
    ['error with an analyst verdict', { ...error, ...byAnalyst }, 'drawer'],
  ] as const)('has the heading "Result" with the status %s', (_what, over, layout) => {
    mount(over, layout);
    expect(headings()).toContain('Result');
    expect(headings()).not.toContain('soc-ai verdict');
  });

  it.each(LAYOUTS)('has one "Investigate again" button in the %s', (layout) => {
    mount(error, layout);
    expect(again()).toHaveLength(1);
    expect(screen.getByTestId('failed-run-card')).toContainElement(again()[0]);
  });

  it.each([
    ['a later investigation', { ...error, supersededBy: 'INV-2' }],
    ['a cause that stays', { ...error, failure: { cause: 'x', hint: null, permanent: true } }],
  ])('NEGATIVE CONTROL: the toolbar keeps the button when the card has none, for %s', (_what, over) => {
    mount(over);
    expect(within(screen.getByTestId('failed-run-card')).queryByRole('button', { name: 'Investigate again' })).toBeNull();
    expect(within(screen.getByTestId('verdict-toolbar')).getByRole('button', { name: 'Investigate again' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a complete investigation keeps its heading and its button', () => {
    mount();
    expect(headings()).toContain('soc-ai verdict');
    expect(within(screen.getByTestId('verdict-toolbar')).getByRole('button', { name: 'Investigate again' })).toBeTruthy();
  });
});

describe('CI2-15: the arrow of the step bar', () => {
  it('ends each step but the last, so no line starts with an arrow', () => {
    render(
      <MemoryRouter>
        <FlowStrip
          steps={[
            { key: 'a', label: 'Alert', state: 'done' },
            { key: 'b', label: 'Investigation', state: 'current' },
            { key: 'c', label: 'Action', state: 'not_yet' },
          ]}
        />
      </MemoryRouter>,
    );
    const steps = screen.getAllByRole('listitem');
    const arrow = (li: Element) => li.querySelector(':scope > svg');
    expect(steps.map((li) => arrow(li) !== null)).toEqual([true, true, false]);
    for (const li of steps.slice(0, 2)) expect(li.lastElementChild).toBe(arrow(li));
  });
});

describe('AL-31: the heading of the block above the answer', () => {
  it.each(LAYOUTS)('names the alert when the block holds the facts of the alert only, in the %s', (layout) => {
    mount({}, layout);
    expect(headings()[0]).toBe('The alert');
    expect(screen.getByTestId('verdict-context')).toBeTruthy();
  });

  it.each([
    ['a hunt', { kind: 'hunt', huntId: 'H-1' }],
    ['a hunt subject', { subject: { type: 'hunt', hunt_id: 'H-1', objective: 'Find the scan.', finding_ordinals: [] } }],
  ])('NEGATIVE CONTROL: %s keeps "Why soc-ai investigated"', (_what, over) => {
    mount(over);
    expect(headings()[0]).toBe('Why soc-ai investigated');
  });
});

describe('AL-12: the title of the verdict step', () => {
  it('states the verdict one time beside the group "Verdict"', () => {
    expect(stepTitle({ title: 'Verdict: true positive (0.83)' })).toBe('True positive (0.83)');
  });

  it.each(['Verdict vote: 2 of 3', 'Verdict downgraded: no evidence', 'Verdict'])('NEGATIVE CONTROL: keeps "%s"', (title) => {
    expect(stepTitle({ title })).toBe(title);
  });
});

describe('CI-50: an investigation in progress', () => {
  const step = { id: 'e1', group: 'Decision', title: 'Loaded', time: '', detail: '' };
  const live = { status: 'investigating', verdict: 'untriaged', elapsedSec: 6, timeline: [step] };
  const head = () => screen.getByText('Investigation timeline').closest('[data-tour]')!.querySelector('h2')!.parentElement!.textContent;

  it('states the step count and no time in the head of the timeline', () => {
    mount(live);
    expect(head()).toContain('1 step');
    expect(head()).not.toMatch(/\d+s|\u00b7/);
  });

  it.each([
    ['drawer', 'You can close this drawer. The bell lists the investigation when it ends.'],
    ['page', 'You can close this page. The bell lists the investigation when it ends.'],
  ] as const)('names the %s that the analyst can close', (layout, words) => {
    mount(live, layout);
    expect(screen.getByTestId('running-estimate').textContent).toContain(words);
  });

  it('NEGATIVE CONTROL: a complete investigation keeps its time', () => {
    mount({ timeline: [step] });
    expect(head()).toContain('1 step \u00b7 1m 5s');
  });
});

describe('CI2-10 and P-16: one name for the alerts of a rule', () => {
  const sig = (label: string) => ({ time: '', label, tone: 'low', w: 50, sev: '2x' });

  it('counts rules in the Host context', () => {
    mount({ hostContext: [sig('ET INFO Example 1'), sig('ET INFO Example 2')], hostSignalsTotal: 12, hostContextWindowHours: 24 });
    expect(screen.getByTestId('host-context-cut').textContent).toBe('The list shows 2 of 12 rules.');
    expect(document.body.textContent).not.toContain('alert type');
  });

  it('names the count of the rule in the alert details', () => {
    mount({
      hostContextWindowHours: 24,
      alert: { rule: 'ET X', src: '192.0.2.20:5', dst: '192.0.2.40:445', proto: 'TCP', action: 'allowed', time: '', count: 3 },
    });
    expect(screen.getByText('alerts of this rule')).toBeTruthy();
    expect(screen.getByText('3 on either machine within 24 hours of this alert')).toBeTruthy();
    expect(screen.queryByText('rule fires')).toBeNull();
  });
});

describe('CI-42: the block that the page puts after the brief', () => {
  it('stands after the brief and before the rest of the page', () => {
    render(
      <MemoryRouter>
        <Investigation inv={inv()} layout="page" afterBrief={<p data-testid="slot">x</p>} />
      </MemoryRouter>,
    );
    const slot = screen.getByTestId('slot');
    const after = (a: Element, b: Element) => Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    expect(after(screen.getByTestId('investigation-brief'), slot)).toBe(true);
    expect(screen.getByTestId('investigation-brief').contains(slot)).toBe(false);
    expect(after(slot, screen.getByTestId('investigation-column'))).toBe(true);
  });
});
