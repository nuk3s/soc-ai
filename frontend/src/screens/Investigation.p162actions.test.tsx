// Lane investigation-actions: what waits on the analyst, and the words of the
// investigation page (CI-29, WK-05, CI-30, CI-17, HHC-14, CI-10).
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationCampaign } from '../lib/api';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  getDismissScope: vi.fn().mockResolvedValue({ leaves: [] }),
}));

import { Investigation } from './Investigation';

const NOTHING = 'Nothing waits on you.';
const NO_CASE = 'This investigation opened no Security Onion case. Escalate the alert first.';
const META = { model: 'm', ranBy: 'avery', ranAt: '2026-01-02T20:18:00+00:00', eventAt: '', toolCalls: 3, pivots: 0 };

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET WEB_SERVER Example upload',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.82,
    rationale: 'An upload.',
    summary: [{ t: 'text', v: 'An upload.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const LAYOUTS = ['page', 'drawer'] as const;
const mount = (over: Partial<Inv>, layout: (typeof LAYOUTS)[number] = 'page') =>
  render(
    <MemoryRouter>
      <Investigation inv={inv(over)} layout={layout} />
    </MemoryRouter>,
  );
const waits = () => screen.getByTestId('investigation-waits');

const escalate: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.', waits: true };
const comment: RecommendedAction = {
  id: 'a1',
  title: 'Add case comment',
  tag: 'comment',
  rationale: 'Record the port.',
  waits: false,
  blockedCode: 'no_case_for_comment',
  blockedReason: NO_CASE,
};

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
});

describe.each(LAYOUTS)('CI-29: a replaced investigation in the %s', (layout) => {
  const replaced: Partial<Inv> = {
    verdict: 'needs_more_info',
    supersededBy: 'INV-NEW',
    supersededRun: { id: 'INV-NEW', status: 'complete', verdict: 'true_positive', conf: 0.65 },
    openQuestions: ['Did the host run the dropped file?'],
    actions: [{ ...escalate, waits: false }],
  };

  it('has the heading of a record and no sentence on what waits', () => {
    mount(replaced, layout);
    expect(within(waits()).getByRole('heading', { level: 2, name: 'This page is a record' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'What waits on you' })).toBeNull();
    expect(waits().textContent).not.toContain('waits on you');
    // The heading states it, so the banner does not state it again.
    expect(waits().textContent!.split('This page is a record')).toHaveLength(2);
    // The card stays, with the reason of its lock.
    expect(screen.getByTestId('action-locked')).toBeInTheDocument();
  });

  it('keeps the recorded questions in a closed fold', () => {
    mount(replaced, layout);
    const fold = screen.getByTestId('open-questions');
    expect(fold.tagName).toBe('DETAILS');
    expect(fold).not.toHaveAttribute('open');
    expect(within(fold).getByText('Open questions of this record').tagName).toBe('SUMMARY');
    expect(within(fold).getByText('Did the host run the dropped file?')).not.toBeVisible();
  });

  it('states no decision of a rule or of a campaign that waits', () => {
    mount(
      {
        ...replaced,
        verdict: 'true_positive',
        ruleDecision: { count: 2, href: '/needs-you/rule/r' } as Inv['ruleDecision'],
        campaign: { id: 2, title: 't', status: 'open', stage: null, differs: false, decision: null },
      },
      layout,
    );
    expect(screen.queryByTestId('actions-rule-decision')).toBeNull();
    expect(screen.queryByTestId('decision-on-campaign')).toBeNull();
  });

  it('NEGATIVE CONTROL: the newest investigation keeps the heading and its open list', () => {
    mount({ ...replaced, supersededBy: null, supersededRun: null }, layout);
    expect(screen.getByRole('heading', { name: 'What waits on you' })).toBeInTheDocument();
    expect(screen.getByText('Did the host run the dropped file?')).toBeVisible();
  });
});

describe.each(LAYOUTS)('WK-05: a true positive in a campaign, in the %s', (layout) => {
  const campaign: InvestigationCampaign = {
    id: 2,
    title: '192.0.2.10 against 198.51.100.7',
    status: 'open',
    stage: 'attempt',
    differs: false,
    decision: null,
  };
  const locked: RecommendedAction = {
    ...escalate,
    waits: false,
    blockedCode: 'campaign',
    blockedReason: 'Open the case on the campaign.',
  };

  it('names the campaign that holds the decision one time, with its link', () => {
    mount({ actions: [locked], campaign }, layout);
    const line = screen.getByTestId('decision-on-campaign');
    expect(waits()).toContainElement(line);
    expect(line).toHaveTextContent('The decision is on campaign 2.');
    expect(within(line).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/2');
    expect(waits().textContent!.split('The decision is on campaign')).toHaveLength(2);
    expect(screen.queryByText(NOTHING)).toBeNull();
    // The fold of the locked action stays.
    expect(screen.getByTestId('locked-actions-fold')).toBeInTheDocument();
    // No empty block stands above the fold, and the tour finds the fold.
    expect(screen.queryByTestId('recommended-actions')).toBeNull();
    expect(screen.getByTestId('locked-actions-fold')).toHaveAttribute('data-tour', 'investigation-actions');
  });

  it('takes the place of the sentence of a block with no action', () => {
    mount({ kind: 'hunt', actions: [], campaign }, layout);
    expect(screen.getByTestId('decision-on-campaign')).toBeInTheDocument();
    expect(screen.queryByTestId('nothing-waits')).toBeNull();
    // With no action, the block holds no empty decision under the sentence.
    expect(screen.queryByTestId('investigation-decision')).toBeNull();
  });

  it.each([
    ['a closed campaign', { ...campaign, decision: 'closed' as const }],
    ['a campaign with a case', { ...campaign, decision: 'case' as const }],
    ['a merged campaign', { ...campaign, status: 'merged' as const }],
    ['an earlier server with no decision field', { ...campaign, decision: undefined }],
    ['no campaign', null],
  ])('NEGATIVE CONTROL: %s keeps the sentence', (_name, c) => {
    mount({ actions: [locked], campaign: c }, layout);
    expect(screen.queryByTestId('decision-on-campaign')).toBeNull();
    expect(screen.getByTestId('actions-head').textContent).toBe(NOTHING);
  });

  it('NEGATIVE CONTROL: an investigation that differs keeps its own count', () => {
    mount({ actions: [escalate], campaign: { ...campaign, differs: true } }, layout);
    expect(screen.queryByTestId('decision-on-campaign')).toBeNull();
    expect(screen.getByTestId('actions-head').textContent).toBe('1 action waits on you');
  });
});

describe('CI-30: the count and the cards of the block', () => {
  const head = () => screen.getByTestId('actions-head').textContent;

  it('counts a comment that waits on the case in a second sentence', () => {
    mount({ actions: [escalate, comment] });
    expect(head()).toBe('1 action waits on you. 1 more action follows the case.');
    expect(screen.getByTestId('action-escalate-first')).toBeInTheDocument();
  });

  it('writes the plural', () => {
    mount({ actions: [escalate, comment, { ...comment, id: 'a2' }] });
    expect(head()).toBe('1 action waits on you. 2 more actions follow the case.');
  });

  it('reads the same with a server that states no wait', () => {
    const { waits: _a, ...e } = escalate;
    const { waits: _b, ...c } = comment;
    mount({ actions: [e, c] });
    expect(head()).toBe('1 action waits on you. 1 more action follows the case.');
  });

  it('NEGATIVE CONTROL: one escalate alone keeps the present head', () => {
    mount({ actions: [escalate] });
    expect(head()).toBe('1 action waits on you');
  });

  it('NEGATIVE CONTROL: a comment that is dismissed, applied or in the count is not counted again', () => {
    mount({ actions: [escalate, { ...comment, dismissed: true }, { ...comment, id: 'a2', applied: true }] });
    expect(head()).toBe('1 action waits on you');
  });

  it('NEGATIVE CONTROL: a comment that the server counts is in the first sentence only', () => {
    mount({ actions: [escalate, { ...comment, waits: true }] });
    expect(head()).toBe('2 actions wait on you');
  });
});

describe('CI-17: the words of the page', () => {
  it('names a verdict with no tool call', () => {
    mount({ meta: { ...META, toolCalls: 0 } } as Partial<Inv>);
    expect(screen.getByText('No tool call')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('heuristic');
  });

  it('NEGATIVE CONTROL: a verdict with tool calls has no such chip', () => {
    mount({ meta: META, timeline: [{ id: 's1', group: 'Tool calls', title: 'Event search', detail: '', time: '' }] } as unknown as Partial<Inv>);
    expect(screen.queryByText('No tool call')).toBeNull();
  });

  it.each([
    ['auto-triage:scheduler', 'the automatic sweep'],
    ['auto-triage:oracle-retry', 'the Oracle retry'],
    ['auto-triage:avery', 'a sweep of avery'],
    ['backtest:avery', 'avery'],
    ['system:hunt', 'soc-ai'],
    ['campaign-hunt', 'soc-ai'],
    ['avery', 'avery'],
  ])('names the stored actor %s "%s" in the title line of the drawer', (ranBy, words) => {
    const { container } = mount({ meta: { ...META, ranBy } } as Partial<Inv>, 'drawer');
    expect(screen.getByText(`· started by ${words}`)).toBeInTheDocument();
    if (ranBy !== words) expect(container.textContent).not.toContain(ranBy);
  });
});

describe('HHC-14: the link of the hunt in the side panel', () => {
  const subject = {
    type: 'hunt' as const,
    hunt_id: '01HUNTABC000000000000000000',
    objective: 'Look for unusual contacts.\n\nRead zeek.conn first.',
    document_ids: ['doc-a', 'doc-b'],
  };
  const link = () =>
    within(screen.getByTestId('investigation-subject'))
      .getAllByRole('link')
      .find((a) => a.getAttribute('href') === `/hunts/${subject.hunt_id}`)!;

  it('names the hunt by the headline of its objective, with the id in the hover', () => {
    mount({ kind: 'hunt', subject } as Partial<Inv>);
    expect(link().textContent).toBe('Look for unusual contacts.');
    expect(link().title).toContain(subject.hunt_id);
    expect(link().className).not.toContain('font-mono');
  });

  it.each(['[lead 7]', '[campaign 3]'])('prints no stored mark %s in the link or in the closed panel', (mark) => {
    const objective = `${mark} Investigate 192.0.2.10. The lead formed from off hours.\nObservations:\n- active at 03:00`;
    mount({ kind: 'hunt', subject: { ...subject, objective } } as Partial<Inv>);
    expect(link().textContent).toBe('Investigate 192.0.2.10. The lead formed from off hours.');
    const panel = screen.getByTestId('investigation-subject').parentElement!;
    fireEvent.click(within(panel).getByRole('button', { name: /Subject: hunt/ }));
    expect(screen.queryByTestId('investigation-subject')).toBeNull();
    expect(panel.textContent).toContain('Investigate 192.0.2.10.');
    expect(panel.textContent).not.toContain(mark);
  });

  it('counts events', () => {
    mount({ kind: 'hunt', subject } as Partial<Inv>);
    expect(screen.getByTestId('subject-documents').textContent).toBe('2 events');
  });

  it('NEGATIVE CONTROL: a hunt with no objective reads as its id', () => {
    mount({ kind: 'hunt', subject: { ...subject, objective: undefined } } as unknown as Partial<Inv>);
    expect(link().textContent).toBe(subject.hunt_id);
  });
});

describe('CI-10: the cases in the override dialog', () => {
  const openDialog = () => {
    fireEvent.click(screen.getAllByRole('button', { name: /Override verdict|Set a verdict/ })[0]);
    return screen.getByTestId('override-dialog');
  };
  const cases = [
    { id: 'case-77', url: 'https://so.example.test/#/case/case-77' },
    { id: 'case-78', url: null },
  ];

  it('states one line for each known case', () => {
    mount({ alertCases: cases, alertCasesComplete: true });
    const lines = within(openDialog()).getAllByTestId('override-case');
    expect(lines.map((l) => l.textContent)).toEqual([
      'The alert is on the case case-77. The override does not change the case.',
      'The alert is on the case case-78. The override does not change the case.',
    ]);
    expect(within(lines[0]).getByRole('link', { name: 'case-77' })).toHaveAttribute('href', cases[0].url);
  });

  it('claims no more than soc-ai knows when the grid did not confirm the list', () => {
    mount({ alertCases: [cases[1]], alertCasesComplete: false });
    expect(within(openDialog()).getByTestId('override-case').textContent).toBe(
      'soc-ai found the alert on the case case-78. The override does not change the case.',
    );
  });

  // The server can send no alertCases beside a done escalate. The escalate then
  // names its case on its own card only.
  const done: RecommendedAction = { ...escalate, waits: false, applied: true, case: cases[0] };
  const lineTexts = () => within(openDialog()).getAllByTestId('override-case').map((l) => l.textContent);

  it.each(LAYOUTS)('names the case of a done escalate of the %s, with its link', (layout) => {
    mount({ actions: [done], alertCases: [], alertCasesComplete: false }, layout);
    const line = within(openDialog()).getByTestId('override-case');
    expect(line.textContent).toBe('soc-ai recorded the alert on the case case-77. The override does not change the case.');
    expect(within(line).getByRole('link', { name: 'case-77' })).toHaveAttribute('href', cases[0].url);
  });

  it('states a case one time when the list and the escalate both name it', () => {
    mount({ actions: [done], alertCases: cases, alertCasesComplete: true });
    expect(lineTexts()).toEqual([
      'The alert is on the case case-77. The override does not change the case.',
      'The alert is on the case case-78. The override does not change the case.',
    ]);
  });

  it('writes "finding" for the investigation of a hunt finding', () => {
    mount({ kind: 'hunt', promotedKind: 'finding', actions: [done], alertCases: [] });
    expect(lineTexts()).toEqual([
      'soc-ai recorded the finding on the case case-77. The override does not change the case.',
    ]);
  });

  it('keeps the case of an escalate that an earlier verdict replaced', () => {
    mount({
      kind: 'hunt',
      promotedKind: 'finding',
      alertCases: [],
      earlierReceipts: [
        { action: 'escalated', by: 'avery', at: '2026-01-02T20:20:00+00:00', caseId: 'case-77' },
        { action: 'escalated', by: 'avery', at: '2026-01-02T20:21:00+00:00', caseId: 'case-77' },
        { action: 'commented', by: 'avery', at: '2026-01-02T20:22:00+00:00', caseId: 'case-90' },
        { action: 'escalated', by: 'avery', at: '2026-01-02T20:23:00+00:00', caseId: null },
      ],
    });
    expect(lineTexts()).toEqual([
      'soc-ai recorded the finding on the case case-77. The override does not change the case.',
    ]);
  });

  it('NEGATIVE CONTROL: no known case, no line', () => {
    mount({});
    expect(within(openDialog()).queryByTestId('override-case')).toBeNull();
  });

  it('NEGATIVE CONTROL: an open escalate, a done escalate with no case, and a comment give no line', () => {
    mount({
      actions: [
        { ...escalate, case: cases[0] },
        { ...done, id: 'a1', case: null },
        { ...comment, id: 'a2', applied: true, blockedCode: null, blockedReason: null, case: cases[1], caseFrom: 'campaign' },
      ],
    });
    expect(within(openDialog()).queryByTestId('override-case')).toBeNull();
  });
});
