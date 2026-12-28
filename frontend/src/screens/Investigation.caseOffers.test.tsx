// Panel 1.6.2, M8. After a case was open, the investigation page still
// offered "Escalate to case": on the card, on the bar "No automatic action"
// and in the chat. The page now names the case in that place.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

const chatScope = vi.hoisted(() => ({ onEscalate: undefined as (() => void) | undefined }));
vi.mock('../lib/chatScope', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatScope')>()),
  useChatScope: (reg: { investigation?: { onEscalate?: () => void } } | null) => {
    chatScope.onEscalate = reg?.investigation?.onEscalate;
  },
}));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  executeAction: vi.fn(),
  escalateGroup: vi.fn(),
  ackGroup: vi.fn(),
  dismissAction: vi.fn(),
  getAckGroupScope: vi.fn(),
}));

import { ackGroup, dismissAction, escalateGroup, executeAction, getAckGroupScope } from '../lib/api';
import { Investigation } from './Investigation';

const CASE = { id: 'case-7', url: 'https://so.example/#/case/case-7' };
const ESCALATE = 'Escalate to case';
const OPENS_A_CASE = /Escalate this alert group to open a Security Onion case\./;

const CAMPAIGN = {
  id: 7,
  title: 'actor-a against web-1',
  status: 'open' as const,
  stage: 'action' as const,
  stageMax: 'action' as const,
  members: 3,
  alertCount: 9,
  differs: false,
  observed: true,
  decision: null,
  decidedAt: null,
};

const inv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET TEST beacon',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.9,
    rationale: 'The beacon matches.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '4m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    fallback: null,
    ...over,
  }) as Inv;

const escalate = (over: Partial<RecommendedAction> = {}): RecommendedAction => ({
  id: 'a0',
  title: ESCALATE,
  tag: 'escalate',
  rationale: 'Bad.',
  waits: true,
  ...over,
});

const page = (i: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="page" />
    </MemoryRouter>,
  );
const pressEscalate = async () => {
  fireEvent.click(screen.getByRole('button', { name: ESCALATE }));
  fireEvent.click(screen.getByRole('button', { name: 'Confirm escalate' }));
  await screen.findByTestId('settled-msg');
};
const pressAcknowledge = async () => {
  const button = await screen.findByRole('button', { name: /^Acknowledge/ });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
  await waitFor(() => expect(screen.getByTestId('settled-msg')).toHaveTextContent(/^Acknowledged/));
};
const offer = () => screen.queryByRole('button', { name: ESCALATE });

beforeEach(() => {
  chatScope.onEscalate = undefined;
  vi.mocked(executeAction).mockReset();
  vi.mocked(escalateGroup).mockReset();
  vi.mocked(ackGroup).mockReset().mockResolvedValue({ acked: 1, failed: 0, total: 1, capped: false });
  vi.mocked(dismissAction).mockReset();
  vi.mocked(getAckGroupScope).mockReset().mockRejectedValue(new Error('no count'));
});

describe('the bar "No automatic action" of an alert on a case', () => {
  it('names the case in place of the escalate', () => {
    page(inv({ alertCases: [CASE], alertCasesComplete: true }));
    const bar = screen.getByTestId('settled-bar');
    expect(within(bar).getByTestId('action-cases')).toHaveTextContent('The alert is already on case case-7.');
    expect(within(bar).getByRole('link', { name: 'case-7' })).toHaveAttribute('href', CASE.url);
    expect(offer()).toBeNull();
    expect(bar.textContent).not.toMatch(OPENS_A_CASE);
    expect(chatScope.onEscalate).toBeUndefined();
  });

  it('states the decision of the campaign after its case is open', () => {
    page(inv({ campaign: { ...CAMPAIGN, decision: 'case', decidedAt: '2026-12-24T14:45:00Z' } }));
    const line = screen.getByTestId('settled-campaign');
    expect(line).toHaveTextContent('Part of the campaign actor-a against web-1.');
    expect(line).toHaveTextContent('The analyst opened a case for the campaign on 2026-12-24 14:45 UTC. No action waits.');
    expect(within(line).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/7');
    expect(offer()).toBeNull();
    expect(screen.getByTestId('settled-bar').textContent).not.toMatch(OPENS_A_CASE);
    expect(chatScope.onEscalate).toBeUndefined();
  });

  it('sends the analyst to the campaign while it has no decision', () => {
    page(inv({ campaign: CAMPAIGN }));
    expect(screen.getByTestId('settled-campaign')).toHaveTextContent('Open the case on the campaign.');
    expect(offer()).toBeNull();
  });

  it('names the case of the press that opened it, and offers no second one', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 1, failed: 0, total: 1, capped: false, cases: [CASE] });
    page(inv({}));
    fireEvent.click(screen.getByRole('button', { name: ESCALATE }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm escalate' }));
    expect(await screen.findByTestId('settled-msg')).toHaveTextContent('case-7');
    await waitFor(() => expect(offer()).toBeNull());
    expect(screen.getByTestId('settled-bar').textContent).not.toMatch(OPENS_A_CASE);
  });

  it('keeps the case of the press after an acknowledge, and offers no second one', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 1, failed: 0, total: 1, capped: false, cases: [CASE] });
    page(inv({}));
    await pressEscalate();
    // The message names the case, so the line of the bar does not name it twice.
    expect(screen.queryByTestId('settled-pressed-cases')).toBeNull();
    await pressAcknowledge();
    expect(offer()).toBeNull();
    expect(chatScope.onEscalate).toBeUndefined();
    const line = screen.getByTestId('settled-pressed-cases');
    expect(line).toHaveTextContent('Alerts of this rule are on case case-7.');
    expect(within(line).getByRole('link', { name: 'case-7' })).toHaveAttribute('href', CASE.url);
    expect(screen.getByTestId('settled-bar').textContent).not.toMatch(OPENS_A_CASE);
  });

  it('starts with no case of a press on the next investigation', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 1, failed: 0, total: 1, capped: false, cases: [CASE] });
    const at = (i: Inv) => (
      <MemoryRouter>
        <Investigation inv={i} layout="page" />
      </MemoryRouter>
    );
    const { rerender } = render(at(inv({})));
    await pressEscalate();
    rerender(at(inv({ id: 'INV-2' })));
    await waitFor(() => expect(offer()).toBeEnabled());
    expect(screen.queryByTestId('settled-pressed-cases')).toBeNull();
  });

  // The message of each press asks for a new press, so its button stays.
  it.each([
    ['a capped press', { escalated: 25, total: 40, capped: true, remaining: 15 }, /15 alerts left\. Press again to continue\./],
    ['a press with a freed claim', { escalated: 1, total: 2, capped: false, retry_now: 1 }, /Press Escalate again for it\./],
    [
      'a press with a held alert',
      { escalated: 1, total: 2, capped: false, unresolved: 1, held: 1, found_cases: ['case-9'] },
      /Then escalate again\./,
    ],
  ])('keeps the escalate after %s, also after an acknowledge', async (_name, answer, asks) => {
    vi.mocked(escalateGroup).mockResolvedValue({ failed: 0, cases: [CASE], ...answer });
    page(inv({}));
    await pressEscalate();
    expect(screen.getByTestId('settled-msg')).toHaveTextContent(asks);
    await waitFor(() => expect(offer()).toBeEnabled());
    await pressAcknowledge();
    expect(offer()).toBeEnabled();
    expect(screen.getByTestId('settled-pressed-cases')).toHaveTextContent('case-7');
  });

  it('keeps the escalate of a capped press when the page then reads the case of its alert', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 25, failed: 0, total: 40, capped: true, remaining: 15, cases: [CASE],
    });
    const at = (i: Inv) => (
      <MemoryRouter>
        <Investigation inv={i} layout="page" />
      </MemoryRouter>
    );
    const { rerender } = render(at(inv({})));
    await pressEscalate();
    rerender(at(inv({ alertCases: [CASE], alertCasesComplete: true })));
    expect(screen.getByTestId('settled-msg')).toHaveTextContent('Press again to continue.');
    await waitFor(() => expect(offer()).toBeEnabled());
  });

  it('names the cases of each press, and ends the offer when no alert is left', async () => {
    vi.mocked(escalateGroup)
      .mockResolvedValueOnce({ escalated: 25, failed: 0, total: 40, capped: true, remaining: 15, cases: [CASE] })
      .mockResolvedValueOnce({
        escalated: 15, failed: 0, total: 40, capped: false, cases: [{ id: 'case-8', url: null }], existing_cases: [CASE],
      });
    page(inv({}));
    await pressEscalate();
    await waitFor(() => expect(offer()).toBeEnabled());
    await pressEscalate();
    await waitFor(() => expect(offer()).toBeNull());
    await pressAcknowledge();
    expect(screen.getByTestId('settled-pressed-cases')).toHaveTextContent(
      'Alerts of this rule are on cases case-7, case-8.',
    );
  });

  it('claims no case for a press that opened none', async () => {
    // The case existed before the press. The line said that the escalate recorded it.
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 0, failed: 0, total: 0, capped: false, already_escalated: 1, cases: [], existing_cases: [CASE],
    });
    page(inv({}));
    await pressEscalate();
    expect(screen.getByTestId('settled-msg')).toHaveTextContent('already on case case-7. soc-ai opened no case.');
    await pressAcknowledge();
    expect(offer()).toBeNull();
    const line = screen.getByTestId('settled-pressed-cases');
    expect(line).toHaveTextContent('Alerts of this rule are on case case-7.');
    expect(line).not.toHaveTextContent(/recorded|opened/);
  });

  it('NEGATIVE CONTROL: a press with a failed write keeps the escalate', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 1, failed: 1, total: 2, capped: false, cases: [CASE] });
    page(inv({}));
    fireEvent.click(screen.getByRole('button', { name: ESCALATE }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm escalate' }));
    await screen.findByTestId('settled-msg');
    await waitFor(() => expect(offer()).toBeEnabled());
  });

  it('NEGATIVE CONTROL: no case and a campaign whose verdict differs keep the escalate', () => {
    page(inv({ alertCases: [], campaign: { ...CAMPAIGN, differs: true } }));
    expect(offer()).toBeEnabled();
    expect(screen.getByTestId('settled-bar').textContent).toMatch(OPENS_A_CASE);
    expect(screen.queryByTestId('settled-campaign')).toBeNull();
    expect(chatScope.onEscalate).toBeTypeOf('function');
  });

  it('names the case of another alert of the pair in the confirm, and blocks nothing', () => {
    page(inv({ pairCases: [CASE] }));
    fireEvent.click(screen.getByRole('button', { name: ESCALATE }));
    const confirm = screen.getByTestId('settled-confirm');
    expect(within(confirm).getByTestId('pair-cases')).toHaveTextContent(
      'Another alert of this rule on the same machines is on case case-7.',
    );
    expect(within(confirm).getByRole('button', { name: 'Confirm escalate' })).toBeEnabled();
  });
});

describe('the escalate card of an alert on a case', () => {
  it('counts no wait and offers no escalate', () => {
    page(inv({ actions: [escalate({ waits: false })], alertCases: [CASE], alertCasesComplete: true }));
    expect(screen.getByTestId('actions-head')).toHaveTextContent('Nothing waits on you.');
    expect(screen.getByTestId('action-cases')).toHaveTextContent('The alert is already on case case-7.');
    expect(offer()).toBeNull();
    expect(screen.queryByRole('button', { name: 'Record as done' })).toBeNull();
    expect(chatScope.onEscalate).toBeUndefined();
  });

  it('keeps the way to a comment: the record of the escalate', () => {
    // The comment binds the case of the receipt, so the escalate that the
    // ledger closed must still be recordable.
    const comment: RecommendedAction = {
      id: 'a1',
      title: 'Add comment',
      tag: 'comment',
      rationale: 'More evidence.',
      waits: false,
      blockedReason: 'The alert is on Security Onion case case-7. This investigation holds no record of the case.',
      blockedCode: 'no_case_for_comment',
    };
    page(inv({ actions: [escalate({ waits: false }), comment], alertCases: [CASE], alertCasesComplete: true }));
    expect(offer()).toBeNull();
    expect(screen.getByTestId('actions-head')).toHaveTextContent(
      'One optional step: record the escalate as done.',
    );
    const step = screen.getByTestId('action-escalate-first');
    expect(step).toHaveTextContent('Record as done');
    act(() => fireEvent.click(step));
    expect(screen.getByTestId('action-confirm')).toHaveTextContent('soc-ai opens no second case.');
  });

  it('asks for no record when the comment is dismissed', () => {
    const comment: RecommendedAction = {
      id: 'a1',
      title: 'Add comment',
      tag: 'comment',
      rationale: 'More evidence.',
      waits: false,
      dismissed: true,
      dismissedBy: 'analyst',
      blockedReason: 'The alert is on Security Onion case case-7. This investigation holds no record of the case.',
      blockedCode: 'no_case_for_comment',
    };
    page(inv({ actions: [escalate({ waits: false }), comment], alertCases: [CASE], alertCasesComplete: true }));
    expect(screen.getByTestId('actions-head')).toHaveTextContent('Nothing waits on you.');
    expect(screen.queryByRole('button', { name: 'Record as done' })).toBeNull();
  });

  it('gives the chat no escalate after a dismissal on this page', async () => {
    vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-12-24T14:45:00Z' } as never);
    page(inv({ actions: [escalate()] }));
    expect(chatScope.onEscalate).toBeTypeOf('function');
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss this action' }));
    const confirm = await screen.findByRole('button', { name: 'Confirm dismiss' });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await screen.findByTestId('action-dismissed');
    expect(chatScope.onEscalate).toBeUndefined();
  });
});

// The strip named "Acknowledge or Escalate to case" beside a bar with no such
// button. The step names the buttons of the page only.
describe('the flow strip of an alert on a case', () => {
  const strip = () => screen.getByTestId('flow-strip');
  const control = () => within(strip()).queryByTestId('flow-control-action')?.textContent ?? null;
  const count = (over: object) =>
    vi.mocked(getAckGroupScope).mockResolvedValue({ scope: 'group', count: 0, sentence: 'S.', ...over } as never);

  it('names the acknowledge alone when the alert is on a case', () => {
    page(inv({ alertCases: [CASE], alertCasesComplete: true }));
    expect(control()).toBe('· Acknowledge');
    expect(offer()).toBeNull();
  });

  it('names the acknowledge alone while the campaign has no decision', () => {
    page(inv({ campaign: CAMPAIGN }));
    expect(control()).toBe('· Acknowledge');
    expect(offer()).toBeNull();
  });

  it('names the acknowledge alone after a press that found a case', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 0, failed: 0, total: 0, capped: false, already_escalated: 1, cases: [], existing_cases: [CASE],
    });
    page(inv({}));
    expect(control()).toBe('· Acknowledge or Escalate to case');
    await pressEscalate();
    await waitFor(() => expect(control()).toBe('· Acknowledge'));
    expect(offer()).toBeNull();
  });

  it('names the record of a waiting escalate that opens no second case', () => {
    page(inv({ actions: [escalate()], alertCases: [CASE], alertCasesComplete: true }));
    expect(control()).toBe('· Record as done');
    expect(screen.getByRole('button', { name: 'Record as done' })).toBeEnabled();
    expect(offer()).toBeNull();
  });

  it('names the record when Security Onion holds each alert of the rule', async () => {
    count({ already: 1 });
    page(inv({ alertCases: [CASE], alertCasesComplete: true }));
    await waitFor(() => expect(control()).toBe('· Record as done'));
    expect(screen.getByTestId('settled-ack')).toHaveTextContent('Record as done');
  });

  it('names no step when the bar has no press left', async () => {
    count({ already: 1, recorded: true });
    page(inv({ alertCases: [CASE], alertCasesComplete: true }));
    await waitFor(() => expect(control()).toBeNull());
    expect(screen.getByTestId('settled-ack')).toBeDisabled();
    expect(within(strip()).getByTestId('flow-step-action').dataset.state).toBe('not_yet');
  });

  it('names no step when a promotion blocks each write', () => {
    page(inv({ writeBlockedReason: 'A promotion opened this investigation.' }));
    expect(screen.queryByTestId('settled-bar')).toBeNull();
    expect(control()).toBeNull();
  });

  it('NEGATIVE CONTROL: a press that left an alert with no case keeps both names', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({ escalated: 0, failed: 1, total: 1, capped: false, existing_cases: [CASE] });
    page(inv({}));
    await pressEscalate();
    await waitFor(() => expect(offer()).toBeEnabled());
    expect(control()).toBe('· Acknowledge or Escalate to case');
  });

  it('NEGATIVE CONTROL: a waiting escalate with no case keeps its name', () => {
    page(inv({ actions: [escalate()] }));
    expect(control()).toBe('· Escalate to case');
    expect(offer()).toBeEnabled();
  });
});
