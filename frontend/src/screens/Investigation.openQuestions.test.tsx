// The open questions block of an unsettled verdict (dogfood 2026-10-06, W2).
// With no recorded question it showed boilerplate that contradicted itself.
// It now shows the gap the rationale names. The negative control: a recorded
// question still wins, and no copy says "recorded no open questions".
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { ANALYST_CLOSE_EFFECT, Investigation } from './Investigation';

const inv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Kerberoast',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '—',
    verdict: 'needs_more_info',
    conf: 0.55,
    rationale: 'A TGS request for a service account. The 4769 log of the DC would show the encryption type.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const mount = (i: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="page" />
    </MemoryRouter>,
  );

describe('the open questions block', () => {
  // The server picks the sentence, so the row of Needs you and the page state
  // one gap (pilot item 5).
  it('shows the gap of the server when the run recorded none', () => {
    const { container } = mount(
      inv({ openQuestions: [], openQuestionGap: 'The 4769 log of the DC would show the encryption type.' }),
    );
    expect(screen.getByTestId('open-question-gap').textContent).toContain(
      'The reasoning says: The 4769 log of the DC would show the encryption type.',
    );
    expect(container.textContent).not.toContain('recorded no open questions');
  });

  it('shows the gap of a finding with no offer that its page does not have', () => {
    mount(inv({ kind: 'hunt', openQuestions: [], openQuestionGap: 'The 4769 log is missing.' }));
    expect(screen.getByTestId('open-question-gap')).toHaveTextContent('The reasoning says: The 4769 log is missing.');
    expect(screen.getByTestId('open-question-gap')).not.toHaveTextContent('Start a new investigation');
  });

  it('control: the page picks no sentence of its own', () => {
    mount(inv({ openQuestions: [], openQuestionGap: null }));
    expect(screen.getByTestId('open-question-gap')).toHaveTextContent(
      'The model needs more evidence to settle this verdict.',
    );
    expect(screen.queryByText(/The reasoning says/)).toBeNull();
  });

  it('control: a recorded question wins over the rationale', () => {
    mount(inv({ openQuestions: ['Was the ticket RC4?'] }));
    expect(screen.getByText('Was the ticket RC4?')).toBeTruthy();
    expect(screen.queryByTestId('open-question-gap')).toBeNull();
  });
});

// Walk 2026-11-23, Q13. An analyst overrode a false positive to needs more
// info. The block read "The model needs more evidence to settle this verdict"
// and offered "Investigate again with these questions", with no question.
describe('the open questions block of an analyst verdict (walk Q13)', () => {
  const analyst = (over: Partial<Inv> = {}) =>
    inv({
      openQuestions: [],
      rationale: 'Verdict set by anonymous: Range design walk 2026-11-23: a test of Close with no verdict.',
      resolution: {
        resolved_via: 'manual',
        resolved_by: 'anonymous',
        resolved_at: '2026-11-23T07:05:00Z',
        original_verdict: 'false_positive',
      },
      ...over,
    });

  // An analyst verdict with no question shows no block: the block said
  // "anonymous set this verdict" a third time on the page, and offered to
  // resolve a question that does not exist (triage-4). The right column of
  // the brief states who set the verdict once.
  it('shows no block for an analyst verdict with no question, and names the analyst once', () => {
    const { container } = mount(analyst());
    expect(screen.queryByTestId('open-questions')).toBeNull();
    expect(screen.queryByTestId('open-question-analyst')).toBeNull();
    expect(container.textContent).not.toContain('The model needs more evidence');
    expect(container.textContent).not.toContain('with these questions');
    expect(screen.queryByRole('button', { name: /Resolve in chat/ })).toBeNull();
    expect(screen.getByTestId('override-receipt').textContent).toContain('anonymous');
    expect(container.textContent?.match(/anonymous/g)).toHaveLength(1);
  });

  // triage-w13 (review 2026-12-06). The amber frame held a lone Close with
  // no verdict. The block now states the wait and the effect of the button.
  it('states the wait and the effect beside the close', () => {
    mount(analyst({ canCloseNoVerdict: true }));
    const block = screen.getByTestId('analyst-close');
    expect(block.textContent).toContain('This needs more info verdict keeps the investigation in Needs you.');
    expect(block.textContent).toContain(ANALYST_CLOSE_EFFECT);
    expect(screen.getByRole('button', { name: 'Close with no verdict' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: no close and no wait line when the server offers no close', () => {
    mount(analyst({ canCloseNoVerdict: false }));
    expect(screen.queryByTestId('analyst-close')).toBeNull();
  });

  it('NEGATIVE CONTROL: a question on an analyst verdict still shows with its button', () => {
    mount(analyst({ openQuestions: ['Was the login from the jump host?'] }));
    expect(screen.getByText('Was the login from the jump host?')).toBeTruthy();
    expect(screen.queryByTestId('open-question-analyst')).toBeNull();
    expect(screen.getByRole('button', { name: /Investigate again with these questions/ })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a verdict of the model with no question keeps its sentence and its button', () => {
    mount(inv({ openQuestions: [], rationale: 'A TGS request for a service account.' }));
    expect(screen.getByTestId('open-question-gap')).toHaveTextContent(
      'The model needs more evidence to settle this verdict.',
    );
    expect(screen.queryByTestId('open-question-analyst')).toBeNull();
    // CI-05: the button names questions only when the page lists them.
    const block = within(screen.getByTestId('open-questions'));
    expect(block.getByRole('button', { name: 'Investigate again' })).toBeTruthy();
  });
});

// Review 2, B2: an open question that the page itself answers carries a note.
describe('a note under an open question', () => {
  it('states the name that soc-ai knows for the machine of the question', () => {
    mount(
      inv({
        openQuestions: ['Was the ticket RC4?', 'What is the actual host at 192.0.2.1?'],
        openQuestionNotes: [null, 'soc-ai now names 192.0.2.1 as ws-sales-04, a workstation.'],
      }),
    );
    const notes = screen.getAllByTestId('open-question-note');
    expect(notes).toHaveLength(1);
    expect(notes[0].textContent).toBe('soc-ai now names 192.0.2.1 as ws-sales-04, a workstation.');
    // The question stays.
    expect(notes[0].closest('li')?.textContent).toContain('What is the actual host at 192.0.2.1?');
  });

  it('NEGATIVE CONTROL: an older server with no notes shows the questions alone', () => {
    mount(inv({ openQuestions: ['Was the ticket RC4?'] }));
    expect(screen.queryByTestId('open-question-note')).toBeNull();
  });

  // The server refuses the press for each settled verdict (409
  // not_needs_more_info), so the page offers it for the other verdicts only.
  it.each([
    ['true_positive', 0],
    ['false_positive', 0],
    ['needs_more_info', 1],
    ['inconclusive', 1],
  ] as const)('for %s shows the questions and %i control that investigates again', (verdict, controls) => {
    mount(inv({ verdict, openQuestions: ['Was the ticket RC4?'] }));
    expect(screen.getByText('Was the ticket RC4?')).toBeInTheDocument();
    expect(screen.queryAllByRole('button', { name: 'Investigate again with these questions' })).toHaveLength(controls);
    expect(screen.getByRole('button', { name: 'Resolve in chat' })).toBeInTheDocument();
  });
});
