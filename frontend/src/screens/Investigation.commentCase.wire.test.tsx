// The press of a comment card, from the card to the request (review
// 2026-11-22, C3). Investigation.commentCase.test.tsx reads the arguments of
// a mocked executeAction, and the server tests post a body by hand. Here the
// client function is the real one: the test presses the card and reads the
// body of the request. The negative control: the press of an escalate card
// sends no case.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { Investigation } from './Investigation';

const escalate: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Open a case.' };
const comment: RecommendedAction = { id: 'a1', title: 'Add case comment', tag: 'comment', rationale: 'Record the port.' };

const inv = (actions: RecommendedAction[]): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Rule',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.9,
    rationale: 'An upload.',
    summary: [{ t: 'text', v: 'An upload.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions,
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as Inv;

const mount = (actions: RecommendedAction[]) =>
  render(
    <MemoryRouter>
      <Investigation inv={inv(actions)} layout="page" />
    </MemoryRouter>,
  );

let fetchMock: ReturnType<typeof vi.fn>;

/** Each execute request that the page sent: its address and its JSON body. */
const executes = () =>
  (fetchMock.mock.calls as [string, RequestInit?][])
    .filter(([url]) => String(url).endsWith('/execute'))
    .map(([url, init]) => ({ url: String(url), body: init?.body == null ? undefined : JSON.parse(String(init.body)) }));

beforeEach(() => {
  // The execute request answers. Each other request of the page has no server.
  fetchMock = vi.fn((url: string) =>
    String(url).endsWith('/execute')
      ? Promise.resolve({
          ok: true,
          status: 200,
          json: () => Promise.resolve({ status: 'executed', title: 't', detail: 'Comment added to case case-77.', error: null }),
        } as Response)
      : Promise.reject(new TypeError('no server in this test')),
  );
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('the press of a comment card on the wire', () => {
  it('sends the case that the card named in the body of the request', async () => {
    mount([
      { ...escalate, applied: true, appliedBy: 'analyst', appliedAt: '2026-11-22T20:50:00Z' },
      { ...comment, case: { id: 'case-77', url: null }, caseFrom: 'campaign' },
    ]);
    const card = screen.getByTestId('action-card-1');
    expect(within(card).getByTestId('action-scope')).toHaveTextContent('Add a comment to Security Onion case case-77.');
    fireEvent.click(within(card).getByRole('button', { name: /Add comment/ }));
    fireEvent.click(within(card).getByRole('button', { name: 'Add the comment' }));
    await waitFor(() => expect(executes()).toHaveLength(1));
    expect(executes()[0]).toEqual({
      url: '/api/v1/investigations/INV-1/actions/1/execute',
      body: { caseId: 'case-77' },
    });
    await waitFor(() => expect(within(card).getByTestId('action-result')).toHaveTextContent('Comment added to case case-77.'));
  });

  it('NEGATIVE CONTROL: the press of an escalate card sends no case', async () => {
    mount([{ ...escalate, case: { id: 'case-11', url: null } }, comment]);
    const card = screen.getByTestId('action-card-0');
    fireEvent.click(within(card).getByRole('button', { name: /Escalate to case/ }));
    fireEvent.click(within(card).getByRole('button', { name: 'Open the case' }));
    await waitFor(() => expect(executes()).toHaveLength(1));
    expect(executes()[0]).toEqual({ url: '/api/v1/investigations/INV-1/actions/0/execute', body: undefined });
  });
});
