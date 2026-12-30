// A finished chat card reads as a result (visual dogfood, HHC-25): the result
// is the title, then who, when and why, then Undo, and the samples are folded.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatActionCard } from '../lib/chatActions';

vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
  confirmChatAction: vi.fn(),
  undoChatAction: vi.fn(),
  discardChatAction: vi.fn(),
}));

import { getChatAction } from '../lib/chatActions';
import { archiveTimeWords } from '../lib/archiveViews';
import { ActionProposalCard } from './ActionProposalCard';
import { doneCard, makeCard, makePress, undoneCard } from './chatCardFixtures';

async function show(card: ChatActionCard): Promise<HTMLElement> {
  vi.mocked(getChatAction).mockResolvedValue(card);
  render(
    <MemoryRouter>
      <ActionProposalCard actionRef={{ id: 41, token: 'tok-41' }} />
    </MemoryRouter>,
  );
  // The line "Loading the card" has the same test id and no state.
  await waitFor(() => expect(screen.getByTestId('action-card').dataset.state).toBeTruthy());
  return screen.getByTestId('action-card');
}
const by = () => screen.getByTestId('action-by').textContent;

beforeEach(() => {
  vi.clearAllMocks();
});

describe('the title of a finished card (HHC-25)', () => {
  it('is the result, with the person, the time and the reason under it, then Undo', async () => {
    const card = await show(doneCard({ warning: 'This writes to Security Onion.' }));
    expect(card.textContent).not.toContain('Proposed change');
    expect(card.firstElementChild?.textContent).toBe('Archived 21 investigations.');
    expect(screen.getByRole('status').textContent).toBe('Archived 21 investigations.');
    expect(by()).toBe('casey, 2026-12-15 10:00 UTC. Reason: Old, no action.');
    for (const id of ['action-note-line', 'action-warning', 'action-window', 'action-console', 'action-sample', 'action-label'])
      expect(screen.queryByTestId(id), id).toBeNull();
    expect(card.textContent).not.toContain('The filter names');
    const parts = Array.from(card.querySelectorAll<HTMLElement>('[data-testid]')).map((e) => e.dataset.testid);
    expect(parts).toEqual(['action-result', 'action-by', 'action-undo', 'action-samples']);
  });

  it('folds the sample records', async () => {
    await show(doneCard());
    const fold = screen.getByRole('button', { name: 'Show the sample records' });
    expect(fold.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(fold);
    expect(screen.getByTestId('action-sample').textContent).toContain('ET SCAN Nmap');
    expect(screen.getByRole('button', { name: 'Hide the sample records' }).getAttribute('aria-expanded')).toBe('true');
  });

  it('has no fold with no sample', async () => {
    await show(doneCard({ sample: [] }));
    expect(screen.queryByTestId('action-samples')).toBeNull();
  });

  it('is the line of the undo after an Undo, with the person of the undo', async () => {
    const card = await show(undoneCard());
    expect(card.firstElementChild?.textContent).toBe('Restored 21 investigations.');
    expect(screen.getByRole('status').textContent).toBe('Restored 21 investigations.');
    expect(by()).toBe('dana, 2026-12-15 10:05 UTC.');
    // The press stays on the card, with its own person and reason.
    expect(screen.getByTestId('action-result').textContent).toBe('Archived 21 investigations.');
    expect(screen.getByTestId('action-press-by').textContent).toBe(
      'casey, 2026-12-15 10:00 UTC. Reason: Old, no action.',
    );
  });

  it('is the failure of a failed press, in the danger tone', async () => {
    const card = await show(
      doneCard(
        { state: 'failed', canUndo: false },
        { state: 'failed', done: 0, failed: [{ type: 'investigation', id: 'INV-1', reason: 'x', hint: 'The store is full.' }], count: 1, can_undo: false },
      ),
    );
    const title = card.firstElementChild as HTMLElement;
    expect(title.textContent).toContain('failed');
    expect(title.innerHTML + title.className).toMatch(/text-danger/);
    expect(card.textContent).not.toContain('Proposed change');
  });

  it.each(['partial', 'stopped'] as const)('is the result of a %s press', async (state) => {
    const card = await show(doneCard({ state: state === 'partial' ? 'partial' : 'claimed' }, { state, done: 5 }));
    expect(card.textContent).not.toContain('Proposed change');
    expect(card.firstElementChild?.textContent).toMatch(/^Archived 5 investigations\./);
  });

  it('states the words of the reason Other', async () => {
    await show(doneCard({}, { reason: 'other', note: 'Lab noise' }));
    expect(by()).toBe('casey, 2026-12-15 10:00 UTC. Reason: Other. Note: Lab noise.');
  });

  it('NEGATIVE CONTROL: an open card and a press that works keep the title of a proposal', async () => {
    const open = await show(makeCard());
    expect(open.firstElementChild?.textContent).toBe('Proposed change');
    expect(screen.queryByTestId('action-by')).toBeNull();
  });

  it('NEGATIVE CONTROL: a press that works is no result yet', async () => {
    const card = await show(
      makeCard({ state: 'claimed', pressId: 9, result: { press: makePress({ state: 'running', done: 3 }) } }),
    );
    expect(card.firstElementChild?.textContent).toBe('Proposed change');
    expect(screen.getByTestId('action-result').textContent).toBe('Archived 3 of 21 investigations.');
  });
});

// Review 1 of lane chat-cards: a Dismiss of leads and campaigns takes two
// reasons, and the press of the server holds the one of the campaigns only. The
// line gave that reason to all items.
describe('the reason of a finished Dismiss with leads and other items (HHC-25)', () => {
  const mixed = (over: Partial<ChatActionCard> = {}, note = '', leadReason?: string) =>
    doneCard(
      {
        action: 'bulk.dismiss',
        verb: 'dismiss',
        itemType: null,
        reasons: [{ value: 'handled_outside', label: 'Handled outside soc-ai' }],
        leadReasons: [{ value: 'other', label: 'Other' }],
        ...over,
      },
      { verb: 'dismiss', reason: 'handled_outside', note, done: 5, count: 5, lead_reason: leadReason },
    );

  it('names the items that the reason holds for', async () => {
    await show(mixed());
    expect(by()).toBe(
      'casey, 2026-12-15 10:00 UTC. Reason for the items that are not leads: Handled outside soc-ai.',
    );
  });

  it('names them on the line of the press after an Undo too', async () => {
    const undone = undoneCard();
    const press = makePress({ verb: 'dismiss', reason: 'handled_outside', undone_at: '2026-12-15T10:05:00Z', undone_by: 'dana' });
    await show(mixed({ result: { ...undone.result, press } }));
    expect(screen.getByTestId('action-press-by').textContent).toContain(
      'Reason for the items that are not leads: Handled outside soc-ai.',
    );
  });

  it('says that an Undo took back a dismissal, as the bar does (NY2-14)', async () => {
    const undone = undoneCard();
    const card = await show(mixed({ result: { ...undone.result, press: makePress({ verb: 'dismiss', reason: 'handled_outside' }) } }));
    expect(card.firstElementChild?.textContent).toMatch(/^Undid the dismissal of 21 /);
  });

  it('states the reason of the leads too, and then the words of Other', async () => {
    await show(mixed({}, 'Checked with the owner', 'other'));
    expect(by()).toBe(
      'casey, 2026-12-15 10:00 UTC. Reason for the items that are not leads: Handled outside soc-ai. ' +
        'Reason for the leads: Other. Note: Checked with the owner.',
    );
  });

  it.each([undefined, null, ''])('NEGATIVE CONTROL: a server with no reason of the leads (%s) adds no line', async (none) => {
    await show(mixed({}, '', none as string));
    expect(by()).not.toContain('Reason for the leads');
  });

  it('NEGATIVE CONTROL: a Dismiss with one reason states it for all items', async () => {
    await show(mixed({ leadReasons: [] }));
    expect(by()).toBe('casey, 2026-12-15 10:00 UTC. Reason: Handled outside soc-ai.');
  });
});

// Review 1 of lane chat-cards: a restart before the press row leaves a bulk card
// with the state failed and no press. Its line does not name the change.
it('a bulk card whose press never began names its change and links to its list', async () => {
  const line = 'soc-ai stopped before the end of the press. Read the records to see what changed.';
  const card = await show(
    makeCard({ state: 'failed', result: { cause: 'restart' }, resultLine: line }),
  );
  expect(card.firstElementChild?.textContent).toBe(line);
  expect(screen.getByTestId('action-label').textContent).toBe('Archive 21 investigations');
  expect(screen.getByTestId('action-console').getAttribute('href')).toBe('/investigations?range=all');
});

describe('a finished card that is not bulk (HHC-25)', () => {
  const plain = (over: Partial<ChatActionCard> = {}) =>
    makeCard({
      action: 'lead.dismiss',
      label: 'Dismiss lead 4',
      verb: null,
      itemType: null,
      state: 'done',
      reasons: [],
      sample: [],
      result: { results: [{ status: 200, reason: null, hint: null }] },
      resultLine: 'The change is done.',
      claimed_by: 'casey',
      claimed_at: '2026-12-15T10:00:00Z',
      ...over,
    });

  it('names the person and the time of the claim, and keeps the name of the change', async () => {
    const card = await show(plain());
    expect(card.firstElementChild?.textContent).toBe('The change is done.');
    expect(by()).toBe('casey, 2026-12-15 10:00 UTC.');
    expect(screen.getByTestId('action-label').textContent).toBe('Dismiss lead 4');
  });

  it('names the person of the undo', async () => {
    await show(
      plain({
        result: { results: [], undo: { state: 'done', by: 'dana', at: '2026-12-15T10:05:00' } },
        resultLine: 'The change is done. The undo is done.',
      }),
    );
    expect(by()).toBe('dana, 2026-12-15 10:05 UTC.');
  });

  it('states no person when an older server sends none', async () => {
    await show(plain({ claimed_by: undefined, claimed_at: undefined }));
    expect(screen.queryByTestId('action-by')).toBeNull();
  });

  it.each([
    ['done', 'The change is done.'],
    ['partial', 'The change is done in part.'],
    ['failed', 'The change failed.'],
  ] as const)('states the state %s when the server hides the result', async (state, words) => {
    const card = await show(plain({ state, result: null, resultLine: null }));
    expect(card.firstElementChild?.textContent).toBe(words);
    expect(card.textContent).not.toContain('Proposed change');
  });
});

describe('a finished acknowledge card (HHC2-14)', () => {
  const ack = (over: Partial<ChatActionCard> = {}) =>
    makeCard({
      action: 'alerts.acknowledge',
      label: 'Acknowledge 1 alert',
      verb: null,
      itemType: null,
      stakes: 'grid_write',
      writesSo: true,
      warning: 'This writes to Security Onion. No undo exists.',
      state: 'done',
      reasons: [],
      sample: [],
      result: { results: [{ status: 200, reason: null, hint: null }] },
      resultLine: 'Acknowledged 1 alert.',
      claimed_by: 'casey',
      claimed_at: '2026-12-15T10:00:00Z',
      ...over,
    });

  it('has no warning border and does not repeat the title of the proposal', async () => {
    const card = await show(ack());
    expect(card.firstElementChild?.textContent).toBe('Acknowledged 1 alert.');
    expect(card.className).not.toMatch(/warn/);
    expect(screen.queryByTestId('action-label')).toBeNull();
  });

  it('keeps the tone of the line of a partial acknowledge', async () => {
    const card = await show(ack({ state: 'partial', resultLine: 'Acknowledged 1 of 2 alerts.' }));
    expect(screen.getByTestId('action-result').className).toMatch(/text-warn/);
    expect(card.className).not.toMatch(/border-warn/);
  });

  it('keeps the title of the proposal when the result names no change', async () => {
    await show(ack({ state: 'failed', resultLine: 'Security Onion refused the write.' }));
    expect(screen.getByTestId('action-label').textContent).toBe('Acknowledge 1 alert');
  });

  const waits = (over: Partial<ChatActionCard>) => ack({ result: null, resultLine: null, ...over });

  it.each(['open', 'claimed'] as const)('keeps the warning of a card in the state %s', async (state) => {
    const card = await show(waits({ state }));
    expect(card.className).toMatch(/border-warn/);
    expect(screen.getByTestId('action-warning')).toBeInTheDocument();
  });

  // Such a card writes nothing any more (review 1, finding 3).
  it.each([
    ['expired', { state: 'expired' }],
    ['expired since the read', { state: 'open', expiresAt: '2026-01-01T00:00:00Z' }],
    ['superseded', { state: 'superseded' }],
    ['discarded', { state: 'discarded' }],
  ] as const)('has no warning on a card that is %s', async (_name, over) => {
    const card = await show(waits(over));
    expect(card.className).not.toMatch(/warn/);
    expect(screen.queryByTestId('action-warning')).toBeNull();
    expect(screen.getByTestId('action-label').textContent).toBe('Acknowledge 1 alert');
  });
});

it('reads a time with no zone as UTC', () => {
  expect(archiveTimeWords('2026-12-15T10:05:00.123456')).toBe('2026-12-15 10:05 UTC');
  expect(archiveTimeWords('2026-12-15T10:05:00+02:00')).toBe('2026-12-15 08:05 UTC');
});
