// The line under an answer whose query the grid rejected (HHC-27). The query was
// wrong, and no later query repaired it, so the answer does not hold its data.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { ChatMessage } from '../lib/types';
import { actionRow, toChatThread } from './AskPanel';
import { AssistantBubble, ChatThreadView } from './ChatDock';
import { huntProposalRow } from './HuntProposalCard';

const OQL = 't_query_events_oql';
const ONE = 'The grid rejected 1 event query. The answer does not hold its data.';
const line = () => screen.getByTestId('chat-rejected-reads');

describe('a query that the grid rejected (HHC-27)', () => {
  it('names the one query in the warn tone', () => {
    render(<AssistantBubble text="No record." tools={OQL} rejectedTools={[OQL]} />);
    expect(line().textContent).toBe(ONE);
    expect(line().className).toContain('text-warn');
    expect(screen.queryByTestId('chat-failed-reads')).toBeNull();
  });

  it('counts more than one query', () => {
    render(<AssistantBubble text="No record." rejectedTools={[OQL, OQL, 't_field_values']} />);
    expect(line().textContent).toBe('The grid rejected 3 queries. The answer does not hold their data.');
  });

  it('keeps the line of a grid that did not answer', () => {
    render(<AssistantBubble text="No record." failedTools={[OQL]} rejectedTools={[OQL]} />);
    expect(line().textContent).toBe(ONE);
    expect(screen.getByTestId('chat-failed-reads').textContent).toBe(
      'The grid did not answer 1 event query. The answer does not hold its data.',
    );
  });

  // An older server sends no field.
  it.each([[undefined], [null], [[]]])('NEGATIVE CONTROL: shows no line for %s', (rejectedTools) => {
    render(<AssistantBubble text="No record." tools={OQL} rejectedTools={rejectedTools} />);
    expect(screen.queryByTestId('chat-rejected-reads')).toBeNull();
  });

  const answer = { role: 'assistant', text: 'No record.', tools: OQL, rejectedTools: [OQL] } as ChatMessage;

  it('shows the line in the plain row of a thread', () => {
    render(
      <ChatThreadView
        label="Ask soc-ai, general"
        placeholder="Ask"
        messages={[answer]}
        pending={false}
        draft=""
        onDraft={() => {}}
        onSend={() => {}}
      />,
    );
    expect(line().textContent).toBe(ONE);
  });

  it('shows the line above the cards of an answer and on a hunt proposal', () => {
    const { unmount } = render(
      <MemoryRouter>{actionRow({ ...answer, actions: [{ id: 1 }] } as ChatMessage, 0, null)}</MemoryRouter>,
    );
    expect(line().textContent).toBe(ONE);
    unmount();
    const hunt = {
      ...answer,
      messageId: 7,
      kind: 'hunt_proposal',
      proposal: { objective: 'Sweep the logons', why: 'One day is short' },
    } as ChatMessage;
    render(
      <MemoryRouter>{huntProposalRow(hunt, 0, { starting: null, startError: {}, start: vi.fn() })}</MemoryRouter>,
    );
    expect(line().textContent).toBe(ONE);
  });

  it('passes the field of a hunt chat', () => {
    const thread = { messages: [{ role: 'assistant' as const, text: 'No record.', rejectedTools: [OQL] }], pending: false };
    expect(toChatThread(thread as Parameters<typeof toChatThread>[0]).messages[0].rejectedTools).toEqual([OQL]);
  });
});
