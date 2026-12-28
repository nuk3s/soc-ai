// The line under an answer that lacks data of the grid (HHC-27), and the words of
// the footer and of the progress line for a proposed change (HHC-48).
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { ChatMessage } from '../lib/types';
import { actionRow } from './AskPanel';
import { AssistantBubble, ChatThreadView, toolLabel, toolsSummary } from './ChatDock';
import { huntProposalRow } from './HuntProposalCard';

const OQL = 't_query_events_oql';

describe('a read that the grid did not answer (HHC-27)', () => {
  it('names the one failed read in the warn tone', () => {
    render(<AssistantBubble text="No record." tools={OQL} failedTools={[OQL]} />);
    const line = screen.getByTestId('chat-failed-reads');
    expect(line).toHaveTextContent('The grid did not answer 1 event query. The answer does not hold its data.');
    expect(line.className).toContain('text-warn');
    expect(screen.getByText('Tools used: 1 event query')).toBeInTheDocument();
  });

  it('counts more than one failed read', () => {
    render(<AssistantBubble text="No record." failedTools={[OQL, OQL, 't_field_values']} />);
    expect(screen.getByTestId('chat-failed-reads')).toHaveTextContent(
      'The grid did not answer 3 queries. The answer does not hold their data.',
    );
  });

  it('names a tool that the console does not know as a query', () => {
    render(<AssistantBubble text="No record." failedTools={['t_new_probe']} />);
    expect(screen.getByTestId('chat-failed-reads')).toHaveTextContent('The grid did not answer 1 query.');
  });

  it.each([[undefined], [null], [[]]])('NEGATIVE CONTROL: shows no line for %s', (failedTools) => {
    render(<AssistantBubble text="No record." tools={OQL} failedTools={failedTools} />);
    expect(screen.queryByTestId('chat-failed-reads')).toBeNull();
  });

  const answer = { role: 'assistant', text: 'No record.', tools: OQL, failedTools: [OQL] } as ChatMessage;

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
    expect(screen.getByTestId('chat-failed-reads')).toBeInTheDocument();
  });

  it('shows the line above the cards of an answer and on a hunt proposal', () => {
    const { unmount } = render(
      <MemoryRouter>{actionRow({ ...answer, actions: [{ id: 1 }] } as ChatMessage, 0, null)}</MemoryRouter>,
    );
    expect(screen.getByTestId('chat-failed-reads')).toBeInTheDocument();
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
    expect(screen.getByTestId('chat-failed-reads')).toBeInTheDocument();
  });
});

describe('the words of a proposed change (HHC-48)', () => {
  it('writes proposed change in the footer and in the progress line', () => {
    expect(toolsSummary('propose_bulk')).toBe('Tools used: 1 proposed change');
    expect(toolsSummary('propose_action, propose_action')).toBe('Tools used: 2 proposed changes');
    expect(toolLabel('propose_bulk')).toBe('Preparing a proposed change');
    expect(toolLabel('propose_action')).toBe('Preparing a proposed change');
  });

  it('counts the two tools of a change as one thing', () => {
    expect(toolsSummary('propose_action, propose_bulk')).toBe('Tools used: 2 proposed changes');
  });
});
