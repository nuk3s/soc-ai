// The console link of a read answer (dogfood 2026-12-15, F3). The server puts
// the link of the last list read under the answer, as a card holds its own.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { AssistantBubble } from './ChatDock';

describe('the console link of a read answer', () => {
  it('opens the list of the answer', () => {
    render(
      <MemoryRouter>
        <AssistantBubble text="Two investigations." consoleHref="/investigations?range=older%3A30d" />
      </MemoryRouter>,
    );
    const link = screen.getByTestId('chat-answer-console');
    expect(link.textContent).toBe('Open the list with this filter');
    expect(link.getAttribute('href')).toBe('/investigations?range=older%3A30d');
  });

  it('shows no link for an answer with no list read', () => {
    render(
      <MemoryRouter>
        <AssistantBubble text="Hello." />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('chat-answer-console')).toBeNull();
  });

  it('shows no link to another host', () => {
    render(
      <MemoryRouter>
        <AssistantBubble text="x" consoleHref="//evil.example/a" />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('chat-answer-console')).toBeNull();
  });
});
