// Panel of 1.6.2, U4: the console had a glossary, and no product word led to
// it. A Term opens the glossary at its own entry.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { GLOSSARY } from '../lib/glossary';
import { ShellProvider } from '../shell/ShellContext';
import { DEFINE_HIT, DEFINE_HUNT, DEFINE_LEAD } from '../lib/tooltips';
import { Definition } from './Definition';
import { GlossaryButton, Term } from './Term';

const mount = (node: React.ReactNode) =>
  render(
    <MemoryRouter>
      <ShellProvider>{node}</ShellProvider>
    </MemoryRouter>,
  );

const terms = (drawer: HTMLElement) => within(drawer).getAllByRole('term').map((t) => t.textContent);

describe('Term', () => {
  // "Campaign" matches eight entries, and the alphabet puts two before it.
  it.each(['Campaign', 'Lead', 'Hunt', 'Impact', 'Housekeeping'])('opens the glossary with %s first', async (term) => {
    mount(<Term term={term}>the word</Term>);
    expect(screen.queryByRole('dialog')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'the word' }));
    const drawer = await screen.findByRole('dialog', { name: 'Glossary' });
    expect(within(drawer).getByTestId('glossary-filter')).toHaveValue(term);
    expect(terms(drawer)[0]).toBe(term);
  });

  it('opens the whole glossary when the reader clears the filter', async () => {
    mount(<Term term="Campaign">Campaigns</Term>);
    fireEvent.click(screen.getByRole('button', { name: 'Campaigns' }));
    const drawer = await screen.findByRole('dialog', { name: 'Glossary' });
    fireEvent.change(within(drawer).getByTestId('glossary-filter'), { target: { value: '' } });
    expect(terms(drawer)).toEqual(GLOSSARY.map((e) => e.term));
  });

  it('gives the focus back to the word on Escape', async () => {
    mount(<Term term="Lead">lead</Term>);
    const word = screen.getByRole('button', { name: 'lead' });
    fireEvent.click(word);
    await screen.findByRole('dialog', { name: 'Glossary' });
    await act(() => new Promise((r) => setTimeout(r, 5)));
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(word).toHaveFocus());
  });
});

describe('GlossaryButton', () => {
  it('opens every term, with no filter', async () => {
    mount(<GlossaryButton />);
    fireEvent.click(screen.getByRole('button', { name: 'What the words mean' }));
    const drawer = await screen.findByRole('dialog', { name: 'Glossary' });
    expect(terms(drawer)).toEqual(GLOSSARY.map((e) => e.term));
  });
});

// .word-button inherits its font, so the wrapper holds the size and the
// weight. The button on Needs you read 13 px beside a link of 12 px.
it('gives the glossary button the size and the weight of its wrapper', () => {
  mount(<GlossaryButton className="text-meta font-medium" />);
  const button = screen.getByRole('button', { name: 'What the words mean' });
  expect(button.parentElement).toHaveClass('text-meta', 'font-medium');
});

describe('Definition', () => {
  it.each([
    ['lead', DEFINE_LEAD, ['lead']],
    ['hit', DEFINE_HIT, ['shadow hit']],
    ['hunt', DEFINE_HUNT, ['hunt', 'grid']],
  ] as const)('links the words of the %s line, and keeps its sentence', (of, sentence, words) => {
    mount(<Definition of={of} />);
    const line = screen.getByTestId(`define-${of}`);
    expect(line.textContent).toBe(`${sentence} How this flows`);
    expect(within(line).getAllByRole('button').map((b) => b.textContent)).toEqual(words);
  });

  it('NEGATIVE CONTROL: links no word inside a drawer', () => {
    mount(<Definition of="analytic" terms={false} />);
    expect(screen.queryByRole('button')).toBeNull();
    expect(screen.getByRole('link', { name: 'How this flows' })).toBeTruthy();
  });

  it('links to words that the glossary holds', () => {
    for (const of of ['lead', 'hit', 'hunt', 'analytic'] as const) {
      const { unmount } = mount(<Definition of={of} />);
      for (const button of screen.getAllByRole('button')) {
        expect(GLOSSARY.map((e) => e.term.toLowerCase())).toContain(button.textContent);
      }
      unmount();
    }
  });
});
