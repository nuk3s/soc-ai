// The glossary promised one sentence for each term, and most terms have two
// (visual dogfood 2, SS2-15).
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { GLOSSARY } from '../lib/glossary';
import { GlossaryDrawer } from './GlossaryDrawer';
import helpMenuSource from './HelpMenu.tsx?raw';

describe('the line of the glossary (SS2-15)', () => {
  it('promises plain words, and no count of sentences', () => {
    render(
      <MemoryRouter>
        <GlossaryDrawer open onClose={() => {}} />
      </MemoryRouter>,
    );
    const drawer = screen.getByRole('dialog', { name: 'Glossary' });
    expect(drawer).toHaveTextContent('Each term of the console in plain words. The guide has the full rules.');
    expect(drawer).not.toHaveTextContent('one plain sentence');
    // Control: an entry with two sentences, which made the older line false.
    const definition = GLOSSARY.find((e) => e.term === 'Acknowledge')?.definition ?? '';
    expect(definition.split(/(?<=\.)\s+/)).toHaveLength(2);
  });

  it('has the same words in the help menu', () => {
    expect(helpMenuSource).toContain('hint="Each term of the console in plain words."');
  });
});
