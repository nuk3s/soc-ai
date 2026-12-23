// The Help menu opens a glossary of the product terms (review 1 F3, review 2
// E5 and finding 12). The menu had no glossary, and "checked evidence",
// "shadow hit" and other terms had no definition in the console.
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAbout: vi.fn(() => Promise.resolve({ version: '1.6.1' })),
}));

import { GLOSSARY } from '../lib/glossary';
import { ShellProvider } from '../shell/ShellContext';
import { HelpMenu } from './HelpMenu';

function mount() {
  render(
    <MemoryRouter>
      <ShellProvider>
        <HelpMenu />
      </ShellProvider>
    </MemoryRouter>,
  );
}

async function openGlossary() {
  fireEvent.click(screen.getByRole('button', { name: 'Help' }));
  fireEvent.click(screen.getByRole('menuitem', { name: 'Glossary' }));
  return screen.findByRole('dialog', { name: 'Glossary' });
}

describe('the glossary of the Help menu', () => {
  it('opens a drawer with one entry for each term', async () => {
    mount();
    const drawer = await openGlossary();
    const entries = within(drawer).getAllByTestId('glossary-entry');
    expect(entries).toHaveLength(GLOSSARY.length);
    expect(within(drawer).getByText('Checked evidence')).toBeInTheDocument();
    expect(within(drawer).getByText('Shadow hit')).toBeInTheDocument();
    // The menu closed when the drawer opened.
    expect(screen.queryByRole('menu')).toBeNull();
  });

  it('filters the terms by a word of the term or of its sentence', async () => {
    mount();
    const drawer = await openGlossary();
    fireEvent.change(within(drawer).getByTestId('glossary-filter'), { target: { value: 'oracle' } });
    const terms = within(drawer)
      .getAllByRole('term')
      .map((t) => t.textContent);
    expect(terms).toContain('Oracle');
    // The sentence of weak evidence names the Oracle.
    expect(terms).toContain('Weak evidence');
    expect(terms).not.toContain('Hunt');
    fireEvent.change(within(drawer).getByTestId('glossary-filter'), { target: { value: 'zzzz' } });
    expect(within(drawer).getByTestId('glossary-empty')).toHaveTextContent('No term matches the filter.');
  });

  it('closes on Escape and gives the focus back to the Help button', async () => {
    mount();
    await openGlossary();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5));
    });
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Glossary' })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Help' }));
  });
});
