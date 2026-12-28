// Panel of 1.6.2, review of the entry chunk: the file of the drawer can be
// refused. The state of the failure stood in the row of the shell, so the page
// lost a third of its width, and no control closed it.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import { ShellFlowDrawer } from './ShellFlowDrawer';

vi.mock('./HowThisFlows', () => {
  throw new TypeError('Failed to fetch dynamically imported module');
});

const Address = () => <p data-testid="address">{useLocation().search}</p>;

beforeEach(() => {
  // A reload some time ago in this tab: the part shows its failure.
  sessionStorage.setItem('socai-chunk-reload', `${Date.now()}`);
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  cleanup();
  sessionStorage.clear();
  vi.restoreAllMocks();
});

async function refused() {
  render(
    <MemoryRouter initialEntries={['/hosts?q=a&flow=1']}>
      <ShellProvider>
        <ShellFlowDrawer />
        <Address />
      </ShellProvider>
    </MemoryRouter>,
  );
  await screen.findByTestId('part-not-loaded');
  return screen.getByRole('dialog', { name: 'How this flows' });
}

it('shows a refused file in a box over the page, and Close closes it', async () => {
  const box = await refused();
  // A fixed box takes no width from the row of the shell.
  expect(box).toHaveClass('fixed');
  expect(box).toContainElement(screen.getByRole('button', { name: 'Load the page again' }));
  fireEvent.click(screen.getByRole('button', { name: 'Close' }));
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(screen.getByTestId('address')).toHaveTextContent('?q=a');
  expect(screen.getByTestId('address')).not.toHaveTextContent('flow');
});

it('closes the box on Escape', async () => {
  await refused();
  act(() => void fireEvent.keyDown(window, { key: 'Escape' }));
  expect(screen.queryByRole('dialog')).toBeNull();
});
