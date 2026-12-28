// The focus after the key b (visual dogfood, widths-themes-keys:obs-9). The
// key moved the focus from a row to the bar, and Escape gave it to the page
// element. It now goes back to the row.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { SelectionBarFrame, focusPageFromBar } from './SelectionBar';
import { ToastProvider } from '../lib/toast';

const onEscape = vi.fn();

function Page({ row = true, bar = true }: { row?: boolean; bar?: boolean }) {
  return (
    <ToastProvider>
      <main id="main-content" tabIndex={-1} data-testid="page">
        {row && <div tabIndex={0} data-testid="row" />}
        <button type="button">Other</button>
      </main>
      {bar && (
        <SelectionBarFrame testId="bar" onEscape={onEscape}>
          <button type="button">Archive</button>
          <button type="button" onClick={() => focusPageFromBar()}>
            Clear
          </button>
        </SelectionBarFrame>
      )}
    </ToastProvider>
  );
}

function keyB(from: HTMLElement) {
  from.focus();
  fireEvent.keyDown(from, { key: 'b' });
  expect(screen.getByRole('button', { name: 'Archive' })).toHaveFocus();
}

async function escape() {
  onEscape.mockClear();
  fireEvent.keyDown(document.activeElement as Element, { key: 'Escape' });
  await waitFor(() => expect(onEscape).toHaveBeenCalledTimes(1));
}

describe('the focus after the key b', () => {
  it('goes back to the row on Escape', async () => {
    render(<Page />);
    keyB(screen.getByTestId('row'));
    await escape();
    expect(screen.getByTestId('row')).toHaveFocus();
  });

  it('goes back to the row on Clear, also after a move in the bar and a second b', () => {
    render(<Page />);
    keyB(screen.getByTestId('row'));
    const clear = screen.getByRole('button', { name: 'Clear' });
    clear.focus();
    fireEvent.keyDown(clear, { key: 'b' });
    clear.focus();
    fireEvent.click(clear);
    expect(screen.getByTestId('row')).toHaveFocus();
  });

  it('NEGATIVE CONTROL: goes to the page when the row left the list', async () => {
    const { rerender } = render(<Page />);
    keyB(screen.getByTestId('row'));
    rerender(<Page row={false} />);
    await escape();
    expect(screen.getByTestId('page')).toHaveFocus();
  });

  it('NEGATIVE CONTROL: goes to the page when the focus entered the bar with no key b', async () => {
    render(<Page />);
    keyB(screen.getByTestId('row'));
    // The focus leaves the bar, and comes back with a Tab.
    screen.getByRole('button', { name: 'Other' }).focus();
    screen.getByRole('button', { name: 'Archive' }).focus();
    await escape();
    expect(screen.getByTestId('page')).toHaveFocus();
  });

  it('NEGATIVE CONTROL: a new bar does not know the row of an older bar', async () => {
    const { rerender } = render(<Page />);
    keyB(screen.getByTestId('row'));
    rerender(<Page bar={false} />);
    rerender(<Page />);
    screen.getByRole('button', { name: 'Archive' }).focus();
    await escape();
    expect(screen.getByTestId('page')).toHaveFocus();
  });
});
