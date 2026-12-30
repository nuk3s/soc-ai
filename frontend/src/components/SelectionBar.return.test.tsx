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
  expect(screen.getByTestId('bar')).toHaveFocus();
}

async function escape() {
  onEscape.mockClear();
  fireEvent.keyDown(document.activeElement as Element, { key: 'Escape' });
  await waitFor(() => expect(onEscape).toHaveBeenCalledTimes(1));
}

describe('the focus after the key b', () => {
  // WK2-16, E-09: the focus went to the first control that was not off, so
  // Enter after b started one of two writes.
  it('goes to the bar itself while a verb is off, and Enter presses nothing', () => {
    const press = vi.fn();
    const pageKey = vi.fn();
    window.addEventListener('keydown', pageKey);
    const bar = (off: boolean) => (
      <ToastProvider>
        <main id="main-content" tabIndex={-1} data-testid="page" />
        <SelectionBarFrame testId="bar" onEscape={onEscape}>
          <button type="button" disabled={off} onClick={press}>
            Acknowledge
          </button>
          <button type="button" onClick={press}>
            Assign
          </button>
        </SelectionBarFrame>
      </ToastProvider>
    );
    const { rerender } = render(bar(true));
    const page = screen.getByTestId('page');
    page.focus();
    fireEvent.keyDown(page, { key: 'b' });
    const region = screen.getByRole('region', { name: 'The selection' });
    expect(region).toHaveFocus();
    rerender(bar(false));
    expect(region).toHaveFocus();
    pageKey.mockClear();
    // The keys of the highlighted row do nothing from the bar, as from a
    // button of the bar: "a" acknowledges a row of Alerts.
    for (const key of ['Enter', 'a', 'e', 'd', 'h', 'u']) {
      fireEvent.keyDown(region, { key });
    }
    expect(pageKey).not.toHaveBeenCalled();
    expect(press).not.toHaveBeenCalled();
    // NEGATIVE CONTROLS: a key that moves in the list goes to the page, and a
    // button of the bar keeps its Enter.
    fireEvent.keyDown(region, { key: 'j' });
    expect(pageKey).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(screen.getByRole('button', { name: 'Assign' }), { key: 'Enter' });
    expect(pageKey).toHaveBeenCalledTimes(2);
    window.removeEventListener('keydown', pageKey);
  });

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
