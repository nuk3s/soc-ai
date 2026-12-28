// The closure of a decision: one line, the time in UTC, and one quiet undo
// that names the write it makes.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Receipt } from './Receipt';

describe('Receipt', () => {
  it('states the line, the time in UTC and the undo named by its write', () => {
    const onUndo = vi.fn();
    render(
      <Receipt
        testId="r"
        at="2026-12-05T14:02:00Z"
        undo={{ label: 'Put back in Needs you', onUndo, testId: 'undo' }}
      >
        You marked this investigation as handled.
      </Receipt>,
    );
    const r = screen.getByTestId('r');
    expect(r.getAttribute('role')).toBe('note');
    expect(r.textContent).toContain('You marked this investigation as handled.');
    expect(r.textContent).toContain('2026-12-05 14:02');
    expect(r.textContent).toContain('UTC');
    const undo = screen.getByRole('button', { name: 'Put back in Needs you' });
    expect(undo.getAttribute('data-variant')).toBe('quiet');
    fireEvent.click(undo);
    expect(onUndo).toHaveBeenCalledTimes(1);
  });

  // Review 2026-12-06, decide-f3: the undo sat where the sentence ended, at
  // no column of the row. It now stands on a line of its own under the
  // sentence, pulled left by its padding.
  // Walk 3 2026-12-06, decide-w10: the undo on a line of its own made the
  // row 18 px taller after a decision. The undo now follows the sentence on
  // its line when the line has room, and wraps under it when not.
  it('puts the undo on the line of the sentence, and wraps it under a long sentence', () => {
    render(
      <Receipt testId="r" undo={{ label: 'Undo the dismissal', onUndo: () => {} }}>
        You dismissed the action.
      </Receipt>,
    );
    const r = screen.getByTestId('r');
    expect(r.className).toContain('flex-wrap');
    expect(r.className).not.toContain('flex-col');
    expect(r.className).toContain('items-center');
    const undo = screen.getByRole('button', { name: 'Undo the dismissal' });
    // The button is a child of the note, beside the sentence and not inside it.
    expect(undo.parentElement).toBe(r);
    expect(undo.className).toContain('-ml-2.5');
    // The row keys of a page find the undo by its key action.
    expect(undo.getAttribute('data-key-action')).toBe('undo');
  });

  // Panel of 1.6.2, L16: a decided row of Needs you showed two bare times.
  it('names its time when the caller gives the word', () => {
    const { rerender } = render(
      <Receipt at="2026-12-05T14:02:00Z" atLabel="Decided">
        Case opened.
      </Receipt>,
    );
    expect(screen.getByRole('note')).toHaveTextContent('Case opened. Decided 2026-12-05 14:02 UTC');
    // NEGATIVE CONTROL: a receipt with no word keeps its bare time.
    rerender(<Receipt at="2026-12-05T14:02:00Z">Case opened.</Receipt>);
    expect(screen.getByRole('note')).not.toHaveTextContent('Decided');
  });

  it('names who decided when the line does not', () => {
    render(<Receipt who="j.chen">dismissed the action.</Receipt>);
    expect(screen.getByRole('note').textContent).toBe('j.chen dismissed the action.');
  });

  it('shows the spinner while the undo writes, and the message of a failed undo in red', async () => {
    let fail!: (e: Error) => void;
    const onUndo = () => new Promise((_, reject) => (fail = reject));
    render(<Receipt undo={{ label: 'Undo the dismissal', onUndo }}>You dismissed the action.</Receipt>);
    const undo = screen.getByRole('button', { name: 'Undo the dismissal' });
    fireEvent.click(undo);
    expect(undo).toBeDisabled();
    await act(async () => {
      fail(new Error('The action is no longer dismissed.'));
    });
    expect(screen.getByRole('alert').textContent).toBe('The action is no longer dismissed.');
    expect(screen.getByRole('alert').className).toContain('text-danger');
    expect(undo).not.toBeDisabled();
  });

  it('NEGATIVE CONTROL: a write with no undo shows no button and no time when none is given', () => {
    render(<Receipt>soc-ai opened case 41 in Security Onion.</Receipt>);
    expect(screen.queryByRole('button')).toBeNull();
    expect(screen.getByRole('note').textContent).toBe('soc-ai opened case 41 in Security Onion.');
  });
});
