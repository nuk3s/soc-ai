// The control "Close with no verdict" (lab round 2026-11-22, EX4). The page
// and the queue row show it by the field of the server: the investigation
// waits in Needs you with a verdict that is not settled. The confirm states
// the write before the press, and a refusal of the server stays in the
// confirm.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  closeWithNoVerdict: vi.fn(),
  getInvestigation: vi.fn(),
}));

import { ApiError, closeWithNoVerdict, getInvestigation } from '../lib/api';
import { CLOSE_NO_VERDICT_QUEUE, CloseNoVerdict } from './CloseNoVerdict';

afterEach(() => {
  cleanup();
  vi.mocked(closeWithNoVerdict).mockReset();
  vi.mocked(getInvestigation).mockReset();
});

describe('CloseNoVerdict', () => {
  it('states the write before the press', () => {
    render(<CloseNoVerdict invId="INV-1" onDone={() => {}} />);
    // NEGATIVE CONTROL: the confirm is closed until the press.
    expect(screen.queryByTestId('close-no-verdict-confirm')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Close with no verdict' }));
    // The control shows only for an item of Needs you, so the sentence names the queue.
    expect(screen.getByTestId('close-no-verdict-confirm')).toHaveTextContent(
      'This takes the investigation out of Needs you. The verdict stays as it is. soc-ai writes nothing to Security Onion.',
    );
  });

  it('has the frame on the investigation page, which passes no variant', () => {
    render(<CloseNoVerdict invId="INV-1" onDone={() => {}} />);
    expect(screen.getByTestId('close-no-verdict')).toHaveAttribute('data-variant', 'secondary');
  });

  it('keeps the refusal of the server in the confirm', async () => {
    vi.mocked(closeWithNoVerdict).mockRejectedValue(new Error('This item is closed already.'));
    const onDone = vi.fn();
    render(<CloseNoVerdict invId="INV-1" onDone={onDone} />);
    fireEvent.click(screen.getByRole('button', { name: 'Close with no verdict' }));
    const confirm = screen.getByTestId('close-no-verdict-confirm');
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'Old.' } });
    fireEvent.click(within(confirm).getByRole('button', { name: 'Close with no verdict' }));
    expect(await within(confirm).findByRole('alert')).toHaveTextContent('This item is closed already.');
    expect(onDone).not.toHaveBeenCalled();
    // The press was off during the write, and a browser drops its focus. The
    // next letters are text of the reason (panel 1.6.2, M6).
    expect(within(confirm).getByLabelText('Reason')).toHaveFocus();
  });

  // Panel 1.6.2, M6: the form took the place of its button with no focus, so
  // each letter of the reason was a shortcut of the page.
  const opener = () => screen.getByTestId('close-no-verdict');
  const openForm = () => {
    opener().focus();
    fireEvent.click(opener());
    return screen.getByLabelText('Reason');
  };

  it('focuses the reason, which reads what the press writes', () => {
    render(<CloseNoVerdict invId="INV-1" onDone={() => {}} />);
    // CONTROL: the first render takes no focus.
    expect(document.body).toHaveFocus();
    const reason = openForm();
    expect(reason).toHaveFocus();
    expect(reason).toHaveAccessibleDescription(CLOSE_NO_VERDICT_QUEUE);
  });

  it('Cancel gives the focus back to the button', () => {
    render(<CloseNoVerdict invId="INV-1" onDone={() => {}} />);
    openForm();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(opener()).toHaveFocus();
  });

  it('Escape closes the form only, and keeps the text', () => {
    const drawer = vi.fn();
    window.addEventListener('keydown', drawer);
    render(<CloseNoVerdict invId="INV-1" onDone={() => {}} />);
    const reason = openForm();
    fireEvent.change(reason, { target: { value: 'Old wo' } });
    fireEvent.keyDown(reason, { key: 'Escape' });
    expect(screen.queryByTestId('close-no-verdict-confirm')).toBeNull();
    expect(opener()).toHaveFocus();
    expect(drawer).not.toHaveBeenCalled();
    window.removeEventListener('keydown', drawer);
    expect(openForm()).toHaveValue('Old wo');
  });

  it('a stored close moves the focus to the row, also after an earlier Cancel', async () => {
    vi.mocked(closeWithNoVerdict).mockResolvedValue({ needsYouCleared: 'Closed.' } as never);
    const onDone = vi.fn();
    render(
      <div tabIndex={-1} data-testid="row">
        <CloseNoVerdict invId="INV-1" onDone={onDone} />
      </div>,
    );
    openForm();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    fireEvent.change(openForm(), { target: { value: 'Old.' } });
    const press = screen.getByRole('button', { name: 'Close with no verdict' });
    press.focus();
    fireEvent.click(press);
    await waitFor(() => expect(onDone).toHaveBeenCalledWith('Closed.'));
    expect(screen.getByTestId('row')).toHaveFocus();
  });
});

// Dogfood 2026-12-25, NY-05: a colleague closed the item first. The refusal
// named no person, and it asked the analyst to undo that decision.
describe('a close that a colleague made first', () => {
  const COLLEAGUE = 'robin closed this item with no verdict at 2026-12-25 22:03 UTC. Reason: Old.';
  const press = () => {
    fireEvent.click(screen.getByTestId('close-no-verdict'));
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Old.' } });
    fireEvent.click(screen.getByRole('button', { name: 'Close with no verdict' }));
  };

  it('gives the line of the colleague and the put back of the server', async () => {
    vi.mocked(closeWithNoVerdict).mockRejectedValue(new ApiError('This item is closed already.', 409, 'already_cleared'));
    vi.mocked(getInvestigation).mockResolvedValue({ id: 'INV-1', needsYouCleared: COLLEAGUE, canPutBack: true } as never);
    const onDone = vi.fn();
    render(<CloseNoVerdict invId="INV-1" onDone={onDone} />);
    press();
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(COLLEAGUE, { canPutBack: true }));
    // The form closes in a render after onDone. The button is back in that render.
    expect(await screen.findByTestId('close-no-verdict')).toBeInTheDocument();
    expect(screen.queryByTestId('close-no-verdict-confirm')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it.each([
    ['the read fails', () => vi.mocked(getInvestigation).mockRejectedValue(new Error('no answer'))],
    ['the read holds no close', () => vi.mocked(getInvestigation).mockResolvedValue({ id: 'INV-1', needsYouCleared: null } as never)],
  ])('keeps the form with the line of the server when %s', async (_name, read) => {
    vi.mocked(closeWithNoVerdict).mockRejectedValue(new ApiError('This item is closed already.', 409, 'already_cleared'));
    read();
    const onDone = vi.fn();
    render(<CloseNoVerdict invId="INV-1" onDone={onDone} />);
    press();
    expect(await screen.findByRole('alert')).toHaveTextContent('This item is closed already.');
    expect(screen.getByLabelText('Reason')).toHaveValue('Old.');
    expect(onDone).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: another refusal keeps the form and reads nothing', async () => {
    vi.mocked(closeWithNoVerdict).mockRejectedValue(new ApiError('It does not wait.', 409, 'not_waiting'));
    render(<CloseNoVerdict invId="INV-1" onDone={() => {}} />);
    press();
    expect(await screen.findByRole('alert')).toHaveTextContent('It does not wait.');
    expect(getInvestigation).not.toHaveBeenCalled();
  });
});
