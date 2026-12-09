// The control "Close with no verdict" (lab round 2026-11-22, EX4). The page
// and the queue row show it by the field of the server: the investigation
// waits in Needs you with a verdict that is not settled. The confirm states
// the write before the press, and a refusal of the server stays in the
// confirm.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  closeWithNoVerdict: vi.fn(),
}));

import { closeWithNoVerdict } from '../lib/api';
import { CloseNoVerdict } from './CloseNoVerdict';

afterEach(() => {
  cleanup();
  vi.mocked(closeWithNoVerdict).mockReset();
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
  });
});
