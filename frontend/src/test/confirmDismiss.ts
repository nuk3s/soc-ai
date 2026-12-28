import { fireEvent, screen, waitFor } from '@testing-library/react';
import { onRow } from './rowNames';

/** Press "Confirm dismiss". The Dismiss of a true positive on Needs you asks
 *  first, from the pointer and from the key d (panel of 1.6.2, M1). */
export async function confirmDismiss() {
  // A list read can put a new button in the place of the first one, so each
  // try reads the button again.
  const confirm = await waitFor(() => {
    const button = screen.getByRole<HTMLButtonElement>('button', { name: onRow('Confirm dismiss') });
    if (button.disabled) throw new Error('The confirm reads its scope.');
    return button;
  });
  fireEvent.click(confirm);
}
