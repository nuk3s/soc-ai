import { fireEvent, screen } from '@testing-library/react';

/** Open the "View" menu of a list toolbar: the density, the sort and Save view
 *  (P-14). An open menu stays open. */
export function openViewMenu(): void {
  const trigger = screen.getByRole('button', { name: 'View' });
  if (trigger.getAttribute('aria-expanded') !== 'true') fireEvent.click(trigger);
}
