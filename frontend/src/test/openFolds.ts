import { fireEvent, render, screen, type RenderResult } from '@testing-library/react';
import type { ReactElement } from 'react';

/** The folds of the investigation page that are closed at the load (P-14). */
const FOLDS = ['Investigation', 'Alert details', 'Investigation timeline'];

/** Render an investigation and open its closed folds, for a test of what
 *  they hold. */
export function renderOpen(ui: ReactElement): RenderResult {
  const view = render(ui);
  for (const name of FOLDS) {
    const fold = screen.queryByRole('button', { name, expanded: false });
    if (fold) fireEvent.click(fold);
  }
  return view;
}
