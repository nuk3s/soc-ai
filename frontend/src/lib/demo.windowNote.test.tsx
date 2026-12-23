// The demo widened each list to 30 days with no note (outside review 2, A5).
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { DEMO_WINDOW_NOTE, DemoProvider, DemoWindowNote } from './demo';

describe('DemoWindowNote', () => {
  it('states the window of the demo while the list keeps it', () => {
    render(
      <DemoProvider demo>
        <DemoWindowNote show />
      </DemoProvider>,
    );
    expect(screen.getByTestId('demo-window-note').textContent).toBe(DEMO_WINDOW_NOTE);
    // The 24 hour filter shows detections, so not each event is older.
    expect(DEMO_WINDOW_NOTE).toContain('Some of its seeded events are older than one day.');
  });

  it('shows nothing outside the demo or after the analyst picks a window', () => {
    const { rerender } = render(<DemoWindowNote show />);
    expect(screen.queryByTestId('demo-window-note')).toBeNull();
    rerender(
      <DemoProvider demo>
        <DemoWindowNote show={false} />
      </DemoProvider>,
    );
    expect(screen.queryByTestId('demo-window-note')).toBeNull();
  });
});
