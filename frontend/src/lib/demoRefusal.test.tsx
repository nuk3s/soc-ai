import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import { ApiError } from './api';
import { DEMO_ACTION_NOTE, DemoRefusal, demoRefusal } from './demo';

describe('demoRefusal', () => {
  it('gives the hint of a refusal that the demo sent', () => {
    const hint = 'The demo cannot replay this investigation. A live deployment starts a new investigation.';
    expect(demoRefusal(new ApiError(hint, 403, 'demo_mode'))).toBe(hint);
  });

  it('gives the demo sentence when the refusal has no hint', () => {
    expect(demoRefusal(new ApiError('', 403, 'demo_mode'))).toBe(DEMO_ACTION_NOTE);
  });

  it('leaves each other error to its own words', () => {
    expect(demoRefusal(new ApiError('Only an admin.', 403, 'admin_required'))).toBeNull();
    expect(demoRefusal(new Error('network'))).toBeNull();
    expect(demoRefusal(undefined)).toBeNull();
  });

  it('shows the sentence as a status with no alert role, and closes', () => {
    const close = vi.fn();
    render(<DemoRefusal text={DEMO_ACTION_NOTE} onDismiss={close} />);
    expect(screen.getByRole('status')).toHaveTextContent(DEMO_ACTION_NOTE);
    expect(screen.queryByRole('alert')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(close).toHaveBeenCalledOnce();
  });
});
