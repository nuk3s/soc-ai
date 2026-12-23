// Walk 3, objects-x12: a failed read of the live activity showed an amber
// frame and an amber title. Amber is for what waits on the analyst, and a
// failed read waits on nobody, so the state is neutral.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { HostActivityRow } from './HostActivityRow';
import { hostWindowOf } from '../lib/hostWindow';

describe('HostActivityRow: a failed read', () => {
  it('states the failure in the neutral tone with a Retry', () => {
    render(
      <MemoryRouter>
        <HostActivityRow
          ip="10.0.0.5"
          activity={null}
          state="down"
          error={new Error('The grid timed out.')}
          loading={false}
          win={hostWindowOf('24h')}
          onRetry={() => {}}
        />
      </MemoryRouter>,
    );
    const box = screen.getByTestId('activity-degraded');
    expect(box.className).not.toMatch(/warn/);
    expect(box.innerHTML).not.toMatch(/text-warn|bg-warn|border-warn/);
    expect(box).toHaveTextContent('The grid timed out.');
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});
