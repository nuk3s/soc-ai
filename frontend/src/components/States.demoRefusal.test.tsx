// A page read that the demo refuses. The card said "Could not load the alerts"
// and kept the reason behind Details, so a visitor over the limit of requests
// saw a broken product for a minute.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { ApiError } from '../lib/api';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { ErrorState } from './States';

const RATE = 'The demo gets too many requests from you. Try again in one minute.';
const OVERLOAD = 'The demo has too many requests now. Try again in one minute.';

afterEach(() => {
  cleanup();
  setDemoCopy(NO_COPY);
});

describe('the card of a failed read', () => {
  it.each([
    ['demo_rate', 429, RATE],
    ['demo_overload', 503, OVERLOAD],
  ])('states the refusal %s of the demo as the reason', (reason, status, hint) => {
    // The limit refuses the read of the state too, so the form is not known.
    setDemoCopy({ ...NO_COPY, mode: 'unknown' });
    // The caller guesses a cause from the status. The demo states the true one.
    render(<ErrorState error={new ApiError(hint, status, reason)} label="the alerts" onRetry={() => {}} reason="The grid did not answer." />);
    expect(screen.getByTestId('error-reason')).toHaveTextContent(hint);
    expect(screen.getAllByText(hint)).toHaveLength(1);
    expect(screen.queryByText('The grid did not answer.')).toBeNull();
    expect(screen.queryByText('Details')).toBeNull();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('keeps its form in the demo with no copies', () => {
    render(<ErrorState error={new ApiError('The demo is read-only.', 403, 'demo_mode')} />);
    expect(screen.queryByTestId('error-reason')).toBeNull();
    expect(screen.getByText('Details')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: keeps the reason of the caller and the raw error for another failure', () => {
    setDemoCopy({ ...NO_COPY, mode: 'open' });
    render(<ErrorState error={new ApiError('HTTP 503', 503, 'grid_unavailable')} label="the alerts" reason="The grid did not answer." />);
    expect(screen.getByTestId('error-reason')).toHaveTextContent('The grid did not answer.');
    expect(screen.getByText('Details')).toBeInTheDocument();
    expect(screen.getByText('HTTP 503')).toBeInTheDocument();
  });
});
