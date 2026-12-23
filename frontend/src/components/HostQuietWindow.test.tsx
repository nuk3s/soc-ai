// The live half of the host page when the window holds nothing: one line, not
// three empty panels and four zero tiles (review 2026-12-05, system-19).
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { HostQuietWindow, lastDayAlertsHref } from './HostQuietWindow';
import { hostWindowOf } from '../lib/hostWindow';

const mount = (lastSeen: string | null, range: '24h' | '7d' = '24h', onShowWeek = vi.fn()) => {
  render(
    <MemoryRouter>
      <HostQuietWindow ip="10.99.0.40" win={hostWindowOf(range)} lastSeen={lastSeen} onShowWeek={onShowWeek} />
    </MemoryRouter>,
  );
  return onShowWeek;
};

describe('HostQuietWindow', () => {
  it('states the empty window and the last event, with the alerts of that day', () => {
    mount('2026-09-02T13:19:00Z');
    expect(screen.getByTestId('host-quiet-sentence').textContent).toBe(
      'No connection, no logon and no alert for this host in the last 24 hours. The last grid event of the machine is from 2026-09-02 13:19 UTC.',
    );
    const link = screen.getByTestId('host-quiet-alerts');
    expect(link.getAttribute('href')).toBe(lastDayAlertsHref('10.99.0.40', '2026-09-02T13:19:00Z'));
    expect(link.getAttribute('href')).toContain('range=custom');
    expect(link.getAttribute('href')).toContain(encodeURIComponent('2026-09-01T13:19:00.000Z'));
    expect(screen.queryByTestId('host-quiet-week')).toBeNull();
  });

  it('offers 7 days when the last event is inside them', () => {
    const recent = new Date(Date.now() - 3 * 24 * 3600 * 1000).toISOString();
    const onShowWeek = mount(recent);
    fireEvent.click(screen.getByTestId('host-quiet-week'));
    expect(onShowWeek).toHaveBeenCalledTimes(1);
  });

  it('states no last event when the sweep holds none', () => {
    // NEGATIVE CONTROL: no time, no control.
    mount(null);
    expect(screen.queryByTestId('host-quiet-last')).toBeNull();
    expect(screen.queryByTestId('host-quiet-alerts')).toBeNull();
    expect(screen.queryByTestId('host-quiet-week')).toBeNull();
  });
});
