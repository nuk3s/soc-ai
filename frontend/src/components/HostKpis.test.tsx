// Each count word of the cards agrees with its number. One investigated alert
// can stand for a group of 4 grid alerts, so the verdict line names it.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { hostWindowOf } from '../lib/hostWindow';
import type { HostActivity } from '../lib/types';
import { HostKpis } from './HostKpis';

const activity = (n: number): HostActivity =>
  ({
    alerts: n,
    alerts_7d: n,
    users: Array.from({ length: n }, (_, i) => ({ name: `user-${i}`, count: 1 })),
    volume: [{ ts: new Date(Date.now() - 2 * 3_600_000).toISOString(), events: n }],
    peers: Array.from({ length: n }, (_, i) => ({ ip: `10.20.30.${i + 1}` })),
    peers_truncated: false,
  }) as unknown as HostActivity;

const mount = (n: number) =>
  render(
    <MemoryRouter>
      <HostKpis ip="10.20.30.5" services={[]} activity={activity(n)} state="ok" win={hostWindowOf('24h')} alertVerdicts={n} />
    </MemoryRouter>,
  );

describe('the count words of the host cards', () => {
  it('reads in the singular for one item', () => {
    mount(1);
    expect(screen.getByTestId('kpi-alert-verdicts').textContent).toBe(
      '1 investigated alert with the verdict True positive or Needs more info',
    );
    expect(screen.getByTestId('kpi-alerts')).toHaveTextContent('alert that names this host');
    expect(screen.getByTestId('kpi-users')).toHaveTextContent('account seen authenticating');
    expect(screen.getByTestId('kpi-events')).toHaveTextContent(/1connection record · .*1 peer$/);
    expect(screen.getByTestId('kpi-events-spark').title).toMatch(/with 1 connection event\.$/);
  });

  it('reads in the plural for more than one item', () => {
    mount(2);
    expect(screen.getByTestId('kpi-alert-verdicts').textContent).toBe(
      '2 investigated alerts with the verdict True positive or Needs more info',
    );
    expect(screen.getByTestId('kpi-alerts')).toHaveTextContent('alerts that name this host');
    expect(screen.getByTestId('kpi-users')).toHaveTextContent('accounts seen authenticating');
    expect(screen.getByTestId('kpi-events')).toHaveTextContent(/2connection records · .*2 peers$/);
    expect(screen.getByTestId('kpi-events-spark').title).toMatch(/with 2 connection events\.$/);
  });
});
