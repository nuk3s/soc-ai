// Review 2, finding 3: the rows of Alerts printed whole paragraphs of model
// text. A row with no stored rationale printed the whole summary, up to
// 1,072 characters, and the compact density changed only the padding. The
// row now states the first whole sentence, the expanded row states the whole
// text, and the compact row is one line with no reason.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));

import { getAlerts } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';
import { openViewMenu } from '../test/viewMenu';

const FIRST = 'Internal host 192.0.2.24 sent 34 POST requests to a known command server.';
const REST = 'The requests kept a fixed interval of 60 seconds. No user was logged on at the time.';

const group = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'g1',
  name: 'ETPRO TROJAN Example CnC Activity',
  kind: 'suricata',
  sev: 'high',
  count: 4,
  verdict: 'true_positive',
  conf: 0.9,
  latest: '2h ago',
  inherited: false,
  events: [],
  invId: 'INV-1',
  src: '192.0.2.24',
  dst: '203.0.113.9',
  headline: `${FIRST} ${REST}`,
  ...o,
});

const mount = async (groups: AlertGroup[]) => {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  render(
    <MemoryRouter initialEntries={['/alerts?range=30d']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  return (await screen.findByText(groups[0].name)).closest('[data-group-key]') as HTMLElement;
};

describe('the reason of an Alerts row', () => {
  it('states the first whole sentence on the row and the whole text in the expanded row', async () => {
    const row = await mount([group()]);
    expect(within(row).getByTestId('alert-reason').textContent).toBe(FIRST);
    expect(within(row).queryByTestId('alert-reason-full')).toBeNull();
    fireEvent.click(within(row).getByTestId('alert-name'));
    const full = await within(row).findByTestId('alert-reason-full');
    expect(full.textContent).toBe(`${FIRST} ${REST}`);
  });

  it('states a reason of one sentence on the row and adds no copy to the expanded row (negative control)', async () => {
    const row = await mount([group({ headline: FIRST })]);
    expect(within(row).getByTestId('alert-reason').textContent).toBe(FIRST);
    fireEvent.click(within(row).getByTestId('alert-name'));
    await screen.findByText(/No events in window/);
    expect(within(row).queryByTestId('alert-reason-full')).toBeNull();
  });
});

describe('the density of an open row', () => {
  it.each(['comfortable', 'compact'])('states the sensor one time in the %s density', async (density) => {
    const row = await mount([group({ host: 'so-sensor' })]);
    openViewMenu();
    fireEvent.click(screen.getByRole('button', { name: density === 'compact' ? 'Compact density' : 'Comfortable density' }));
    fireEvent.click(within(row).getByTestId('alert-name'));
    expect(within(row).getByTestId('alert-row-more')).toBeInTheDocument();
    expect(within(row).getAllByText('so-sensor')).toHaveLength(1);
  });
});

describe('the compact density of Alerts', () => {
  it('puts the name and the flow on one line, and moves the reason to the expanded row', async () => {
    const row = await mount([group()]);
    expect(within(row).getByTestId('alert-title-stack').className).toContain('flex-col');
    openViewMenu();
    fireEvent.click(screen.getByRole('button', { name: 'Compact density' }));
    expect(within(row).getByTestId('alert-title-stack').className).toContain('flex-row');
    expect(within(row).getByTestId('alert-title-stack').className).not.toContain('flex-col');
    expect(within(row).getByTestId('alert-actions-cell').className).toContain('flex-row');
    expect(within(row).queryByTestId('alert-reason')).toBeNull();
    // The expanded row states the whole reason.
    fireEvent.click(within(row).getByTestId('alert-name'));
    expect((await within(row).findByTestId('alert-reason-full')).textContent).toBe(`${FIRST} ${REST}`);
  });
});
