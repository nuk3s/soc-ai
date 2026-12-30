// The title of the chart on Alerts (AL2-12, second visual dogfood of 1.6.2).
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  listSavedViews: vi.fn(),
}));

import { getAlerts, getMe, listSavedViews } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts } from './Alerts';

const GROUP = {
  id: 'g1', name: 'ET INFO Test Session', kind: 'suricata', sev: 'high', count: 1, verdict: 'false_positive',
  conf: 0.9, latest: '2m ago', inherited: false, events: [],
} as unknown as AlertGroup;
const PLAIN = 'Volume and outcomes · last 7 days';
const WHOLE = `${PLAIN} · every view, severity, and verdict`;

beforeEach(() => {
  vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf([GROUP]));
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

async function title(search: string): Promise<string | null> {
  render(
    <MemoryRouter initialEntries={[`/alerts?range=7d${search}`]}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  return (await screen.findByTestId('alert-outcomes-title')).textContent;
}

describe('the title of the chart on Alerts (AL2-12)', () => {
  it.each([
    ['a view', '&view=mine'],
    ['a severity', '&sev=critical'],
    ['a verdict', '&verdict=untriaged'],
  ])('says what the chart covers while %s narrows the list', async (_what, search) => {
    expect(await title(search)).toBe(WHOLE);
  });

  it('NEGATIVE CONTROL: names the window only for the whole list', async () => {
    expect(await title('')).toBe(PLAIN);
    // The view "Critical" of the page narrows it.
    fireEvent.click(screen.getByRole('button', { name: /^Critical/ }));
    await waitFor(() => expect(screen.getByTestId('alert-outcomes-title').textContent).toBe(WHOLE));
  });

  it('NEGATIVE CONTROL: a search changes no title, because the chart obeys it', async () => {
    expect(await title('&q=example')).toBe(PLAIN);
  });
});
