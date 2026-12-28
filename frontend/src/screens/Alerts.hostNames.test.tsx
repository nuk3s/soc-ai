// The names of the machines come with the rows and with the events. A later
// read added a line to each row, and the rows moved under the pointer.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import type { HostName } from '../lib/api';

const GROUP = vi.hoisted(() => ({
  id: 'g1',
  name: 'ET SCAN Nmap Sweep',
  kind: 'suricata',
  sev: 'high',
  count: 1,
  verdict: 'untriaged',
  conf: null,
  latest: '9m ago',
  inherited: false,
  src: '10.20.30.5',
  dst: '192.0.2.1',
  events: [],
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  getAlertGroupEvents: vi.fn(),
  getHostNames: vi.fn(),
}));

import { getAlertGroupEvents, getAlerts, getHostNames } from '../lib/api';
import { resetHostNames } from '../lib/hostNames';
import { Alerts } from './Alerts';

const WS: HostName = { key: 'agent:a-ws', name: 'ws-01', role: 'workstation', roleGuess: false };
const DB: HostName = { key: 'agent:a-db', name: 'db-01', role: 'server', roleGuess: false };

const labels = () => screen.queryAllByTestId('host-label').map((e) => e.textContent);

async function open(hosts?: Record<string, HostName | null>) {
  vi.mocked(getAlerts).mockResolvedValue({ groups: [GROUP], truncated: false, other_docs: 0, hosts } as never);
  render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  await screen.findByText(GROUP.name);
}

beforeEach(() => {
  resetHostNames();
  vi.mocked(getHostNames).mockReset();
  // The read of the names never answers.
  vi.mocked(getHostNames).mockReturnValue(new Promise(() => {}));
});

it('paints the rows with the names of the list and asks for none', async () => {
  await open({ '10.20.30.5': WS, '192.0.2.1': null });
  expect(labels()).toEqual(['ws-01 (workstation)']);
  await act(async () => {});
  expect(getHostNames).not.toHaveBeenCalled();
});

it('paints the events with their names and asks for none', async () => {
  vi.mocked(getAlertGroupEvents).mockResolvedValue([
    {
      id: 'e1', src: '10.20.30.9', dst: '192.0.2.7', host: '—', sev: 'high', ts: '2026-08-22T07:30:00Z', ago: '1m',
      srcMachine: DB, dstMachine: null,
    },
  ]);
  await open({ '10.20.30.5': WS, '192.0.2.1': null });
  fireEvent.click(screen.getByText(GROUP.name));
  await screen.findByTestId('event-time');
  expect(labels()).toContain('db-01 (server)');
  await act(async () => {});
  expect(getHostNames).not.toHaveBeenCalled();
});

it('NEGATIVE CONTROL: a list of an older server has no names, so the page asks', async () => {
  await open();
  await waitFor(() => expect(getHostNames).toHaveBeenCalledWith(['10.20.30.5', '192.0.2.1']));
  expect(labels()).toEqual([]);
});
