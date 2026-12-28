// The role of a machine with no name (visual dogfood, CI-46). The row read
// "(server, guess) 10.40.50.7", with the bracket before the address.
import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHostNames: vi.fn(),
}));

import { getHostNames, type HostName } from '../lib/api';
import { resetHostNames } from '../lib/hostNames';
import { FlowBadge, HostLabel } from './FlowBadge';

const HOSTS: Record<string, HostName> = {
  '10.20.30.5': { key: 'agent:a-ws', name: 'ws-01', role: 'workstation', roleGuess: false },
  '10.40.50.7': { key: 'ip:10.40.50.7', name: null, role: 'server', roleGuess: true },
};

beforeEach(() => {
  resetHostNames();
  vi.mocked(getHostNames).mockReset();
  vi.mocked(getHostNames).mockImplementation(async (ips) => ({
    hosts: Object.fromEntries(ips.filter((ip) => ip in HOSTS).map((ip) => [ip, HOSTS[ip]])),
  }));
});

describe('the role of a machine with no name', () => {
  it('follows the address and its port, and the hover agrees', async () => {
    render(<FlowBadge src="10.20.30.5" dst="10.40.50.7" port={445} />);
    await waitFor(() =>
      expect(screen.getByTestId('flow-badge').textContent).toBe('ws-01 (workstation)10.20.30.5→10.40.50.7:445(server, guess)'),
    );
    expect(screen.getByTestId('flow-badge').getAttribute('title')).toBe(
      'ws-01 (workstation) 10.20.30.5 → 10.40.50.7 (server, guess)',
    );
  });

  it('follows an address that a surface prints by hand', async () => {
    const hand = (value: string) => (
      <p data-testid={value}>
        <HostLabel value={value} />
        {value}
        <HostLabel value={value} after />
      </p>
    );
    render(
      <>
        {hand('10.40.50.7')}
        {hand('10.20.30.5')}
        {hand('10.40.50.9')}
      </>,
    );
    await waitFor(() => expect(screen.getByTestId('10.40.50.7').textContent).toBe('10.40.50.7 (server, guess)'));
    // NEGATIVE CONTROLS: a name stays before the address, and an unknown
    // address stands alone.
    expect(screen.getByTestId('10.20.30.5').textContent).toBe('ws-01 (workstation) 10.20.30.5');
    expect(screen.getByTestId('10.40.50.9').textContent).toBe('10.40.50.9');
  });
});
