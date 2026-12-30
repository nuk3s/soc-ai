// The list of the peers under the map in a narrow window (WK-04).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { HostPeer } from '../lib/types';

vi.mock('./Graph', () => ({ Graph: () => <div data-testid="map" /> }));

import { PeerGraph } from './PeerGraph';

const peer = (ip: string, over: Partial<HostPeer> = {}): HostPeer => ({
  ip,
  hostname: null,
  direction: 'out',
  ports: [443],
  events: 12,
  alerted: false,
  ...over,
});

describe('the list of the peers under the map', () => {
  const mount = (peers: HostPeer[]) =>
    render(
      <MemoryRouter>
        <PeerGraph ip="192.0.2.10" peers={peers} />
      </MemoryRouter>,
    );

  it('states the name, the address, the events and the alert of each peer', () => {
    mount([
      peer('192.0.2.20', { hostname: 'files01', alerted: true, machine_key: 'agent:a2' }),
      peer('198.51.100.4', { events: 1 }),
      // The machine is no peer of itself.
      peer('192.0.2.10'),
    ]);
    const list = screen.getByTestId('peer-list');
    expect(list.className).toContain('min-[480px]:hidden');
    // The map stays first.
    expect(screen.getByTestId('map').compareDocumentPosition(list) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const items = within(list).getAllByRole('listitem');
    expect(items.map((i) => (i.textContent ?? '').replace(/\s+/g, ' ').trim())).toEqual([
      'files01 192.0.2.20 12 events An alert names this peer.',
      '198.51.100.4 1 event',
    ]);
    expect(within(items[0]!).getByRole('link')).toHaveAttribute('href', '/hosts/agent%3Aa2');
  });

  it('NEGATIVE CONTROL: no peer gives no list', () => {
    mount([peer('192.0.2.10')]);
    expect(screen.queryByTestId('peer-list')).toBeNull();
  });
});
