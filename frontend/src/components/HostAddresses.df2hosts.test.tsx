// The Events column of the address table of a host (P-04).
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { MachineDetail } from '../lib/types';
import { HostAddresses } from './HostAddresses';

const at = new Date(Date.now() - 3_600_000).toISOString();
const machine = (agent: MachineDetail['agent']) =>
  ({
    primary_ip: '192.0.2.10',
    addresses: [{ ip: '192.0.2.10', kind: 'agent', primary: true, first_seen: at, last_seen: at, events: 2567 }],
    containers: [],
    agent,
  }) as unknown as MachineDetail;

describe('the Events column of the address table', () => {
  const head = (agent: MachineDetail['agent']) => {
    render(
      <MemoryRouter>
        <HostAddresses machine={machine(agent)} focusAddress={null} focusField={null} windowDays={14} builtAt={at} />
      </MemoryRouter>,
    );
    return screen.getByRole('columnheader', { name: 'Network events, last 14 days' });
  };

  it('names the network events and states what the head of the page adds', () => {
    expect(head({ id: 'a1', name: 'web01', os: null, last_report: null }).getAttribute('title')).toBe(
      'The count at the top of the page also holds the events of the agent on this machine.',
    );
  });

  it('NEGATIVE CONTROL: a machine with no agent has no such hover', () => {
    expect(head(null).getAttribute('title')).toBeNull();
  });
});
