// The second walk on the range, 2026-11-23, K3. The page of 127.0.0.1 and of
// 169.254.10.10 read "127.0.0.1 is an external address. It is outside the
// internal ranges." The configured internal ranges decide the type of the API
// (walk O1), and the type stays. No analyst calls a loopback address external,
// so the first sentence names the class of a loopback, a link-local and a
// documentation address. The chip and the breadcrumb keep the type.
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { EntityDetail } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEntity: vi.fn(),
  resolveMachine: vi.fn(),
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  // The traffic read stays in work. These tests read the header only.
  getHostActivity: vi.fn(() => new Promise(() => {})),
}));

import { ApiError, getEntity, getLeads, getObservations, resolveMachine } from '../lib/api';
import { Entity } from './Entity';

const external = (value: string, type: EntityDetail['type'] = 'external_address'): EntityDetail =>
  ({
    value,
    kind: 'ip',
    type,
    host_key: null,
    first_seen: null,
    last_seen: null,
    timeline: [],
    summary: { investigationCount: 0, huntFindingCount: 0, latestVerdict: null },
  }) as never;

const open = async (value: string, type?: EntityDetail['type']) => {
  vi.mocked(getEntity).mockResolvedValue(external(value, type));
  const view = render(
    <MemoryRouter initialEntries={[`/entity/${value}`]}>
      <Routes>
        <Route path="/entity/:value" element={<Entity />} />
      </Routes>
    </MemoryRouter>,
  );
  const identity = (await screen.findByTestId('entity-identity')).textContent;
  const chip = screen.getByTestId('entity-type').textContent;
  view.unmount();
  return { identity, chip };
};

beforeEach(() => {
  vi.mocked(getEntity).mockReset();
  vi.mocked(getObservations).mockReset().mockResolvedValue({ entity: '', days: 7, observations: [] });
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(resolveMachine)
    .mockReset()
    .mockRejectedValue(new ApiError('No machine holds this value.', 404, 'no_host'));
});

describe('the first sentence of an address outside the internal ranges', () => {
  it('names a loopback address', async () => {
    const page = await open('127.0.0.1');
    expect(page.identity).toBe('127.0.0.1 is a loopback address. It is outside the internal ranges.');
    // The chip keeps the type of the API.
    expect(page.chip).toBe('external address');
  });

  it('names a link-local address', async () => {
    const page = await open('169.254.10.10');
    expect(page.identity).toBe('169.254.10.10 is a link-local address. It is outside the internal ranges.');
    expect(page.chip).toBe('external address');
  });

  it('calls a documentation address external, as the demo and the range use those ranges for an attacker', async () => {
    expect((await open('198.51.100.77')).identity).toBe(
      '198.51.100.77 is an external address.',
    );
    expect((await open('192.0.2.44')).identity).toBe(
      '192.0.2.44 is an external address.',
    );
    expect((await open('203.0.113.7')).identity).toBe(
      '203.0.113.7 is an external address.',
    );
  });

  it('names the same classes for an IPv6 address', async () => {
    expect((await open('::1')).identity).toBe('::1 is a loopback address. It is outside the internal ranges.');
    expect((await open('fe80::1')).identity).toBe('fe80::1 is a link-local address. It is outside the internal ranges.');
    expect((await open('2001:db8::5')).identity).toBe(
      '2001:db8::5 is an external address.',
    );
  });

  // NEGATIVE CONTROL. A public address and a shared address of a carrier
  // are in none of the three classes, and stay external.
  it('NEGATIVE CONTROL: keeps the word external for every other address', async () => {
    const google = await open('8.8.4.4');
    expect(google.identity).toBe('8.8.4.4 is an external address.');
    expect(google.chip).toBe('external address');
    expect((await open('100.64.3.9')).identity).toBe('100.64.3.9 is an external address.');
    // The edges of the classes: 126.x, 169.253.x, 198.51.101.x and 2001:db9::
    // are none of them.
    for (const value of ['126.255.255.255', '169.253.1.1', '198.51.101.1', '192.0.3.1', '2001:db9::1', 'fec0::1']) {
      expect((await open(value)).identity).toBe(`${value} is an external address.`);
    }
  });

  // NEGATIVE CONTROL. The configured internal ranges decide the type. An
  // operator who lists a range as internal keeps the internal sentence.
  it('NEGATIVE CONTROL: keeps the internal sentence when the type is internal', async () => {
    const page = await open('127.0.0.1', 'address');
    expect(page.identity).toBe('127.0.0.1 is an internal address. No machine holds it.');
    expect(page.chip).toBe('address');
  });
});
