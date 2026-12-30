// The detection-kind badge on an alert group row.
//
// 'alert' is the feed's generic kind: what `_kind_for` returns for an
// alert-labelled document whose `event.dataset` is not one of the three it
// maps. On the measured grid that was 37 of the 40 alerts in the 24 hour
// queue, all of them Elastic Defend endpoint alerts, and every one of them
// wore a SURICATA badge because the value was coerced to a detector the SPA
// happened to know. No Suricata sensor produced them and they carry no network
// flow at all, so the badge named the wrong tool and implied the wrong shape of
// evidence.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';

const ENDPOINT = vi.hoisted(() => ({
  id: 'g-endpoint',
  name: 'Ingress Tool Transfer via CURL',
  kind: 'alert',
  sev: 'unknown',
  count: 20,
  verdict: 'untriaged',
  conf: null,
  latest: '14m ago',
  inherited: false,
  events: [],
}));

const SURICATA = vi.hoisted(() => ({
  id: 'g-suricata',
  name: 'ET SCAN Suspicious Probe',
  kind: 'suricata',
  sev: 'high',
  count: 4,
  verdict: 'untriaged',
  conf: null,
  latest: '9m ago',
  inherited: false,
  events: [],
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [ENDPOINT, SURICATA], truncated: false, other_docs: 0 }),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));

import { getAlerts } from '../lib/api';
import { Alerts } from './Alerts';

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );

describe('the detection-kind badge', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  // P-14: the detector left the closed row, and the open row names it.
  const openRow = async (name: string) => {
    fireEvent.click(await screen.findByRole('button', { name: `Show the events of ${name}` }));
    return screen.findByTestId('alert-row-more');
  };

  it('shows no detector on a closed row', async () => {
    mount();
    await screen.findByText(ENDPOINT.name);
    expect(screen.queryByText('suricata')).toBeNull();
    expect(screen.queryByText('alert')).toBeNull();
  });

  it('names the generic type for what it is, and not a Suricata hit', async () => {
    mount();
    const more = await openRow(ENDPOINT.name);
    expect(within(more).getByText('alert')).toBeTruthy();
    expect(within(more).queryByText('suricata')).toBeNull();
  });

  it('leaves a real detector type alone', async () => {
    mount();
    expect(within(await openRow(SURICATA.name)).getByText('suricata')).toBeTruthy();
  });

  it('keeps the detector on the closed rows where one name stands on two types', async () => {
    vi.mocked(getAlerts).mockResolvedValueOnce({
      groups: [SURICATA, { ...SURICATA, id: 'g-sigma', kind: 'sigma' }],
      truncated: false,
      other_docs: 0,
    } as never);
    mount();
    expect(await screen.findByText('suricata')).toBeTruthy();
    expect(screen.getByText('sigma')).toBeTruthy();
  });
});
