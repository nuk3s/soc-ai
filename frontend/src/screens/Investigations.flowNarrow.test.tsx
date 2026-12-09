// triage-w12 (review 2026-12-06). At 1100 px the Source and Dest column of
// Investigations printed "sr-dc01 (server, guess) 10.1.10.11 → securityonion
// (security appliance, guess) 10.1.10.46", and the pair wrapped to six lines.
// The narrow column prints the addresses, and the names and the roles stay
// in the hover. The wide row keeps them under the name.
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const listInvestigations = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  listInvestigations,
  listSavedViews: vi.fn().mockResolvedValue([]),
  getHostNames: vi.fn(async (ips: string[]) => ({
    hosts: Object.fromEntries(
      ips
        .filter((ip) => ip === '10.1.10.11')
        .map((ip) => [ip, { key: 'agent:dc', name: 'sr-dc01', role: 'server', roleGuess: true }]),
    ),
  })),
}));

import { resetHostNames } from '../lib/hostNames';
import { Investigations } from './Investigations';

const row: InvestigationRow = {
  id: 'INV-X',
  name: 'RC4-HMAC service ticket for svc_sql',
  kind: 'suricata',
  verdict: 'true_positive',
  conf: 0.72,
  host: '10.1.10.11',
  dst: '10.1.10.46',
  status: 'complete',
  when: '1d ago',
  ts: '2026-11-12T01:00:00+00:00',
  alertId: 'ev-1',
  isPrimary: true,
  fallback: false,
};

const list: InvestigationList = {
  rows: [row],
  total: 1,
  running: 0,
  truePositives: 1,
  totalAll: 1,
  active: false,
  limit: 50,
  offset: 0,
};

function windowIs(wide: boolean) {
  return vi.spyOn(window, 'matchMedia').mockImplementation(
    (query: string) =>
      ({
        matches: query.includes('min-width: 1280px') ? wide : true,
        media: query,
        onchange: null,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        addListener: () => undefined,
        removeListener: () => undefined,
        dispatchEvent: () => false,
      }) as MediaQueryList,
  );
}

let media: ReturnType<typeof windowIs> | null = null;
beforeEach(() => {
  resetHostNames();
  listInvestigations.mockReset().mockResolvedValue(list);
});
afterEach(() => {
  media?.mockRestore();
  media = null;
});

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/investigations']}>
      <Investigations />
    </MemoryRouter>,
  );

describe('the flow of a narrow Investigations row', () => {
  it('prints the addresses only, and keeps the name and the role in the hover', async () => {
    media = windowIs(false);
    mount();
    const badge = await screen.findByTestId('flow-badge');
    await waitFor(() => expect(badge.getAttribute('title')).toContain('sr-dc01 (server, guess) 10.1.10.11'));
    expect(within(badge).getByTestId('flow-src').textContent).toBe('10.1.10.11');
    expect(within(badge).queryByTestId('host-label')).toBeNull();
  });

  it('NEGATIVE CONTROL: the wide row keeps the name and the role', async () => {
    media = windowIs(true);
    mount();
    const badge = await screen.findByTestId('flow-badge');
    await waitFor(() => expect(within(badge).getByTestId('host-label').textContent).toBe('sr-dc01 (server, guess)'));
  });
});

// triage-w12 (review 2026-12-06): a lead row with no source and no
// destination printed a lone dash line under its headline.
describe('a row with no flow', () => {
  it('prints no flow line', async () => {
    const lead = { ...row, id: 'INV-LEAD', host: '—', dst: '—', findingHosts: [] };
    listInvestigations.mockReset().mockResolvedValue({ ...list, rows: [lead, row] });
    media = windowIs(false);
    mount();
    await screen.findByTestId('inv-name-INV-LEAD');
    expect(screen.queryByTestId('inv-flow-INV-LEAD')).toBeNull();
    // NEGATIVE CONTROL: a row with a flow keeps its line.
    expect(screen.getByTestId(`inv-flow-${row.id}`)).toBeTruthy();
  });
});
