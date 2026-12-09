// The reads of one host page load (host page speed, 2026-11-24). A machine
// page sent twelve reads at once that each expanded the host to every key of
// its machine on the server. Twelve such reads in parallel took about 6 s on
// production. The page now sends one count read for the lead tabs, no count of
// the open leads while their list is not full, one observations read for the
// hero and the panel, and one read of the grid gaps for the rate and the strip. The test counts each HTTP read of the page through
// the fetch of the browser, with the real api functions.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { HostDetail } from './HostDetail';

const PRIMARY = '192.0.2.10';
const KEY = 'agent:ea2d';

const dossier = {
  ip: PRIMARY,
  found: true,
  fields: [],
  first_seen: '2026-09-01T08:00:00Z',
  last_seen: '2026-10-01T09:00:00Z',
  last_built_at: '2026-10-01T06:00:00Z',
  last_observed_at: '2026-10-01T09:00:00Z',
  event_count: 3662,
  identity_rebound_at: null,
  build_error: null,
  override_count: 0,
  conflict_count: 0,
  reporting: false,
};

const machine = {
  key: KEY,
  href: '/hosts/agent%3Aea2d',
  name: 'files01',
  name_source: 'agent',
  names: [{ value: 'files01', source: 'agent' }],
  primary_ip: PRIMARY,
  address_count: 1,
  addresses: [{ ip: PRIMARY, kind: 'agent', primary: true, first_seen: null, last_seen: null, events: 3662 }],
  container_count: 0,
  containers: [],
  agent: null,
  role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
  events: 3662,
  first_seen: null,
  last_seen: null,
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
  macs: [],
  merged_from: [],
  dossier,
};

const lead = (id: number) => ({
  id,
  status: 'open',
  formed_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
  entities: [['host', PRIMARY]],
  kinds: ['alert'],
  weight_at_formation: 1,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
});

let openLeads = 1;
let reads: string[] = [];

/** The answer of each route the page reads. A route the page should not
 *  need answers 404, and the page then states no number. */
function answer(path: string, query: URLSearchParams): { status: number; body: unknown } {
  if (path === `/api/v1/hosts/${encodeURIComponent(KEY)}`) return { status: 200, body: machine };
  if (path === '/api/v1/leads') {
    const n = query.get('status') === 'open_or_hunting' ? openLeads : 1;
    return { status: 200, body: Array.from({ length: n }, (_, i) => lead(i + 1)) };
  }
  if (path === '/api/v1/leads/count') {
    return { status: 200, body: { status: query.get('status'), entity: PRIMARY, total: 250 } };
  }
  if (path === '/api/v1/leads/counts') return { status: 200, body: { entity: PRIMARY, counts: {} } };
  if (path === '/api/v1/hunts/observations') {
    return { status: 200, body: { entity: PRIMARY, days: Number(query.get('days')), observations: [] } };
  }
  return { status: 404, body: { detail: { reason: 'not_found', hint: 'Not in this test.' } } };
}

beforeEach(() => {
  sessionStorage.clear();
  openLeads = 1;
  reads = [];
  vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
    const url = new URL(String(input), 'http://soc-ai.example.test');
    reads.push(`${url.pathname}${url.search}`);
    const { status, body } = answer(url.pathname, url.searchParams);
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  });
});

const mount = () =>
  render(
    <MemoryRouter initialEntries={[`/hosts/${encodeURIComponent(KEY)}`]}>
      <Routes>
        <Route path="/hosts/:key" element={<HostDetail />} />
      </Routes>
    </MemoryRouter>,
  );

const pathOf = (read: string) => read.split('?')[0];
const count = (path: string) => reads.filter((r) => pathOf(r) === path).length;
/** The reads that name the host in `entity`: the server expands each one. */
const expanding = () => reads.filter((r) => /[?&]entity=/.test(r));

async function settle() {
  await screen.findByTestId('host-hero');
  await waitFor(() => expect(count('/api/v1/leads/counts')).toBe(1));
  await waitFor(() => expect(count('/api/v1/investigations')).toBe(2));
  await waitFor(() => expect(count('/api/v1/hunts/observations')).toBe(1));
  // One more turn of the event loop for a read that waits on another one.
  await new Promise((resolve) => setTimeout(resolve, 50));
}

describe('HostDetail: the reads of one page load', () => {
  it('sends one lead count read, no open count, and one observations read', async () => {
    mount();
    await settle();
    expect(count('/api/v1/leads/count')).toBe(0);
    expect(count('/api/v1/leads/counts')).toBe(1);
    expect(count('/api/v1/hunts/observations')).toBe(1);
    // The gap strip shows the read of the page.
    expect(count('/api/v1/grid/gaps')).toBe(1);
    expect(expanding().map(pathOf).sort()).toEqual([
      '/api/v1/hunts/observations',
      '/api/v1/investigations',
      '/api/v1/investigations',
      '/api/v1/leads',
      '/api/v1/leads',
      '/api/v1/leads/counts',
    ]);
  });

  it('reads the open count when the list of open leads is full', async () => {
    // NEGATIVE CONTROL: a full list is not the count. The count read stays
    // for that case, and the hero states the true total.
    openLeads = 200;
    mount();
    await settle();
    await waitFor(() => expect(count('/api/v1/leads/count')).toBe(1));
    expect(reads).toContain(`/api/v1/leads/count?status=open_or_hunting&entity=${PRIMARY}`);
    expect(await screen.findByText('249 more open leads name this host.')).toBeTruthy();
  });
});
