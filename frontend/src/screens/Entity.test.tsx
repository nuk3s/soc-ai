// The entity page is where a user account lands. It held one timeline and
// nothing else, so the observations and the leads written against the account
// were unreachable from the page that names the account.
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEntity: vi.fn(),
  resolveMachine: vi.fn(),
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  // The traffic read of an address page. It stays in work in these tests.
  getHostActivity: vi.fn(() => new Promise(() => {})),
}));

import { ApiError, getEntity, getLeads, getObservations, resolveMachine, type Lead } from '../lib/api';
import { ENTITY_ADDRESS, ENTITY_NAME } from '../lib/tooltips';
import { utcStamp } from '../lib/timeRange';
import { Entity } from './Entity';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const ENTITY = {
  value: 'svc_sql',
  kind: 'host' as const,
  timeline: [],
  summary: { investigationCount: 0, huntFindingCount: 0, latestVerdict: null },
};

const OBSERVATION = {
  id: 91,
  kind: 'catalog_match',
  spec_id: 'identity-4769-service-ticket',
  source: 'catalog',
  shadow: false,
  summary: '4769 for svc_sql from a workstation',
  weight_now: 0.62,
  lead_id: 12,
  born_at: iso(3 * HOUR),
  occurrences: 2,
  read: true,
};

const LEAD: Lead = {
  id: 12,
  status: 'open',
  formed_at: iso(2 * HOUR),
  updated_at: iso(2 * HOUR),
  entities: [['user', 'svc_sql']],
  kinds: ['catalog_match', 'off_hours'],
  weight_at_formation: 0.91,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
};

const OTHER_LEAD: Lead = { ...LEAD, id: 13, entities: [['user', 'svc_web']] };

function mount(value = 'svc_sql') {
  return render(
    <MemoryRouter initialEntries={[`/entity/${value}`]}>
      <Routes>
        <Route path="/entity/:value" element={<Entity />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getEntity).mockReset().mockResolvedValue(ENTITY as never);
  vi.mocked(getObservations)
    .mockReset()
    .mockResolvedValue({ entity: 'svc_sql', days: 7, observations: [OBSERVATION] });
  vi.mocked(getLeads).mockReset().mockResolvedValue([LEAD, OTHER_LEAD]);
  // An account belongs to no machine.
  vi.mocked(resolveMachine)
    .mockReset()
    .mockRejectedValue(new ApiError('No machine holds this value.', 404, 'no_host'));
});

describe('Entity hunting panels', () => {
  it('reads the observations on the entity and names the entity in the heading', async () => {
    mount();
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith('svc_sql', 1, expect.objectContaining({ since: expect.any(String) })));
    // The call is on record before its answer renders. Wait for the rows.
    // The panel names the type of the value, not the word "entity" (objects-18).
    expect(await screen.findByText(/Observations on this name/)).toBeTruthy();
    expect(await screen.findByText('4769 for svc_sql from a workstation')).toBeTruthy();
  });

  it('asks the server for the leads that name this entity', async () => {
    // The server filters before its row limit. The strip read the newest 50
    // leads of the estate and kept the ones that named the entity, so an
    // older lead never showed. tests/test_leads_host_window.py pins the
    // negative control: the leads of another entity stay out.
    vi.mocked(getLeads).mockResolvedValue([LEAD]);
    mount();
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('all', { entity: 'svc_sql' }));
    const strip = await screen.findByTestId('leads-strip');
    expect(within(strip).getByText(/Leads on this name/)).toBeTruthy();
    // The strip renders while the leads load. Wait for the row.
    expect(await within(strip).findByTestId('lead-12')).toBeTruthy();
  });

  it('links each lead row to the lead', async () => {
    mount();
    const row = await screen.findByTestId('lead-12');
    expect(within(row).getByText('Lead 12').getAttribute('href')).toBe('/leads/12');
  });

  it('offers the status filter on the strip', async () => {
    mount();
    await screen.findByTestId('leads-strip');
    expect(screen.getByRole('button', { name: 'All' }).getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByRole('button', { name: 'Closed' })).toBeTruthy();
  });

  it('shows the panels on an address no machine holds too', async () => {
    // Dogfood 2026-10-06, S2: an address an investigation named had no host
    // page. The entity page is its page, and the leads and observations on it
    // belong here.
    vi.mocked(getEntity).mockResolvedValue({ ...ENTITY, value: '8.8.8.8', kind: 'ip' } as never);
    mount('8.8.8.8');
    expect(await screen.findByTestId('entity-hunting')).toBeTruthy();
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith('8.8.8.8', 1, expect.objectContaining({ since: expect.any(String) })));
  });
});

// Walk 2026-12-06, objects-w14: the observations of an address kept 7 days
// under the 24h toggle, while the traffic and the alert lines followed it.
describe('Entity observations follow the window of an address', () => {
  const ADDRESS = { ...ENTITY, value: '198.51.100.7', kind: 'ip', type: 'external_address' };

  it('reads 1 day under 24h and 7 days under 7d', async () => {
    vi.mocked(getEntity).mockResolvedValue(ADDRESS as never);
    mount('198.51.100.7?range=24h');
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith('198.51.100.7', 1, expect.objectContaining({ since: expect.any(String) })));
    expect(getObservations).not.toHaveBeenCalledWith('198.51.100.7', 7);
  });

  it('opens on 24 hours, the default of the page (decision 45)', async () => {
    // The page opened on 7 days. Decision 45 of the bulk plan sets 24 hours
    // for the host page and the entity page.
    vi.mocked(getEntity).mockResolvedValue(ADDRESS as never);
    mount('198.51.100.7');
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith('198.51.100.7', 1, expect.objectContaining({ since: expect.any(String) })));
  });

  it('reads 7 days under 7d', async () => {
    vi.mocked(getEntity).mockResolvedValue(ADDRESS as never);
    mount('198.51.100.7?range=7d');
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith('198.51.100.7', 7, expect.objectContaining({ since: expect.any(String) })));
  });
});

// Walk 2026-12-06, objects-w6: the brief had no part that states what waits.
// A true positive that named the address was an item of Needs you.
describe('Entity: what waits on you', () => {
  const known = (waitingCount: number | null | undefined) => ({
    ...ENTITY,
    value: '185.220.101.45',
    kind: 'ip',
    type: 'external_address',
    summary: {
      investigationCount: 2,
      huntFindingCount: 0,
      latestVerdict: 'true_positive',
      truePositiveCount: 2,
      leadCount: 0,
      openLeadCount: 0,
      observationCount: 0,
      ...(waitingCount === undefined ? {} : { waitingCount }),
    },
  });

  it('states the investigations that wait, with a link, and sets the wait rail', async () => {
    vi.mocked(getEntity).mockResolvedValue(known(1) as never);
    mount('185.220.101.45');
    const line = await screen.findByTestId('entity-wait-line');
    expect(line).toHaveTextContent('1 investigation that names this address waits on you.');
    expect(within(line).getByRole('link', { name: 'Open the investigation' }).getAttribute('href')).toContain(
      'view=needs_you',
    );
    expect(screen.getByTestId('entity-waits')).toHaveTextContent('What waits on you');
    expect(screen.getByTestId('entity-header').getAttribute('data-tone')).toBe('waits');
  });

  it('states that nothing waits when the count is 0', async () => {
    // NEGATIVE CONTROL: no wait, no amber rail.
    vi.mocked(getEntity).mockResolvedValue(known(0) as never);
    mount('185.220.101.45');
    expect(await screen.findByTestId('entity-wait-line')).toHaveTextContent('No investigation that names this address waits on you, at any age.');
    expect(screen.getByTestId('entity-header').getAttribute('data-tone')).toBe('neutral');
  });

  it('states no wait line for a server that sends no count', async () => {
    vi.mocked(getEntity).mockResolvedValue(known(undefined) as never);
    mount('185.220.101.45');
    await screen.findByTestId('entity-header');
    expect(screen.queryByTestId('entity-wait-line')).toBeNull();
  });
});

// The header chip read "host" over a user account, because the server calls
// anything that is not an address a host. The chip says what the page knows
// instead of naming a class it cannot read.
describe('Entity header chip', () => {
  it('calls a value that is not an address a name, and says what that means', async () => {
    mount();
    const chip = await screen.findByTestId('entity-type');
    expect(chip.textContent).toBe('name');
    expect(chip.getAttribute('title')).toBe(ENTITY_NAME);
  });

  it('calls an address an address', async () => {
    vi.mocked(getEntity).mockResolvedValue({ ...ENTITY, value: '8.8.8.8', kind: 'ip' } as never);
    mount('8.8.8.8');
    const chip = await screen.findByTestId('entity-type');
    expect(chip.textContent).toBe('address');
    expect(chip.getAttribute('title')).toBe(ENTITY_ADDRESS);
  });
});

// "Who is this and should I worry" (dogfood 2026-10-06, S5). The page held a
// timeline and two counts, and said nothing about what the value was.
describe('Entity identity and worry lines', () => {
  it('says an external address is outside the internal ranges', async () => {
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      value: '8.8.4.4',
      kind: 'ip',
      type: 'external_address',
      summary: {
        investigationCount: 2,
        huntFindingCount: 0,
        latestVerdict: 'true_positive',
        truePositiveCount: 2,
        leadCount: 1,
        openLeadCount: 1,
        observationCount: 0,
      },
      first_seen: iso(48 * HOUR),
      last_seen: iso(2 * HOUR),
    } as never);
    mount('8.8.4.4');
    // Walk 4, objects-y7: the chip and the top bar name the type, so the
    // page drops the sentence "8.8.4.4 is an external address." The answer
    // leads the frame.
    expect((await screen.findByTestId('entity-worry')).className).toContain('text-lead');
    expect(screen.queryByTestId('entity-identity')).toBeNull();
    expect(screen.getByTestId('entity-header').textContent?.match(/external address/g)).toHaveLength(1);
    const worry = screen.getByTestId('entity-worry').textContent ?? '';
    expect(worry).toContain('1 open lead of the last 24 hours names it.');
    expect(worry).toContain(
      '2 investigations of the last 24 hours whose alert names it as source, destination or host reached a true positive verdict.',
    );
    expect(screen.getByTestId('entity-type').textContent).toBe('external address');
    const seen = screen.getByTestId('entity-seen').textContent ?? '';
    // Dogfood round 2 (V2-7): the entity page names soc-ai records as the
    // source. The host page names the grid. Walk O10: the line names the
    // time soc-ai wrote the record, and the chart names the time of the event.
    // Every time is in UTC, and the age is in the hover (walk 2026-12-06,
    // objects-w9).
    expect(seen).toContain(`first record written ${utcStamp(iso(48 * HOUR))}`);
    expect(seen).toContain(`last record written ${utcStamp(iso(2 * HOUR))}`);
    expect(screen.getByTestId('entity-first-record').querySelector('time')?.getAttribute('title')).toMatch(/^2d ago\./);
    expect(seen).not.toContain('last seen');
    // The worry line states the two true positives. The facts line does not
    // repeat the count and the latest verdict (walk 2026-12-06, objects-w6).
    expect(seen).not.toContain('investigations of all time');
    expect(seen).not.toContain('latest verdict');
    expect(screen.queryByTestId('entity-nothing-known')).toBeNull();
  });

  // Walk O10: 198.51.100.77 read "first soc-ai record 2mo ago · last soc-ai
  // record 34d ago" beside a chart that put its 2 records at 2026-09-04 18:29
  // UTC, one mark on the other. The line reads the time soc-ai wrote a
  // record, and the chart the time of the event that the investigation judges.
  it('names the time of each date, and draws one mark with a count for two records of one time', async () => {
    const inv = (n: number) => ({
      ts: '2026-09-04T18:29:34Z',
      kind: 'investigation',
      title: `Rule ${n}`,
      verdict: 'true_positive',
      confidence: 0.85,
      link: `/app/investigation/01INV${n}`,
    });
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      value: '198.51.100.77',
      kind: 'ip',
      type: 'address',
      timeline: [inv(1), inv(2)],
      summary: { investigationCount: 2, huntFindingCount: 0, latestVerdict: 'true_positive', truePositiveCount: 2 },
      first_seen: '2026-09-19T10:00:00Z',
      last_seen: '2026-10-19T10:00:00Z',
    } as never);
    mount('198.51.100.77');
    const chart = await screen.findByTestId('record-timeline');
    const marks = within(chart).getAllByTestId('record-timeline-mark');
    expect(marks).toHaveLength(1);
    expect(marks[0].getAttribute('data-count')).toBe('2');
    expect(marks[0].getAttribute('title')).toMatch(/Rule 1\..*\n.*Rule 2\./s);
    expect(within(chart).getByTestId('record-timeline-basis').textContent).toContain(
      'The chart puts each investigation at the time of its event.',
    );
    const seen = screen.getByTestId('entity-seen').textContent ?? '';
    expect(seen).toContain('first record written 2026-09-19 10:00 UTC');
    expect(seen).toContain('last record written 2026-10-19 10:00 UTC');
  });

  // Review 2026-12-06, round 3, O7: the record rows wore a bordered caps
  // chip in mono, a fourth chip type.
  it('states the type of each record row in a neutral state chip in sentence case', async () => {
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      value: '198.51.100.77',
      kind: 'ip',
      type: 'address',
      timeline: [
        { ts: '2026-09-04T18:29:34Z', kind: 'investigation', title: 'Rule 1', verdict: 'true_positive', confidence: 0.8, link: '/app/investigation/01INV1' },
        { ts: '2026-09-05T18:29:34Z', kind: 'hunt_finding', title: 'Finding 1', severity: 'medium', link: '/app/hunts/01H1' },
      ],
      summary: { investigationCount: 1, huntFindingCount: 1, latestVerdict: 'true_positive', truePositiveCount: 1 },
    } as never);
    mount('198.51.100.77');
    const chips = await screen.findAllByTestId('entity-row-type');
    expect(chips.map((c) => c.textContent)).toEqual(expect.arrayContaining(['Investigation', 'Hunt finding']));
    for (const chip of chips) {
      expect(chip.getAttribute('data-tone')).toBe('neutral');
      // NEGATIVE CONTROL of the old chip: no caps, no mono, no border.
      expect(chip.className).not.toMatch(/\buppercase\b|\bfont-mono\b|\bborder\b/);
    }
    // Walk 2026-12-06, objects-w11: the records are rows of one panel with
    // dividers, as the Leads list of the host page. Each was a bordered card.
    const list = screen.getByTestId('entity-records');
    const rows = within(list).getAllByTestId('entity-record');
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row.className).not.toMatch(/rounded-panel/);
    expect(list.querySelectorAll('.rounded-panel')).toHaveLength(0);
    expect(within(list).getByRole('link', { name: 'Finding 1' }).getAttribute('href')).toBe('/hunts/01H1');
  });

  it('says when nothing is known', async () => {
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      value: 'ghost',
      type: 'name',
      summary: { investigationCount: 0, huntFindingCount: 0, leadCount: 0, observationCount: 0 },
      first_seen: null,
      last_seen: null,
    } as never);
    mount('ghost');
    // Under the page window the line names the window: an older record can
    // name the value (lane D2).
    expect((await screen.findByTestId('entity-nothing-known')).textContent).toBe(
      'No investigation, hunt finding, lead or observation of the last 24 hours names ghost. A wider window on the time filter shows older records.',
    );
    expect(screen.queryByTestId('entity-worry')).toBeNull();
    expect(screen.getByTestId('entity-seen').textContent).toBe('No record in the last 24 hours.');
  });

  it('does not say nothing is known when a lead names the value', async () => {
    // NEGATIVE CONTROL: an empty timeline is not an empty record.
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      type: 'user',
      summary: { investigationCount: 0, huntFindingCount: 0, leadCount: 1, openLeadCount: 0, observationCount: 0 },
    } as never);
    mount();
    expect((await screen.findByTestId('entity-worry')).textContent).toBe(
      'No open lead of the last 24 hours names it. No investigation of the last 24 hours whose alert names it as source, destination or host reached a true positive verdict.',
    );
    expect(screen.queryByTestId('entity-nothing-known')).toBeNull();
    // The chip says the type, so the answer leads the page of a user too
    // (dogfood 2026-12-25, HHC-20).
    expect(screen.queryByTestId('entity-identity')).toBeNull();
  });

  it('counts the addresses joined to a domain', async () => {
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      value: 'corp.example',
      type: 'domain',
      domain_machines: 3,
    } as never);
    mount('corp.example');
    expect((await screen.findByTestId('entity-identity')).textContent).toBe(
      'corp.example is a domain. 3 addresses are joined to it.',
    );
  });
});

// Walk of production 2026-11-23, P7. An external address page read "No
// investigation reached a true-positive verdict." A waiting true positive
// names the address as the peer of a download inside its evidence, and the
// alert of that investigation names two internal addresses. The count reads
// the source, the destination and the host of the alert of each
// investigation (soc_ai/store/investigations.py, entity_match_sql). The
// sentence now states that scope. The count does not change.
describe('Entity worry line: the scope of the true-positive count', () => {
  const external = (summary: Record<string, unknown>) =>
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      value: '203.0.113.50',
      kind: 'ip',
      type: 'external_address',
      summary,
      first_seen: iso(48 * HOUR),
      last_seen: iso(2 * HOUR),
    } as never);

  it('states that the count reads the alert of each investigation', async () => {
    external({
      investigationCount: 4,
      huntFindingCount: 0,
      latestVerdict: 'false_positive',
      truePositiveCount: 0,
      leadCount: 0,
      openLeadCount: 0,
      observationCount: 0,
    });
    mount('203.0.113.50');
    const worry = (await screen.findByTestId('entity-worry')).textContent ?? '';
    expect(worry).toBe(
      'No open lead of the last 24 hours names it. No investigation of the last 24 hours whose alert names it as source, destination or host reached a true positive verdict.',
    );
    expect(worry).not.toContain('No investigation reached');
  });

  // NEGATIVE CONTROL: a value that soc-ai holds nothing on states no count.
  it('keeps the line of a value that soc-ai holds nothing on', async () => {
    external({ investigationCount: 0, huntFindingCount: 0, leadCount: 0, observationCount: 0 });
    mount('203.0.113.50');
    expect((await screen.findByTestId('entity-nothing-known')).textContent).toBe(
      'No investigation, hunt finding, lead or observation of the last 24 hours names 203.0.113.50. A wider window on the time filter shows older records.',
    );
    expect(screen.queryByTestId('entity-worry')).toBeNull();
  });
});

// Walk of production 2026-11-23, P8. The facts line read "4 investigations ·
// 0 hunt findings · 0 leads · 0 observations" under a page set to 7d. The
// investigation count is of all time, and the observation count is of 30
// days, stated only in a hover. Owner rule: a count that does not obey the
// time filter of the page states its own window in words beside the count.
// The windows are those of soc_ai/api/webui/routes_entity.py. Under the page
// window every count reads the window (decision 45, lane D2), and the line
// names it one time (decision D-18).
describe('Entity facts line: the window of each count', () => {
  const counts = () =>
    Array.from(screen.getByTestId('entity-seen').querySelectorAll('[data-count]')).map((el) => [
      el.getAttribute('data-count'),
      el.textContent,
    ]);

  // Decision D-18 (dogfood 2026-12-25, HHC-44) reverses the form of walk P8
  // and lane D2, where each count named the window and a zero showed.
  it('states the window one time at the start of the line, and no count of 0', async () => {
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      value: '203.0.113.50',
      kind: 'ip',
      type: 'external_address',
      summary: {
        investigationCount: 4,
        huntFindingCount: 0,
        latestVerdict: 'false_positive',
        truePositiveCount: 0,
        leadCount: 0,
        openLeadCount: 0,
        observationCount: 0,
      },
      first_seen: iso(48 * HOUR),
      last_seen: iso(2 * HOUR),
    } as never);
    mount('203.0.113.50');
    await screen.findByTestId('entity-seen');
    expect(counts()).toEqual([['investigations', '4 investigations']]);
    // No count claims a window that is not the window of the page.
    const seen = screen.getByTestId('entity-seen').textContent ?? '';
    expect(seen).not.toMatch(/all time|30 days|7 days/);
    expect(seen.startsWith('In the last 24 hours:')).toBe(true);
    expect(seen.match(/last 24 hours/g)).toHaveLength(1);
  });

  // NEGATIVE CONTROL: one of each reads the singular noun.
  it('reads the singular noun for a count of one, with the bound of the hunts', async () => {
    vi.mocked(getEntity).mockResolvedValue({
      ...ENTITY,
      type: 'user',
      summary: { investigationCount: 1, huntFindingCount: 1, leadCount: 1, openLeadCount: 0, observationCount: 1 },
    } as never);
    mount();
    await screen.findByTestId('entity-seen');
    expect(counts().map(([, text]) => text)).toEqual([
      '1 investigation',
      '1 hunt finding in the newest 100 complete hunts',
      '1 lead',
      '1 observation',
    ]);
  });
});
