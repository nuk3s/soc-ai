// The Hosts list URL: one spelling for the list, the cards and the breadcrumb.
import { beforeEach, describe, expect, it } from 'vitest';
import {
  agentStaleTitle,
  listHref,
  listUrlToReturnTo,
  machineHref,
  machineQuery,
  nextSortDir,
  patchListParams,
  readListState,
  rememberListUrl,
} from './hostsList';

beforeEach(() => sessionStorage.clear());

describe('the list URL', () => {
  it('reads the defaults from a bare URL', () => {
    expect(readListState(new URLSearchParams())).toEqual({
      q: '',
      sort: 'attention',
      dir: 'desc',
      role: '',
      agent: '',
      activity: 'active',
      seen: '',
      declared: '',
      health: '',
      conflict: '',
      page: 1,
    });
  });

  // Review V4: the Work cell shows the attention counts, and no header
  // carries the findings key. An older address with that key reads as the
  // attention order. The attention order has one direction (walk O12).
  it('reads an older findings sort as the attention order', () => {
    expect(readListState(new URLSearchParams('sort=findings&dir=desc'))).toMatchObject({
      sort: 'attention',
      dir: 'desc',
    });
    expect(readListState(new URLSearchParams('sort=findings'))).toMatchObject({ sort: 'attention', dir: 'desc' });
    expect(readListState(new URLSearchParams('sort=findings&dir=asc'))).toMatchObject({
      sort: 'attention',
      dir: 'desc',
    });
    expect(machineQuery(readListState(new URLSearchParams('sort=findings')))).toMatchObject({ sort: 'attention' });
    // The next write of the list drops the key, as it drops the default order.
    expect(patchListParams(new URLSearchParams('sort=findings&dir=desc'), { role: 'server' }).toString()).toBe(
      'role=server',
    );
    // NEGATIVE CONTROL: each other key keeps its order.
    expect(readListState(new URLSearchParams('sort=last_seen&dir=asc'))).toMatchObject({
      sort: 'last_seen',
      dir: 'asc',
    });
    expect(readListState(new URLSearchParams('sort=events')).sort).toBe('events');
  });

  it('reads the health and conflict filters, and drops a value it does not know', () => {
    // Dogfood 2026-10-06: each part of Needs attention, and the Conflicts
    // card, is a filter on the machine list.
    const state = readListState(new URLSearchParams('health=stale&conflict=yes'));
    expect(state.health).toBe('stale');
    expect(state.conflict).toBe('yes');
    expect(machineQuery(state)).toMatchObject({ health: 'stale', conflict: 'yes' });
    // NEGATIVE CONTROL: a value the API would refuse reads as the default.
    const odd = readListState(new URLSearchParams('health=sideways&conflict=maybe'));
    expect(odd.health).toBe('');
    expect(odd.conflict).toBe('');
  });

  it('round-trips every control', () => {
    const qs = 'q=web01&sort=name&dir=desc&role=server&agent=yes&activity=all&seen=new&declared=no&page=3';
    const state = readListState(new URLSearchParams(qs));
    expect(machineQuery(state)).toEqual({
      q: 'web01',
      sort: 'name',
      dir: 'desc',
      role: 'server',
      agent: 'yes',
      activity: 'all',
      seen: 'new',
      declared: 'no',
      limit: 50,
      offset: 100,
    });
  });

  it('reads a value the API would refuse as the default', () => {
    const state = readListState(new URLSearchParams('sort=importance&dir=up&agent=maybe&page=-2'));
    expect(state).toMatchObject({ sort: 'attention', dir: 'desc', agent: '', page: 1 });
  });

  it('resets the page in the same write when anything else changes', () => {
    const next = patchListParams(new URLSearchParams('role=server&page=4'), { q: 'web01' });
    expect(next.toString()).toBe('role=server&q=web01');
    const paged = patchListParams(new URLSearchParams('role=server&page=4'), { page: 5 });
    expect(paged.toString()).toBe('role=server&page=5');
  });

  it('keeps defaults out of the URL', () => {
    expect(patchListParams(new URLSearchParams(), { sort: 'attention', dir: 'desc' }).toString()).toBe('');
    expect(patchListParams(new URLSearchParams(), { sort: 'name', dir: 'asc' }).toString()).toBe('sort=name');
    // The attention order has one direction, so the URL names none (walk O12).
    expect(patchListParams(new URLSearchParams(), { sort: 'attention', dir: 'asc' }).toString()).toBe('');
    // The order of the last seen time is no default, so the URL names it.
    expect(patchListParams(new URLSearchParams(), { sort: 'last_seen', dir: 'desc' }).toString()).toBe(
      'sort=last_seen',
    );
    expect(patchListParams(new URLSearchParams('activity=all'), { activity: 'active' }).toString()).toBe('');
  });

  it('leaves the keys it does not own alone', () => {
    const next = patchListParams(new URLSearchParams('conflicts=1'), { role: 'server' });
    expect(next.get('conflicts')).toBe('1');
  });

  it('builds a card link over the default list', () => {
    expect(listHref({ agent: 'no', activity: 'all' })).toBe('/hosts?agent=no&activity=all');
    expect(listHref({})).toBe('/hosts');
  });

  it('percent-encodes a machine key in the path', () => {
    expect(machineHref('mac:aa:bb:cc:dd:ee:ff')).toBe('/hosts/mac%3Aaa%3Abb%3Acc%3Add%3Aee%3Aff');
  });
});

describe('the way back', () => {
  it('returns to the remembered list, and to /hosts without one', () => {
    expect(listUrlToReturnTo()).toBe('/hosts');
    rememberListUrl('?role=server');
    expect(listUrlToReturnTo()).toBe('/hosts?role=server');
  });

  it('refuses a stored value that is not the list', () => {
    sessionStorage.setItem('soc-ai:hosts-list:url', '/hosts/agent%3Aa1');
    expect(listUrlToReturnTo()).toBe('/hosts');
    sessionStorage.setItem('soc-ai:hosts-list:url', 'https://example.test/hosts');
    expect(listUrlToReturnTo()).toBe('/hosts');
  });
});

// The list reads the agent state from the last sweep (range dogfood
// 2026-10-05, M5 and C8). A report older than a day is marked.
describe('agentStaleTitle', () => {
  const NOW = Date.now();
  const hoursAgo = (h: number) => new Date(NOW - h * 3_600_000).toISOString();

  it('marks a report older than 24 h and says the sweep is off and when it ran', () => {
    const title = agentStaleTitle(hoursAgo(61), { scheduleEnabled: false, staleHours: 61.4 }, NOW);
    expect(title).toBe(
      'The agent last reported 61 h ago. The list shows the state at the last sweep. ' +
        'Automatic sweeps are off. The last sweep ran 61 h ago. The machine page shows live activity.',
    );
  });

  it('says when the sweep ran and nothing about a schedule that is on', () => {
    const title = agentStaleTitle(hoursAgo(30), { scheduleEnabled: true, staleHours: 2 }, NOW);
    expect(title).toContain('The last sweep ran 2 h ago.');
    expect(title).not.toContain('Automatic sweeps are off.');
  });

  it('marks no report from the last 24 h', () => {
    expect(agentStaleTitle(hoursAgo(23), { scheduleEnabled: false, staleHours: 61 }, NOW)).toBeNull();
    expect(agentStaleTitle(hoursAgo(1), { scheduleEnabled: false, staleHours: 61 }, NOW)).toBeNull();
  });

  it('marks nothing it cannot date', () => {
    expect(agentStaleTitle(null, { scheduleEnabled: false, staleHours: 61 }, NOW)).toBeNull();
    expect(agentStaleTitle('not a time', { scheduleEnabled: false, staleHours: 61 }, NOW)).toBeNull();
  });
});

// Walk O12: "Work" ascending put the machines with open leads first, then
// the machines with 2 and 3 true positives, and the machines with no work
// last. The server keeps a machine with no work last in both directions, so
// the ascending order was no reverse of the attention order. The attention
// order now has one direction.
describe('the direction of a sort', () => {
  it('keeps the attention order in its one direction', () => {
    expect(readListState(new URLSearchParams('dir=asc'))).toMatchObject({ sort: 'attention', dir: 'desc' });
    expect(nextSortDir({ sort: 'attention', dir: 'desc' }, 'attention')).toBe('desc');
    expect(nextSortDir({ sort: 'name', dir: 'asc' }, 'attention')).toBe('desc');
    expect(machineQuery(readListState(new URLSearchParams('dir=asc')))).toMatchObject({
      sort: 'attention',
      dir: 'desc',
    });
  });

  // NEGATIVE CONTROL: every other key turns round on a second click.
  it('turns every other order round', () => {
    expect(nextSortDir({ sort: 'name', dir: 'asc' }, 'name')).toBe('desc');
    expect(nextSortDir({ sort: 'last_seen', dir: 'desc' }, 'last_seen')).toBe('asc');
    expect(nextSortDir({ sort: 'attention', dir: 'desc' }, 'events')).toBe('desc');
    expect(nextSortDir({ sort: 'attention', dir: 'desc' }, 'address')).toBe('asc');
    expect(readListState(new URLSearchParams('sort=events&dir=asc'))).toMatchObject({ sort: 'events', dir: 'asc' });
  });
});
