// HHC-12: the title of a finding named the external address of the activity,
// and the map showed no node for it, because the map read the host list of
// the finding only.
import { describe, expect, it } from 'vitest';
import { findingNodeId, HUNT_COLOR, hostNodeId, huntGraphView, huntHosts, MAX_MAP_HOSTS, titleAddresses } from './huntGraph';
import type { HuntFinding } from './types';

function finding(o: Partial<HuntFinding> = {}): HuntFinding {
  return { title: 'f', detail: '', severity: 'info', hosts: [], citations: [], ...o };
}

const TITLE = 'Partial evidence: 10.20.50.41 to 198.51.100.249';
const node = (map: ReturnType<typeof huntGraphView>, id: string) => map.view.nodes.find((n) => n.id === id);

describe('titleAddresses: the addresses that a title names', () => {
  it.each([
    [TITLE, ['10.20.50.41', '198.51.100.249']],
    ['Traffic to 198.51.100.7.', ['198.51.100.7']],
    ['198.51.100.7:443, then 198.51.100.7 again', ['198.51.100.7']],
    ['http://198.51.100.7/a and (203.0.113.9)', ['198.51.100.7', '203.0.113.9']],
    ['DNS to 2001:db8::7 and [2001:DB8::8]:53', ['2001:db8::7', '2001:db8::8']],
    ['Link 2001:db8:0:0:0:0:0:1.', ['2001:db8:0:0:0:0:0:1']],
  ])('reads %s', (title, want) => {
    expect(titleAddresses(title)).toEqual(want);
  });

  it.each([
    'Scan of 10.20.50.0/24',
    'Address 10.20.50.999 is wrong',
    'Build 10.20.50.4.1 of the agent',
    'Version v10.20.50.4 of the agent',
    'Lookup of 10.20.50.4.example.com',
    'Lookup of ws-10.20.50.4',
    'At 12:30:45 the card 00:00:5e:00:53:01 answered',
    'A call of std::vector and of a :: b',
    'Net 2001:db8::/32',
    'No address',
  ])('reads no address in %s', (title) => {
    expect(titleAddresses(title)).toEqual([]);
  });
});

describe('huntGraphView: the addresses of a finding title', () => {
  it('draws an address that the host list does not hold, with a neutral line to the finding', () => {
    const map = huntGraphView([finding({ title: TITLE, severity: 'high', category: 'threat', hosts: ['10.20.50.41'] })]);
    const added = node(map, hostNodeId('198.51.100.249'));
    expect(added?.color).toBe(HUNT_COLOR.external);
    expect(added?.lines.map((l) => l.text)).toEqual(['198.51.100.249', 'in the title of F1']);
    expect(added?.tooltip).toContain('The title of F1 names this address.');
    expect(added?.href).toBe('/entity/198.51.100.249');
    const edge = map.view.edges.find((e) => e.target === hostNodeId('198.51.100.249'));
    expect(edge?.source).toBe(findingNodeId(0));
    expect(edge).toMatchObject({ color: HUNT_COLOR.line, width: 1, threat: false });
    expect(map.view.legend.some((l) => l.label === 'external address')).toBe(true);
    // The address is no host of the hunt, so no list marks it affected.
    expect(map).toMatchObject({ hosts: 1, internalAddresses: 0, externalAddresses: 1, addressesCut: 0 });
    expect(huntHosts([finding({ title: TITLE, hosts: ['10.20.50.41'] })]).map((h) => h.host)).toEqual(['10.20.50.41']);
  });

  it('draws no second node and no second line for an address of the host list', () => {
    const map = huntGraphView([finding({ title: TITLE, hosts: ['10.20.50.41', '198.51.100.249'] })]);
    expect(map.view.nodes).toHaveLength(3);
    expect(map.view.edges).toHaveLength(2);
    expect(map).toMatchObject({ hosts: 2, internalAddresses: 0, externalAddresses: 0 });
  });

  it('joins a finding to the host of another finding that its title names', () => {
    const map = huntGraphView([finding({ hosts: ['10.20.50.41'] }), finding({ title: 'Again 10.20.50.41' })]);
    expect(map.view.edges.map((e) => [e.source, e.target])).toEqual([
      [findingNodeId(0), hostNodeId('10.20.50.41')],
      [findingNodeId(1), hostNodeId('10.20.50.41')],
    ]);
    expect(node(map, hostNodeId('10.20.50.41'))?.lines[1].text).toBe('1 finding');
    expect(node(map, hostNodeId('10.20.50.41'))?.tooltip).toContain('The title of F2 names this address.');
    expect(node(map, findingNodeId(1))?.dim).toBe(false);
  });

  it('does not say that no finding names an affected host of a title', () => {
    const map = huntGraphView([finding({ title: 'Traffic of 10.20.50.41' })], ['10.20.50.41']);
    const host = node(map, hostNodeId('10.20.50.41'));
    expect(host?.lines[1].text).toBe('in the title of F1');
    expect(host?.tooltip.join(' ')).not.toContain('No finding names it');
    expect(host?.dim).toBeFalsy();
    expect(map.view.legend.some((l) => l.label === 'affected, no finding names it')).toBe(false);
    // It is a host of the hunt, so the header does not count it again.
    expect(map).toMatchObject({ hosts: 1, internalAddresses: 0 });
  });

  it('counts the titles that name one address, and numbers them as the cards', () => {
    const map = huntGraphView([finding({ title: 'A 203.0.113.9' }), finding({ title: 'B 203.0.113.9' })], [], [1, 3]);
    const added = node(map, hostNodeId('203.0.113.9'));
    expect(added?.lines[1].text).toBe('in 2 finding titles');
    expect(added?.tooltip).toContain('The titles of F2 and F4 name this address.');
    expect(map).toMatchObject({ hosts: 0, externalAddresses: 1 });
  });

  it('keeps the limit of the map for the hosts and the addresses together', () => {
    const hosts = Array.from({ length: MAX_MAP_HOSTS - 1 }, (_, i) => `host-${i}`);
    const map = huntGraphView([finding({ title: '203.0.113.9 and 203.0.113.10', hosts })]);
    expect(map.view.nodes).toHaveLength(1 + MAX_MAP_HOSTS);
    expect(map).toMatchObject({ hosts: MAX_MAP_HOSTS - 1, hostsCut: 0, externalAddresses: 1, addressesCut: 1 });
  });
});

describe('huntGraphView: the legend of a line from a title', () => {
  const TITLE_ONLY = 'the title of a finding names this address';
  const LISTED_OR_TITLE = 'a finding lists this host, or its title names this address';
  const lines = (map: ReturnType<typeof huntGraphView>) => map.view.legend.filter((l) => l.kind === 'line');
  const threat = finding({ title: TITLE, severity: 'high', category: 'threat', hosts: ['10.20.50.41'] });

  it('explains the neutral line, beside the red line', () => {
    const got = lines(huntGraphView([threat]));
    expect(got.map((l) => l.label)).toEqual(['a threat finding lists this host', TITLE_ONLY]);
    expect(got[1]).toMatchObject({ color: HUNT_COLOR.line, width: 1 });
  });

  // Review 1 of ret-hunts: an observation draws the same neutral line to a
  // host that it lists, and the legend said that only a title names it.
  it.each(['observation', 'visibility_gap'] as const)('is true for the line of a %s to a host that it lists', (category) => {
    const map = huntGraphView([finding({ title: TITLE, category, hosts: ['10.20.50.41'] })]);
    const [listed, titled] = ['10.20.50.41', '198.51.100.249'].map((h) => map.view.edges.find((e) => e.target === hostNodeId(h)));
    expect([listed?.color, listed?.width]).toEqual([titled?.color, titled?.width]);
    expect(lines(map).map((l) => l.label)).toEqual([LISTED_OR_TITLE]);
  });

  it('is true when the two neutral lines come from two findings', () => {
    const map = huntGraphView([threat, finding({ category: 'observation', hosts: ['10.20.50.42'] })]);
    expect(lines(map).map((l) => l.label)).toEqual(['a threat finding lists this host', LISTED_OR_TITLE]);
  });

  it('says no "only" when a threat finding lists the address of the title', () => {
    const map = huntGraphView([threat, finding({ title: 'Again 10.20.50.41', category: 'threat' })]);
    expect(lines(map).map((l) => l.label)).toEqual(['a threat finding lists this host', TITLE_ONLY]);
  });

  it('NEGATIVE CONTROL: a map with no line from a title has no such entry', () => {
    const map = huntGraphView([finding({ title: TITLE, hosts: ['10.20.50.41', '198.51.100.249'] })]);
    expect(lines(map).map((l) => l.label)).toEqual(['a threat finding lists this host']);
  });
});
