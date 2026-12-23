// The ⌘K palette promised "Search commands, screens, hosts…" but only matched
// its own static command labels — "teardrop" returned No matches while
// "GPL MISC Teardrop attack" sat in the list behind the modal (dogfood
// 2026-07-15). searchEntities matches investigations and alert groups by
// rule-name fragment or IP, case-insensitively.
import { describe, expect, it } from 'vitest';
import { machineHitLabel, machineKeyWords, queryWords, searchCampaigns, searchEntities, searchLeads } from './paletteSearch';
import type { CampaignRow, Lead } from './api';
import type { AlertGroup, InvestigationRow, MachineRow } from './types';

const inv = (over: Partial<InvestigationRow>): InvestigationRow =>
  ({
    id: 'INV-1',
    name: 'GPL MISC Teardrop attack',
    kind: 'suricata',
    verdict: 'false_positive',
    conf: 0.95,
    host: '79.127.183.235',
    dst: '192.0.2.119',
    status: 'complete',
    when: '8h ago',
    ...over,
  }) as InvestigationRow;

const grp = (over: Partial<AlertGroup>): AlertGroup =>
  ({
    id: 'es-1',
    name: 'ET USER_AGENTS Steam HTTP Client User-Agent',
    kind: 'suricata',
    sev: 'high',
    count: 9,
    verdict: 'false_positive',
    conf: 0.85,
    latest: '1h ago',
    inherited: false,
    events: [],
    src: '198.51.100.252',
    dst: '23.207.217.29',
    ...over,
  }) as AlertGroup;

describe('searchEntities', () => {
  it('matches an investigation by rule-name fragment, case-insensitively', () => {
    const hits = searchEntities('teardrop', [inv({})], []);
    expect(hits).toHaveLength(1);
    expect(hits[0].group).toBe('Investigations');
    expect(hits[0].to).toBe('/investigation/INV-1');
    expect(hits[0].label).toContain('Teardrop');
  });

  it('matches by IP across investigations and alert groups', () => {
    const hits = searchEntities('198.51.100.252', [inv({ host: '198.51.100.252' })], [grp({})]);
    expect(hits.map((h) => h.group)).toEqual(['Investigations', 'Alerts']);
    expect(hits[1].to).toBe('/alerts');
  });

  it('requires at least two characters and caps results', () => {
    expect(searchEntities('t', [inv({})], [])).toEqual([]);
    const many = Array.from({ length: 20 }, (_, i) => inv({ id: `INV-${i}` }));
    expect(searchEntities('teardrop', many, []).length).toBeLessThanOrEqual(8);
  });

  it('returns nothing for a non-matching query', () => {
    expect(searchEntities('zzz-nope', [inv({})], [grp({})])).toEqual([]);
  });

  // The row read "… — false_positive 0.90 · 16m": a dash and the raw enum.
  it('names the verdict with its label and separates fields with a dot', () => {
    const [hit] = searchEntities('teardrop', [inv({ verdict: 'false_positive', conf: 0.9 })], []);
    expect(hit.label).toContain('· False positive 0.90 ·');
    expect(hit.label).not.toContain('false_positive');
    expect(hit.label).not.toMatch(/[—–]/);
    const [g] = searchEntities('198.51.100.252', [], [grp({})]);
    expect(g.label).not.toMatch(/[—–]/);
  });
});

describe('searchEntities — synthetic-evaluation marker', () => {
  // The palette's corpus is InvestigationRow[], which already carries
  // isSynthEval; a hit's label is the only thing the palette renders, so the
  // marker rides it — the badge's exact wording, never internal vocabulary.
  it('marks a synth-eval run in its label', () => {
    const hits = searchEntities('teardrop', [inv({ isSynthEval: true })], []);
    expect(hits[0].label).toContain('Synthetic evaluation data');
  });

  it('adds no marker to an ordinary run', () => {
    const hits = searchEntities('teardrop', [inv({ isSynthEval: false })], []);
    expect(hits[0].label).not.toContain('Synthetic');
  });
});

describe('machineHitLabel', () => {
  const row = (over: Partial<MachineRow>): MachineRow => ({
    key: 'ip:192.0.2.40',
    href: '/hosts/ip%3A192.0.2.40',
    name: null,
    name_source: null,
    names: [],
    primary_ip: '192.0.2.40',
    address_count: 1,
    addresses: ['192.0.2.40'],
    container_count: 0,
    agent: null,
    role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
    events: 0,
    first_seen: null,
    last_seen: null,
    flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
    ...over,
  });

  it('reads "<name> · <primary address> · <role>"', () => {
    const label = machineHitLabel(
      row({
        name: 'web01',
        role: { value: 'server', label: 'server', confidence: 0.9, state: 'inferred', guess: null, stale_hours: null },
      }),
    );
    expect(label).toBe('web01 · 192.0.2.40 · server');
  });

  it('leads with the address when the machine has no name, and drops an unknown role', () => {
    expect(machineHitLabel(row({}))).toBe('192.0.2.40');
  });

  it('names a withheld role with its state', () => {
    const label = machineHitLabel(
      row({
        role: { value: null, label: null, confidence: 0.3, state: 'low_confidence', guess: 'hypervisor', stale_hours: null },
      }),
    );
    expect(label).toBe('192.0.2.40 · low confidence: hypervisor');
  });
});

// The palette found hosts and investigations on '10.99', and not campaign 1
// ('10.99.0.40 against 10.99.0.30') or the leads on those addresses. 'Lead 11'
// found only hunts (review 2026-12-06, shell-w5).
describe('campaigns and leads in the palette', () => {
  const party = (address: string) => ({ machineKey: `ip:${address}`, name: null, address });
  const campaign = (over: Partial<CampaignRow>): CampaignRow =>
    ({
      id: 1,
      title: '10.99.0.40 against 10.99.0.30',
      status: 'open',
      stage: 'recon',
      actors: [party('10.99.0.40')],
      targets: [party('10.99.0.30')],
      targetsMore: 0,
      firstEvent: '2026-12-01T00:00:00Z',
      lastEvent: '2026-12-06T13:14:00Z',
      members: 3,
      ...over,
    }) as CampaignRow;
  const lead = (id: number, address: string, over: Partial<Lead> = {}): Lead =>
    ({
      id,
      status: 'open',
      formed_at: null,
      updated_at: null,
      entities: [['address', address]],
      kinds: ['smb_exchange'],
      kind_labels: ['SMB exchange'],
      weight_at_formation: 1,
      scope_count: 1,
      hunt_id: null,
      shadow: false,
      single_signal: false,
      observations: [],
      ...over,
    }) as Lead;

  it('splits a query into words and drops a # before a number', () => {
    expect(queryWords('  Lead   #11 ')).toEqual(['lead', '11']);
    expect(queryWords('a#1')).toEqual(['a#1']);
  });

  it('finds a campaign by an address of a party, by title and by number', () => {
    const rows = [campaign({}), campaign({ id: 2, title: '10.1.10.42 against 10.1.10.11', actors: [party('10.1.10.42')], targets: [party('10.1.10.11')] })];
    expect(searchCampaigns('10.99', rows).map((h) => h.to)).toEqual(['/campaigns/1']);
    expect(searchCampaigns('against 10.1.10', rows).map((h) => h.to)).toEqual(['/campaigns/2']);
    expect(searchCampaigns('campaign 2', rows).map((h) => h.to)).toEqual(['/campaigns/2']);
    // The word "campaign" alone names every campaign.
    expect(searchCampaigns('campaign', rows)).toHaveLength(2);
    // Negative control: a number that is no campaign and no part of a field.
    expect(searchCampaigns('campaign 7', rows)).toEqual([]);
    const hit = searchCampaigns('10.99', rows)[0];
    expect(hit.label).toBe('10.99.0.40 against 10.99.0.30');
    expect(hit.detail).toMatch(/^Campaign 1 · /);
  });

  it('finds a lead by number and by address, and lead 11 is not lead 110', () => {
    const leads = [lead(110, '10.5.5.5'), lead(11, '10.99.0.40', { hunt_outcome_label: 'Threat found' }), lead(23, '10.99.0.50')];
    expect(searchLeads('Lead 11', leads).map((h) => h.to)).toEqual(['/leads/11']);
    // After the word "lead" a number is the number of the lead only: a lead
    // on 10.1.10.11 is not lead 11. Without the word it matches the address.
    const onAddress = [...leads, lead(5, '10.1.10.11')];
    expect(searchLeads('lead 11', onAddress).map((h) => h.to)).toEqual(['/leads/11']);
    expect(searchLeads('11', onAddress).map((h) => h.to)).toEqual(['/leads/11', '/leads/5']);
    expect(searchLeads('#23', leads).map((h) => h.to)).toEqual(['/leads/23']);
    expect(searchLeads('10.99', leads).map((h) => h.to)).toEqual(['/leads/11', '/leads/23']);
    expect(searchLeads('smb exchange', leads)).toHaveLength(3);
    const hit = searchLeads('lead 11', leads)[0];
    expect(hit.label).toBe('10.99.0.40');
    expect(hit.detail).toBe('Lead 11 · Threat found');
    // Negative control: one char finds nothing, and a word no lead holds finds nothing.
    expect(searchLeads('1', leads)).toEqual([]);
    expect(searchLeads('lead kerberos', leads)).toEqual([]);
  });

  it('finds a lead by the host name of its machine and names the machine', () => {
    const leads = [
      lead(4, '10.20.0.50', { machine_names: { '10.20.0.50': 'jump01' } }),
      lead(5, '10.20.0.60', { machine_names: {} }),
    ];
    const [hit, ...rest] = searchLeads('JUMP01', leads);
    expect(rest).toEqual([]);
    expect(hit.label).toBe('jump01 at 10.20.0.50');
    expect(hit.to).toBe('/leads/4');
    expect(searchLeads('10.20.0.50', leads).map((h) => h.to)).toEqual(['/leads/4']);
    // NEGATIVE CONTROL: a lead with no host name keeps its address.
    expect(searchLeads('10.20.0.60', leads)[0].label).toBe('10.20.0.60');
  });

  it('puts the record with the number of the query first and keeps five', () => {
    const leads = Array.from({ length: 8 }, (_, i) => lead(100 + i, `10.0.0.${i}`, { entities: [['address', `10.0.0.${i}`], ['address', '10.0.0.107']] }));
    const hits = searchLeads('107', leads);
    expect(hits).toHaveLength(5);
    expect(hits[0].to).toBe('/leads/107');
  });
});

// Walk 3 (2026-12-06, shell-x15): the detail line showed the key
// "Machine ip:10.99.0.30". The address stands alone.
describe('machineKeyWords', () => {
  it('drops the ip key and writes MAC and agent as words', () => {
    expect(machineKeyWords('ip:10.99.0.30')).toBe('10.99.0.30');
    expect(machineKeyWords('mac:aa:bb:cc:dd:ee:ff')).toBe('MAC aa:bb:cc:dd:ee:ff');
    expect(machineKeyWords('agent:7f3a')).toBe('agent 7f3a');
    // NEGATIVE CONTROL: a value with no key prefix stays as it is.
    expect(machineKeyWords('ws-15')).toBe('ws-15');
  });
});
