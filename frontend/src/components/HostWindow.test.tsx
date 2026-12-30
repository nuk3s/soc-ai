// The host page and its time filter (2026-10-14). The owner rule: a page
// filters everything by its time filter, unless the screen labels it
// otherwise in visible words. A hover title is not a label. The host page has
// a 24h and a 7d button. The sweep counts on it cover the dossier window, 14
// days by default, and the hero lines cover all open leads and the verdicts
// of the last 7 days. Each of them now says so on screen.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getDossier: vi.fn(),
}));

import { getDossier, type EntityObservation, type Lead } from '../lib/api';
import { sweepWindowWords } from '../lib/hostDossier';
import { utcStamp } from '../lib/timeRange';
import { leadLines, verdictLines } from '../lib/hostSituation';
import type { Dossier, DossierField, DossierFieldName, MachineDetail } from '../lib/types';
import { HostAddresses } from './HostAddresses';
import { FactRow } from './HostFacts';
import { HostHero } from './HostHero';

const IP = '192.0.2.10';
const DAY = 86_400_000;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

function field(name: DossierFieldName, over: Partial<DossierField> = {}): DossierField {
  return {
    field: name,
    value: null,
    value_json: null,
    source: null,
    confidence: 0,
    strength: 'none',
    reason: 'no_signal',
    overridden: false,
    conflict_kind: null,
    evidence: {},
    observed_at: null,
    first_seen: null,
    last_run_at: null,
    retracted_at: null,
    operator_actor: null,
    operator_note: null,
    operator_set_at: null,
    inferred_value: null,
    inferred_value_json: null,
    inferred_confidence: null,
    inferred_source: null,
    conflict: null,
    ...over,
  };
}

const dossier = (over: Partial<Dossier> = {}): Dossier => ({
  ip: IP,
  found: true,
  fields: [field('hostname'), field('role')],
  first_seen: ago(30 * DAY),
  last_seen: ago(DAY),
  last_built_at: ago(DAY),
  last_observed_at: null,
  event_count: 3662,
  identity_rebound_at: null,
  build_error: null,
  override_count: 0,
  conflict_count: 0,
  reporting: false,
  ...over,
});

const machine = (over: Partial<MachineDetail> = {}): MachineDetail => ({
  key: 'agent:ea2d',
  href: '/hosts/agent%3Aea2d',
  name: 'files01',
  name_source: 'agent',
  names: [{ value: 'files01', source: 'agent' }],
  primary_ip: IP,
  address_count: 1,
  addresses: [{ ip: IP, kind: 'agent', primary: true, first_seen: ago(30 * DAY), last_seen: ago(DAY), events: 3662 }],
  container_count: 1,
  containers: [{ ip: '172.17.0.2', first_seen: ago(9 * DAY), last_seen: ago(DAY), events: 12 }],
  agent: null,
  role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
  events: 3662,
  first_seen: ago(30 * DAY),
  last_seen: ago(DAY),
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
  macs: [],
  merged_from: [],
  dossier: dossier(),
  ...over,
});

const lead = (id: number, over: Partial<Lead> = {}): Lead => ({
  id,
  status: 'open',
  formed_at: ago(DAY),
  updated_at: ago(DAY),
  entities: [['host', IP]],
  kinds: ['alert'],
  weight_at_formation: 1,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const verdict = (id: number, value: string, bornMsAgo: number): EntityObservation =>
  ({
    id,
    kind: 'alert',
    spec_id: 'alert',
    source: 'alert',
    shadow: false,
    summary: `Rule ${id}`,
    weight_now: 0.5,
    lead_id: null,
    born_at: ago(bornMsAgo),
    occurrences: 1,
    read: true,
    verdict: value,
  }) as EntityObservation;

describe('the hero event count states the sweep window', () => {
  it('reads the window from the dossier on the address hero', () => {
    render(<HostHero dossier={dossier({ lookback_days: 30 })} adminBlocked={false} />);
    expect(within(screen.getByTestId('hero-facts')).getByTestId('hero-events').textContent).toBe(
      '3,662 events in the last 30 days',
    );
  });

  it('reads the window from the dossier on the machine hero', () => {
    render(
      <MemoryRouter>
        <HostHero dossier={dossier({ lookback_days: 14 })} machine={machine()} adminBlocked={false} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('hero-events').textContent).toBe('3,662 events in the last 14 days');
  });

  it('names the sweep window when an older server sends no number', () => {
    render(<HostHero dossier={dossier()} adminBlocked={false} />);
    expect(screen.getByTestId('hero-events').textContent).toBe('3,662 events in the sweep window');
  });

  // WI6: the hover "The 24h and 7d buttons do not change this count" is
  // visible text, in the one form of every block with a fixed window.
  it('states in visible text that the page filter does not change the count', () => {
    render(
      <MemoryRouter>
        <HostHero dossier={dossier({ lookback_days: 14 })} machine={machine()} adminBlocked={false} />
      </MemoryRouter>,
    );
    // The window shows once, in the count; the note states the sentence
    // (review 2026-12-05, system-19).
    expect(screen.getByTestId('hero-events-window').textContent).toBe('The time filter does not change it.');
    expect(screen.getByTestId('hero-facts').textContent?.match(/last 14 days/g)).toHaveLength(1);
    expect(screen.getByTestId('hero-events').getAttribute('title')).not.toContain('buttons');
  });
});

describe('the address table states the sweep window', () => {
  it('heads the Events columns with the window', () => {
    render(
      <MemoryRouter>
        <HostAddresses machine={machine()} focusAddress={null} focusField={null} windowDays={14} />
      </MemoryRouter>,
    );
    const table = screen.getByTestId('host-addresses');
    expect(within(table).getAllByRole('columnheader', { name: 'Network events, last 14 days' })).toHaveLength(2);
  });
});

describe('the port counts in the Why drawer state the sweep window', () => {
  const ports = field('services_offered', {
    value_json: [{ port: 389, proto: 'tcp', count: 1200, service: 'ldap' }],
    source: 'behaviour',
    confidence: 0.9,
    strength: 'strong',
    reason: null,
    evidence: { behaviour: { strings: ['answers 1 port'] } },
  });

  it('says which days the connection counts cover', () => {
    render(<FactRow ip={IP} f={ports} canDeclare={false} highlight={false} onApplied={vi.fn()} windowDays={14} />);
    const payload = screen.getByTestId('why-payload');
    // WI6: the line states that the page filter does not change the counts.
    expect(within(payload).getByTestId('why-payload-window').textContent).toBe(
      'The connection counts cover the last 14 days. The time filter does not change it.',
    );
    expect(within(payload).getByText('· tcp/389 · ldap · 1,200 connections')).toBeTruthy();
  });

  it('adds no window line to a payload with no count', () => {
    // Negative control: a port list with no count states no window.
    const bare = field('services_offered', { ...ports, value_json: [{ port: 389, proto: 'tcp' }] });
    render(<FactRow ip={IP} f={bare} canDeclare={false} highlight={false} onApplied={vi.fn()} windowDays={14} />);
    expect(screen.queryByTestId('why-payload-window')).toBeNull();
  });
});

describe('the hero lines state their scope', () => {
  it('labels the lead lines "at any age" and counts past the rows', () => {
    const lines = leadLines([lead(11), lead(12)], 6);
    expect(lines.map((l) => [l.text, l.scope])).toEqual([
      ['Lead 12 is new. It waits on a hunt or a decision.', 'at any age'],
      ['5 more open leads name this host.', 'at any age'],
    ]);
  });

  it('counts the rows when the server sends no total', () => {
    expect(leadLines([lead(11), lead(12)]).map((l) => l.text)).toEqual([
      'Lead 12 is new. It waits on a hunt or a decision.',
      '1 more open lead names this host.',
    ]);
  });

  it('labels the verdict lines with the last 7 days', () => {
    const lines = verdictLines([verdict(1, 'true_positive', 2 * DAY), verdict(2, 'needs_more_info', DAY)]);
    expect(lines.map((l) => l.scope)).toEqual(['last 7 days', 'last 7 days']);
  });

  it('renders the scope as visible text beside each line', () => {
    render(
      <HostHero
        dossier={dossier()}
        adminBlocked={false}
        situation={[
          { text: 'Lead 11 waits on a decision.', tone: 'info', scope: 'at any age' },
          { text: '2 investigated alerts with the verdict True positive, in the last 24 hours.', tone: 'alarm', scope: 'last 7 days' },
        ]}
      />,
      { wrapper: MemoryRouter },
    );
    const scopes = within(screen.getByTestId('host-situation')).getAllByTestId('situation-scope');
    expect(scopes.map((s) => s.textContent)).toEqual(['at any age', 'last 7 days']);
  });
});

// Dogfood 2026-10-19, R4-D10: "events in the last 14 days" labelled a count
// from a sweep 17 days old. An old sweep names its age.
describe('an old sweep names its age', () => {
  const builtAt = new Date(Date.now() - 17 * DAY).toISOString();

  it('labels the hero count by the sweep, whose time the fact Swept states', () => {
    render(<HostHero dossier={dossier({ lookback_days: 14, last_built_at: builtAt })} adminBlocked={false} />);
    // The fact "Swept" beside the count states the time of the sweep in UTC,
    // so the window names no relative copy (walk 2026-12-06, objects-w9).
    expect(screen.getByTestId('hero-events').textContent).toBe('3,662 events in the 14 days before the sweep');
    expect(screen.getByTestId('hero-swept').textContent).toBe(`Swept ${utcStamp(builtAt)}`);
  });

  it('labels the address table by the sweep age', () => {
    render(
      <MemoryRouter>
        <HostAddresses machine={machine()} focusAddress={null} focusField={null} windowDays={14} builtAt={builtAt} />
      </MemoryRouter>,
    );
    const table = screen.getByTestId('host-addresses');
    expect(
      within(table).getAllByRole('columnheader', { name: 'Network events, 14 days before the sweep 17d ago' }),
    ).toHaveLength(2);
  });

  it('keeps the plain window for a sweep of the last day', () => {
    // NEGATIVE CONTROL: a fresh sweep counts the last 14 days.
    expect(sweepWindowWords(14, new Date(Date.now() - 3_600_000).toISOString())).toBe('last 14 days');
    expect(sweepWindowWords(null, builtAt)).toBe('window of the sweep 17d ago');
  });
});

// Review 2026-12-06, objects-f5: every line of the Work part was red inside
// the amber wait frame. The sentence is in the text color, and a red chip
// in front states the threat.
describe('the threat lines of the Work part', () => {
  it('writes each line in the text color and puts a red chip before a threat line only', () => {
    render(
      <HostHero
        dossier={dossier()}
        adminBlocked={false}
        situation={[
          { text: 'Lead 11 waits on a decision. Its hunt found a threat.', to: '/leads/11', tone: 'alarm' },
          { text: '2 true positive investigations of this host wait on you.', to: '/investigations', tone: 'alarm' },
          { text: 'Lead 12 is under a hunt now.', to: '/leads/12', tone: 'info' },
        ]}
      />,
      { wrapper: MemoryRouter },
    );
    const items = within(screen.getByTestId('host-situation')).getAllByRole('listitem');
    for (const item of items) {
      expect(item.className).not.toContain('text-danger');
      expect(item.className).toContain('text-text');
    }
    expect(within(items[0]).getByTestId('situation-threat')).toHaveTextContent('Threat found');
    expect(within(items[1]).getByTestId('situation-threat')).toHaveTextContent('True positive');
    // NEGATIVE CONTROL: a line that is no threat carries no chip.
    expect(within(items[2]).queryByTestId('situation-threat')).toBeNull();
    expect(items.map((i) => i.getAttribute('data-tone'))).toEqual(['alarm', 'alarm', 'info']);
  });
});

// Review 2026-12-06, round 3, O5: a line of the Work part that wrapped put
// its second line under the chip. The text of each line has its own column.
describe('the hanging indent of the Work lines', () => {
  it('puts the chip and the text in two columns of one grid', () => {
    render(
      <HostHero
        dossier={dossier()}
        adminBlocked={false}
        situation={[
          { text: '7 true positive investigations of this host are in campaign 1. The campaign waits on your decision.', to: '/campaigns/1', tone: 'alarm' },
          { text: 'Lead 12 is under a hunt now.', to: '/leads/12', tone: 'info' },
        ]}
      />,
      { wrapper: MemoryRouter },
    );
    const list = screen.getByTestId('host-situation');
    expect(list.getAttribute('data-columns')).toBe('2');
    expect(list.className).toContain('min-[480px]:grid-cols-[max-content_minmax(0,1fr)]');
    // WK-24: under 480 px the list has one column, and the chip stands above
    // its text. tests/browser/test_p162_host_page.py measures both.
    expect(list.className.split(' ')).toContain('grid-cols-1');
    const items = within(list).getAllByRole('listitem');
    for (const item of items) expect(item.className).toContain('min-[480px]:grid-cols-subgrid');
    // The text of each line, with a chip or with none, starts in column 2.
    const texts = within(list).getAllByTestId('situation-text');
    expect(texts).toHaveLength(2);
    for (const t of texts) expect(t.className).toContain('min-[480px]:col-start-2');
    expect(within(items[0]).getByTestId('situation-threat').nextElementSibling).toBe(texts[0]);
  });

  // Walk 2026-12-06, objects-w5: Campaign 1 stood in the identity chip, in a
  // Work line and in the Campaigns block of one screen.
  it('drops the identity chip of a campaign that a Work line opens', () => {
    const campaigns = [
      { id: 1, title: '10.99.0.40 against 10.99.0.30', role: 'actor' as const },
      { id: 2, title: 'An older campaign', role: 'target' as const },
    ];
    const { unmount } = render(
      <HostHero
        dossier={dossier()}
        adminBlocked={false}
        campaigns={campaigns}
        situation={[{ text: 'Campaign 1 waits on your decision.', to: '/campaigns/1', tone: 'info' }]}
      />,
      { wrapper: MemoryRouter },
    );
    expect(screen.getAllByTestId('hero-campaign').map((c) => c.getAttribute('href'))).toEqual(['/campaigns/2']);
    expect(screen.getByTestId('situation-open')).toHaveTextContent('Open the campaign');
    unmount();
    // NEGATIVE CONTROL: with no Work line on the campaign, the chip stays.
    render(<HostHero dossier={dossier()} adminBlocked={false} campaigns={campaigns} situation={[]} />, {
      wrapper: MemoryRouter,
    });
    expect(screen.getAllByTestId('hero-campaign')).toHaveLength(2);
  });

  it('uses one column with no indent when no line has a chip', () => {
    // NEGATIVE CONTROL: no threat line, no chip column.
    render(
      <HostHero
        dossier={dossier()}
        adminBlocked={false}
        situation={[{ text: 'Lead 12 is under a hunt now.', to: '/leads/12', tone: 'info' }]}
      />,
      { wrapper: MemoryRouter },
    );
    const list = screen.getByTestId('host-situation');
    expect(list.getAttribute('data-columns')).toBe('1');
    expect(within(list).getByTestId('situation-text').className).not.toContain('col-start-2');
  });
});

// Review 2026-12-06, objects-f15: a machine with no name showed its address
// as the title, as "primary address", and in the identity sentence.
describe('the address of a machine with no name', () => {
  it('states the address once in the head of an unnamed machine', () => {
    render(
      <HostHero dossier={dossier()} machine={machine({ name: null, name_source: null, names: [] })} adminBlocked={false} />,
      { wrapper: MemoryRouter },
    );
    expect(screen.getByTestId('hero-name')).toHaveTextContent(IP);
    expect(screen.queryByTestId('hero-primary')).toBeNull();
    // The identity sentence does not open on the address of the title
    // (review 2026-12-06, round 3, O11).
    expect(screen.getByTestId('host-sentence').textContent).toMatch(/^This machine /);
    expect(screen.getByTestId('host-sentence')).not.toHaveTextContent(IP);
  });

  it('names the other addresses of an unnamed machine with no repeat of the primary', () => {
    const other = { ...machine().addresses[0], ip: '192.0.2.11', primary: false };
    render(
      <HostHero
        dossier={dossier()}
        machine={machine({ name: null, name_source: null, names: [], address_count: 2, addresses: [...machine().addresses, other] })}
        adminBlocked={false}
      />,
      { wrapper: MemoryRouter },
    );
    // Walk 4, objects-y8: one other address is written in full.
    expect(screen.getByTestId('hero-primary').textContent).toBe('other address 192.0.2.11');
  });

  it('writes the one other address of a named machine in full, and counts three or more', () => {
    const a = (ip: string) => ({ ...machine().addresses[0], ip, primary: false });
    const view = render(
      <HostHero
        dossier={dossier()}
        machine={machine({ address_count: 2, addresses: [...machine().addresses, a('192.0.2.11')] })}
        adminBlocked={false}
      />,
      { wrapper: MemoryRouter },
    );
    expect(screen.getByTestId('hero-primary').textContent).toBe(`primary address ${IP}and 192.0.2.11`);
    view.unmount();
    // NEGATIVE CONTROL: two other addresses keep the count.
    render(
      <HostHero
        dossier={dossier()}
        machine={machine({ address_count: 3, addresses: [...machine().addresses, a('192.0.2.11'), a('192.0.2.12')] })}
        adminBlocked={false}
      />,
      { wrapper: MemoryRouter },
    );
    expect(screen.getByTestId('hero-primary').textContent).toBe(`primary address ${IP}and 2 more`);
  });

  it('keeps "primary address" for a named machine', () => {
    // NEGATIVE CONTROL.
    render(<HostHero dossier={dossier()} machine={machine()} adminBlocked={false} />, { wrapper: MemoryRouter });
    expect(screen.getByTestId('hero-primary').textContent).toMatch(`primary address ${IP}`);
    expect(screen.getByTestId('host-sentence').textContent).not.toMatch(/^This machine/);
  });

  // Walk 3, objects-x14: the address row printed the operator note, a
  // sentence, in mono. Mono is for data.
  it('prints a note in sans and a datum in mono on the address row', async () => {
    const resolved = { source: 'operator', confidence: 1, overridden: true, reason: null } as Partial<DossierField>;
    vi.mocked(getDossier).mockResolvedValue(
      dossier({
        fields: [
          field('policy_notes', { ...resolved, value: 'Range jump host. Safe to ignore repeat scans.' }),
          field('hostname', { ...resolved, value: 'jump01' }),
        ],
      }),
    );
    render(
      <MemoryRouter>
        <HostAddresses machine={machine()} focusAddress={null} focusField={null} windowDays={14} />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('button', { name: `Show the facts for ${IP}` }));
    const note = await screen.findByTestId('address-fact-policy_notes');
    expect(note.className).not.toContain('font-mono');
    // NEGATIVE CONTROL: a host name is a datum and stays in mono.
    expect(screen.getByTestId('address-fact-hostname').className).toContain('font-mono');
  });

  it('states no second "no fact" sentence on the row of the primary address', async () => {
    vi.mocked(getDossier).mockResolvedValue(dossier({ fields: [field('hostname')] }));
    const other = { ...machine().addresses[0], ip: '192.0.2.11', primary: false };
    render(
      <MemoryRouter>
        <HostAddresses
          machine={machine({ address_count: 2, addresses: [...machine().addresses, other] })}
          focusAddress={null}
          focusField={null}
          windowDays={14}
        />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('button', { name: `Show the facts for ${IP}` }));
    expect(await screen.findByTestId('address-facts-empty')).toHaveTextContent('The Facts panel below describes this address.');
    // NEGATIVE CONTROL: another address states its own empty facts.
    fireEvent.click(screen.getByRole('button', { name: 'Show the facts for 192.0.2.11' }));
    await waitFor(() => expect(screen.getAllByTestId('address-facts-empty')).toHaveLength(2));
    expect(screen.getAllByTestId('address-facts-empty')[1]).toHaveTextContent(
      'The sweep has confirmed no fact for this address yet.',
    );
  });
});
