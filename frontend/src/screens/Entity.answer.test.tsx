// The answer leads the page of a user, a domain and an external address
// (console dogfood 2026-12-25, HHC-20). The page of svc-replicator started
// with "svc-replicator is a user account." and two sentences on what did not
// occur, and its one observation was the last panel of the page.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { EntityNewestLead, EntitySummary } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEntity: vi.fn(),
  resolveMachine: vi.fn(),
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  getHostActivity: vi.fn(() => new Promise(() => {})),
}));

import { ApiError, getEntity, getLeads, getObservations, resolveMachine } from '../lib/api';
import { newestLeadLine } from '../lib/entityIdentity';
import { Entity } from './Entity';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const DCSYNC = 'A non-machine account requests directory replication: DCSync: svc-replicator (4 documents)';
const CLOSED: EntityNewestLead = {
  id: 4,
  status: 'dismissed',
  hunt_status: 'complete',
  hunt_outcome: 'not_confirmed',
  dismissed_reason: 'hunt_clean',
};

const summary = (over: Partial<EntitySummary> = {}): EntitySummary => ({
  investigationCount: 0,
  huntFindingCount: 0,
  latestVerdict: null,
  truePositiveCount: 0,
  leadCount: 0,
  openLeadCount: 0,
  observationCount: 0,
  newestObservation: null,
  newestLead: null,
  waitingCount: 0,
  ...over,
});

const WITH_RECORDS = summary({
  leadCount: 1,
  observationCount: 1,
  newestObservation: { summary: DCSYNC, at: iso(HOUR), shadow: false },
  newestLead: CLOSED,
});

function open(value: string, type: string, s: EntitySummary, over: Record<string, unknown> = {}, query = '') {
  vi.mocked(getEntity).mockResolvedValue({
    value,
    kind: type === 'external_address' ? 'ip' : 'host',
    type,
    timeline: [],
    first_seen: iso(HOUR),
    last_seen: iso(HOUR),
    summary: s,
    ...over,
  } as never);
  return render(
    <MemoryRouter initialEntries={[`/entity/${value}?type=${type}${query}`]}>
      <Routes>
        <Route path="/entity/:value" element={<Entity />} />
      </Routes>
    </MemoryRouter>,
  );
}

const answer = async () =>
  Array.from((await screen.findByTestId('entity-worry')).querySelectorAll('li')).map((li) => li.textContent);

beforeEach(() => {
  vi.mocked(getEntity).mockReset();
  vi.mocked(getObservations).mockReset().mockResolvedValue({ entity: 'x', days: 1, observations: [] } as never);
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(resolveMachine)
    .mockReset()
    .mockRejectedValue(new ApiError('No machine holds this value.', 404, 'no_host'));
});

describe('Entity: the answer leads', () => {
  it('states the newest observation and the newest lead of a user first', async () => {
    open('svc-replicator', 'user', WITH_RECORDS);
    expect(await answer()).toEqual([
      '1 observation in the last 24 hours: a non-machine account requests directory replication: DCSync (4 documents).',
      'soc-ai closed lead 4. Its hunt did not confirm a threat.',
    ]);
    expect(screen.getByTestId('entity-worry').className).toContain('text-lead');
    // The chip says the type.
    expect(screen.queryByTestId('entity-identity')).toBeNull();
    expect(screen.getByTestId('entity-type').textContent).toBe('user');
    // The line above states the count of the observations.
    expect(screen.getByTestId('entity-seen').querySelector('[data-count="observations"]')).toBeNull();
    expect(screen.getByTestId('entity-wait-line').textContent).toBe('No investigation that names this user waits on you, at any age.');
  });

  it('keeps the type sentence of a user with no record', async () => {
    // NEGATIVE CONTROL.
    open('svc-replicator', 'user', summary(), { first_seen: null, last_seen: null });
    expect((await screen.findByTestId('entity-identity')).textContent).toBe('svc-replicator is a user account.');
    expect(screen.queryByTestId('entity-worry')).toBeNull();
  });

  it('leads with the answer on the page of a domain', async () => {
    open('files.example', 'domain', WITH_RECORDS);
    expect((await answer())[0]).toContain('1 observation in the last 24 hours:');
    expect(screen.queryByTestId('entity-identity')).toBeNull();
  });

  it('keeps the sentence of a domain that states the joined addresses, under the answer', async () => {
    open('corp.example', 'domain', WITH_RECORDS, { domain_machines: 3 });
    const identity = await screen.findByTestId('entity-identity');
    expect(identity.textContent).toBe('corp.example is a domain. 3 addresses are joined to it.');
    const worry = screen.getByTestId('entity-worry');
    expect(worry.compareDocumentPosition(identity) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('states the hunt finding that names an external address', async () => {
    // HHC-11: the page denied the finding. With the finding in the count, the
    // page states it and no sentence on what did not occur.
    open('198.51.100.249', 'external_address', summary({ huntFindingCount: 1 }), {
      timeline: [
        {
          ts: iso(HOUR),
          kind: 'hunt_finding',
          title: 'Partial evidence: 10.20.50.41 to 198.51.100.249',
          severity: 'medium',
          link: '/app/hunts/01H1',
        },
      ],
    });
    expect(await answer()).toEqual([
      'A hunt finding of the last 24 hours states: Partial evidence: 10.20.50.41 to 198.51.100.249.',
    ]);
  });

  it('states the count and the newest observation of more than one, and names a shadow analytic', async () => {
    open(
      'svc-replicator',
      'user',
      summary({ observationCount: 3, newestObservation: { summary: 'Kerberos ticket request.', shadow: true } }),
    );
    expect(await answer()).toEqual([
      '3 observations in the last 24 hours. The newest one states: Kerberos ticket request. A shadow analytic wrote it.',
    ]);
  });

  it('states the mark of an observation that an analyst marked benign', async () => {
    const newestObservation = { summary: DCSYNC, dismissed_reason: 'benign_repeat' };
    open('svc-replicator', 'user', summary({ observationCount: 1, newestObservation }));
    expect((await answer())[0]).toBe(
      '1 observation in the last 24 hours: a non-machine account requests directory replication: DCSync (4 documents). An analyst marked it benign.',
    );
  });

  it('says that the observation it states is not the newest when a newer one is marked benign', async () => {
    const newestObservation = { summary: 'Kerberos ticket request.', newer_dismissed: true };
    open('svc-replicator', 'user', summary({ observationCount: 2, newestObservation }));
    expect((await answer())[0]).toBe(
      '2 observations in the last 24 hours. The newest one that no analyst marked benign states: Kerberos ticket request.',
    );
  });

  it('states the verdict of the investigation of a hunt finding', async () => {
    open('evil.example.net', 'domain', summary({ huntFindingCount: 1 }), {
      timeline: [
        { ts: iso(HOUR), kind: 'hunt_finding', title: 'DNS tunnel', finding_verdict: 'false_positive', link: '/app/hunts/01H1' },
      ],
    });
    expect(await answer()).toEqual([
      'A hunt finding of the last 24 hours states: DNS tunnel. Its investigation has the verdict false positive.',
    ]);
  });

  it('opens the investigation of a lead that the list does not hold', async () => {
    const waitingDirect = [{ id: '01INV', title: 'Suspect activity: DC01' }];
    open('svc-replicator', 'user', { ...WITH_RECORDS, waitingCount: 1, waitingDirect });
    const line = await screen.findByTestId('entity-wait-line');
    expect(line).toHaveTextContent('1 investigation that names this user waits on you.');
    const link = within(line).getByRole('link', { name: 'Open the investigation' });
    expect(link.getAttribute('href')).toBe('/investigation/01INV');
    expect(screen.getByTestId('entity-header').getAttribute('data-tone')).toBe('waits');
    // The page ends with no sentence that denies the investigation above
    // (HHC2-01). The sentence was true, and it read as a contradiction.
    expect(screen.queryByTestId('entity-records-empty')).toBeNull();
  });

  it('keeps the link to the machine page beside an investigation that waits', async () => {
    vi.mocked(resolveMachine).mockResolvedValue({ key: 'agent:a1', primary_ip: '192.0.2.10', matched: 'address' });
    open('192.0.2.10', 'address', { ...WITH_RECORDS, waitingCount: 1 }, {}, '&view=entity');
    const line = await screen.findByTestId('entity-records-empty');
    expect(line.textContent).toBe('Open the machine page for 192.0.2.10.');
  });

  it('NEGATIVE CONTROL: states that no record names the value when nothing waits', async () => {
    open('svc-replicator', 'user', WITH_RECORDS);
    expect((await screen.findByTestId('entity-records-empty')).textContent).toBe(
      'No hunt finding and no investigated alert of the last 24 hours names svc-replicator.',
    );
  });

  it('gives a link to each investigation that waits', async () => {
    const waitingDirect = [
      { id: '01A', title: 'Suspect activity: DC01' },
      { id: '01B', title: 'Beacon' },
    ];
    open('svc-replicator', 'user', { ...WITH_RECORDS, waitingCount: 5, waitingDirect });
    const links = within(await screen.findByTestId('entity-wait-line')).getAllByRole('link');
    expect(links.map((l) => l.textContent)).toEqual([
      'Open 3 investigations in the list',
      'Open Suspect activity: DC01',
      'Open Beacon',
    ]);
    expect(links[0].getAttribute('href')).toContain('view=needs_you');
  });

  it('states an open lead one time, and the true positives after it', async () => {
    open(
      'svc-replicator',
      'user',
      summary({
        leadCount: 1,
        openLeadCount: 1,
        investigationCount: 1,
        truePositiveCount: 1,
        latestVerdict: 'true_positive',
        newestLead: { ...CLOSED, status: 'open', dismissed_reason: null, hunt_outcome: 'threats' },
      }),
    );
    expect(await answer()).toEqual([
      'Lead 4 is open. Its hunt found a threat.',
      '1 investigation of the last 24 hours whose alert names it as source, destination or host reached a true positive verdict.',
    ]);
  });

  it('states the open leads before a newer lead that is closed', async () => {
    open('svc-replicator', 'user', summary({ leadCount: 3, openLeadCount: 2, newestLead: CLOSED }));
    expect(await answer()).toEqual([
      '2 open leads of the last 24 hours name it. A lead waits on a hunt or a decision.',
      'soc-ai closed lead 4. Its hunt did not confirm a threat.',
    ]);
  });
});

describe('newestLeadLine: the state and the result of the newest lead', () => {
  const NO_HUNT = { hunt_status: null, hunt_outcome: null, dismissed_reason: null };
  it.each<[Partial<EntityNewestLead>, string]>([
    [
      { hunt_outcome_label: 'Did not confirm a threat · 1 finding needs more info' },
      'soc-ai closed lead 4. Its hunt did not confirm a threat: 1 finding needs more info.',
    ],
    [
      { hunt_outcome_label: 'Did not confirm a threat · 1 false positive · 2 findings need more info' },
      'soc-ai closed lead 4. Its hunt did not confirm a threat: 1 false positive, 2 findings need more info.',
    ],
    // A finding with no verdict: the claim of the hunt is not judged (review 3).
    [
      { hunt_outcome: 'threats', findings_without_verdict: 1 },
      'soc-ai closed lead 4. Its hunt found a threat: 1 finding has no verdict yet.',
    ],
    [
      { hunt_outcome: 'threats', findings_without_verdict: 2 },
      'soc-ai closed lead 4. Its hunt found a threat: 2 findings have no verdict yet.',
    ],
    [{ hunt_outcome: 'threats', findings_without_verdict: 0 }, 'soc-ai closed lead 4. Its hunt found a threat.'],
    [{ status: 'open', ...NO_HUNT }, 'Lead 4 is open. It waits on a hunt or a decision.'],
    [{ status: 'open', ...NO_HUNT, campaign_id: 2 }, 'Lead 4 is open. It waits on campaign 2.'],
    [{ status: 'hunting', ...NO_HUNT, hunt_status: 'running' }, 'Lead 4 is open. A hunt reads it now.'],
    [{ status: 'open', dismissed_reason: null, hunt_status: 'error', hunt_outcome: 'failed' }, 'Lead 4 is open. Its hunt could not run.'],
    [{ dismissed_reason: 'benign_repeat', hunt_status: null, hunt_outcome: null }, 'An analyst dismissed lead 4.'],
    [{ dismissed_reason: 'campaign_closed', hunt_status: null, hunt_outcome: null }, 'soc-ai closed lead 4 with its campaign.'],
    [{ status: 'promoted', closed_by_hunt_verdicts: true, dismissed_reason: null, hunt_outcome: 'no_threat_confirmed' }, 'soc-ai closed lead 4. Its hunt confirmed no threat.'],
    [{ status: 'promoted', ...NO_HUNT }, 'An investigation closed lead 4.'],
    [{ status: 'fleet_condition', ...NO_HUNT }, 'Lead 4 is a fleet condition. It waits on no decision.'],
  ])('%o reads "%s"', (over, text) => {
    expect(newestLeadLine({ ...CLOSED, ...over })).toBe(text);
  });
});
