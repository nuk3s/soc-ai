// HHC-15 of the visual dogfood of 1.6.2. The lead page and the host page
// printed the statistic of an observation under a summary that stated the same
// numbers, and the lead page named the analytic by its id.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => ({
  ...(await vi.importActual<typeof import('../lib/api')>('../lib/api')),
  getObservations: vi.fn(),
}));

import type { EntityObservation, LeadDetail, LeadObservationDetail } from '../lib/api';
import { dimensionMeasure, statisticSentence, summaryStatesStatistic } from '../lib/statistics';
import { HostObservations } from './HostObservations';
import { LeadTimeline } from './LeadTimeline';

const HOUR = 3_600_000;
const iso = (ms: number) => new Date(Date.now() - ms).toISOString();

const PORT =
  'New outbound port for this host: 4443. 48 events in the last 24 h. ' +
  'None of the 107 profiled hosts holds it. The baseline holds 2 values over 21 days.';
const RATE =
  'The connection rate on Friday 10:00 EST is 19 per hour. The baseline expects 2 per hour at that hour ' +
  'of the week. That is 9.5 times the expected rate. The departure lasted 3 hours.';
const ID = 'prior-server-internet-nonweb-novel-port';
const TITLE = 'A server connects to the internet on a port it has never used';

const CATALOG = 'A ticket request names an account: AS-REP roasting: svc.example (1 event)';
const CATALOG_ROW = { summary: CATALOG, statistic: 'documents', statistic_value: 1, baseline_value: null };

const OBSERVATION = {
  id: 1,
  kind: 'novel_port',
  kind_label: 'new outbound port',
  spec_id: ID,
  analytic_exists: true,
  analytic_title: TITLE,
  summary: PORT,
  occurrences: 1,
  born_at: iso(HOUR),
  first_seen_at: iso(HOUR),
  observed_at: iso(HOUR),
  source: 'profile',
  shadow: false,
  weight_now: 0.7,
  birth_weight: 0.7,
  evidence: { baseline: { dimension: 'consumed_ports', member: '4443', observed_count: 48 } },
  statistic: 'estate_hosts',
  statistic_value: 0,
  baseline_value: 107,
} as unknown as LeadObservationDetail;

function lead(...observations: Partial<LeadObservationDetail>[]) {
  const row = {
    id: 1,
    status: 'open',
    entities: [['host', '192.0.2.41']],
    observations: observations.map((o, i) => ({ ...OBSERVATION, id: i + 1, ...o })),
    decisions: [],
    promoted_findings: [],
  } as unknown as LeadDetail;
  return render(
    <MemoryRouter>
      <LeadTimeline lead={row} />
    </MemoryRouter>,
  );
}

const line = (id: number) => screen.queryByTestId(`observation-statistic-${id}`);

describe('the statistic line of the lead timeline', () => {
  it('hides when the summary states the host count or the rate', () => {
    lead(
      {},
      {
        summary: RATE,
        statistic: 'residual_z',
        statistic_value: 12.4,
        baseline_value: 2,
        evidence: { baseline: { dimension: 'connection_rate', observed_count: 19 } },
      },
      { summary: 'New process for this host: a.exe. None of the 5 server peers holds it.', statistic: 'peer_share', baseline_value: 5 },
    );
    expect(line(1)).toBeNull();
    expect(line(2)).toBeNull();
    expect(line(3)).toBeNull();
  });

  it('hides on a catalog row, which states its count in the summary', () => {
    lead(CATALOG_ROW, { ...CATALOG_ROW, statistic_value: 4 });
    expect(screen.getByTestId('observation-1').textContent).toContain('(1 event)');
    expect(line(1)).toBeNull();
    // NEGATIVE CONTROL: another count is another fact.
    expect(line(2)?.textContent).toBe('4 events matched.');
  });

  it('NEGATIVE CONTROL: stays when the summary does not state the fact', () => {
    lead(
      { summary: 'New outbound port for this host: 4443.' },
      // Other numbers are another fact.
      { summary: PORT, baseline_value: 90 },
      {
        summary: 'The connection rate during off-hours is 19 per hour.',
        statistic: 'residual_z',
        statistic_value: 12.4,
        baseline_value: 2,
        evidence: { baseline: { dimension: 'connection_rate', observed_count: 19 } },
      },
    );
    expect(line(1)?.textContent).toBe('0 of 107 profiled hosts hold this value.');
    expect(line(2)?.textContent).toBe('0 of 90 profiled hosts hold this value.');
    expect(line(3)?.textContent).toBe('19 per hour against an expected 2. That is 9.5 times the expected rate.');
  });

  it('links the analytic by its title and keeps the id in the hover', () => {
    lead({}, { analytic_title: null }, { spec_id: 'deleted-one', analytic_exists: false, analytic_title: null });
    const link = within(screen.getByTestId('observation-1')).getByRole('link', { name: TITLE });
    expect(link.getAttribute('href')).toBe(`/hunts?tab=analytics&open=${ID}`);
    expect(link.getAttribute('title')).toContain(ID);
    expect(screen.getByTestId('observation-1').textContent).not.toContain(ID);
    // An older server sends no title, and the id is then the only name.
    expect(within(screen.getByTestId('observation-2')).getByRole('link', { name: ID })).toBeTruthy();
    // NEGATIVE CONTROL: an analytic that is gone stays text.
    expect(within(screen.getByTestId('observation-3')).queryByRole('link', { name: 'deleted-one' })).toBeNull();
  });

  it('states the title of the analytic one time when the summary starts with it', () => {
    const title = 'A ticket request names an account: AS-REP roasting';
    lead(
      { ...CATALOG_ROW, analytic_title: title },
      // NEGATIVE CONTROLS: the title is a part of a longer word, or not at the start.
      { ...CATALOG_ROW, analytic_title: 'A ticket request names an acc' },
      { ...CATALOG_ROW, analytic_title: 'AS-REP roasting' },
      // An analytic that is gone has no page.
      { ...CATALOG_ROW, analytic_title: title, analytic_exists: false },
    );
    const row = screen.getByTestId('observation-1');
    expect(row.textContent?.split(title)).toHaveLength(2);
    expect(row.textContent).toContain(CATALOG);
    const link = within(row).getByRole('link', { name: title });
    expect(link.getAttribute('href')).toBe(`/hunts?tab=analytics&open=${ID}`);
    expect(link.getAttribute('title')).toContain(ID);
    for (const [id, name] of [[2, 'A ticket request names an acc'], [3, 'AS-REP roasting']] as const) {
      const other = screen.getByTestId(`observation-${id}`);
      const separate = within(other).getByRole('link', { name });
      expect(separate.parentElement?.textContent).toBe(name);
    }
    expect(within(screen.getByTestId('observation-4')).queryByRole('link', { name: title })).toBeNull();
  });

  it('starts no line with a separator', () => {
    // At width 390 the title filled its line, and the next one started with "· evidence".
    lead({ evidence: { ...OBSERVATION.evidence, sample_ids: ['doc-1'] } });
    const label = within(screen.getByTestId('observation-1')).getByText('evidence');
    const title = screen.getByRole('link', { name: TITLE });
    expect(label.parentElement?.contains(title)).toBe(false);
    expect(label.parentElement?.textContent).toMatch(/^evidence/);
  });

  it('gives the sentence on the count its subject', () => {
    lead({});
    expect(screen.getByTestId('observation-measures-1').textContent).toBe(
      'The baseline tracks the ports that this host connects to.',
    );
  });
});

describe('the statistic line of the host page', () => {
  it('hides under a summary that states it, and stays under one that does not', () => {
    const row = OBSERVATION as unknown as EntityObservation;
    const rows = [
      { ...row, id: 1 },
      { ...row, id: 2, summary: 'New outbound port for this host: 4443.' },
      { ...row, ...CATALOG_ROW, id: 3 },
    ];
    render(
      <MemoryRouter>
        <HostObservations entityKey="192.0.2.41" read={{ data: { days: 7, observations: rows }, error: null }} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('observation-text-1').textContent).toContain('None of the 107 profiled hosts');
    expect(line(1)).toBeNull();
    expect(line(2)?.textContent).toBe('0 of 107 profiled hosts hold this value.');
    expect(screen.getByTestId('observation-text-3').textContent).toContain('(1 event)');
    expect(line(3)).toBeNull();
  });
});

describe('summaryStatesStatistic', () => {
  it.each([
    [CATALOG, 'documents', 1, null, null],
    ['A group gains a user: Domain Admins (4 events). group: Admins; by: a.', 'documents', 4, null, null],
    // An older server sends the old word.
    ['A group gains a user: Domain Admins (4 documents)', 'documents', 4, null, null],
    [
      'New outbound port for this host: 4443. 48 events in the last 24 h. The baseline holds 2 values over 21 days.',
      'documents', 48, 2, null,
    ],
    [
      'Active around 03:00 EST. This host is not normally active then. The sweep counted 9 events. ' +
        'The baseline holds 8 values over 21 days.',
      'hour_documents', 9, 0, null,
    ],
    ['3 of 40 profiled hosts hold it.', 'estate_hosts', 3, 40, null],
    ['1 of the 5 domain controller peers holds it.', 'peer_share', 1, 5, null],
    ['3 hosts gained the served port 4444 in one sweep. 1 host held it before.', 'hosts_departing', 3, 1, null],
    ['3 hosts gained the served port 4444 in one sweep.', 'hosts_departing', 3, null, null],
    [
      'The endpoint log of HOST-A fell to 0 events in 3 hours. The baseline expects 1,412 in those hours.',
      'plane_documents', 0, 1412.3, null,
    ],
    ['The connection rate is 40 per hour. The median is 4 per hour. That is 10.0 times the median.', 'robust_z', 9, 4, 40],
    [
      'The connection rate on Sunday 16:00 EST is 0.1 per hour. The baseline expects 8 per hour at that hour of the ' +
        'week. That is 0.02 of the expected rate.',
      'residual_z', -5, 8, 0.13,
    ],
  ] as const)('is true for %s', (summary, statistic, value, baseline, observed) => {
    expect(summaryStatesStatistic(summary, statistic, value, baseline, observed)).toBe(true);
  });

  it.each([
    [null, 'estate_hosts', 0, 107, null],
    [PORT, null, 0, 107, null],
    [CATALOG, 'documents', 2, null, null],
    // The count of a set is not in the summary of a catalog row.
    [CATALOG, 'documents', 1, 2, null],
    ['New outbound port for this host: 4443. 48 events in the last 24 h.', 'documents', 48, 2, null],
    ['Active around 03:00 EST. The sweep counted 9 events.', 'hour_documents', 8, 0, null],
    [PORT, 'chain_minutes', 0, 107, null],
    [PORT, 'estate_hosts', 1, 107, null],
    // The z score is no count, so a row with no count states nothing.
    [RATE, 'residual_z', 12.4, 2, null],
    [RATE, 'residual_z', 12.4, 3, 19],
    // The summary names no hosts that held the port before.
    ['3 hosts gained the served port 4444 in one sweep.', 'hosts_departing', 3, 1, null],
  ] as const)('NEGATIVE CONTROL: is false for %s', (summary, statistic, value, baseline, observed) => {
    expect(summaryStatesStatistic(summary, statistic, value, baseline, observed)).toBe(false);
  });
});

describe('the words of a statistic', () => {
  it('names no document and no member', () => {
    for (const name of ['documents', 'hour_documents', 'estate_hosts', 'peer_share', 'hosts_departing', 'plane_documents']) {
      expect(statisticSentence(name, 3, 2)).not.toMatch(/document|member/);
    }
  });

  it('starts no sentence with "It"', () => {
    for (const name of ['connection_rate', 'active_hours', 'peers_out', 'consumed_ports', 'served_ports', 'dns_names',
      'process_names', 'process_parents', 'logon_users']) {
      expect(dimensionMeasure(name)).toMatch(/^The baseline (counts|tracks) the /);
    }
  });
});
