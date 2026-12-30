// The row of two lines on Needs you (plan 1.7.0-rc2, P-07 to P-09): the rule
// name leads, one short reason follows, and a line names each person. The open
// row holds the full reason and one readable line for each cited record.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn(), getInvestigation: vi.fn() };
});
import { getInvestigation, getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';
import { entityHref } from '../lib/entityPath';
import type { Investigation } from '../lib/types';

const ago = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();
const DOC = 'sQlrbKABrLbNECWiIyA5';
const BARE = 'pwlrbKABrLbNECWiIyK-';
const FULL = 'The TLS certificate names a known tool, and the rule confirms the check-in on each of the 4 alerts of the day.';

const ITEM: NeedsYouItem = {
  type: 'investigation',
  id: 'run-1',
  title: 'ET MALWARE Example Checkin',
  detail: '3 questions are open.',
  why: '3 questions are open.',
  since: ago(1),
  eventAt: ago(2),
  href: '/investigation/run-1',
  verdict: 'true_positive',
  confidence: 0.83,
  impact: 'attempted',
  severity: 'high',
  headline: FULL,
  reasonShort: 'The certificate names a known tool.',
  reasonShortLabel: 'why',
  part: 'threat',
  ageGroup: 'week',
};

async function show(over: Partial<NeedsYouItem> = {}) {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...ITEM, ...over }], total: 1 });
  render(
    <MemoryRouter>
      <NeedsYou />
    </MemoryRouter>,
  );
  return screen.findByTestId('needs-you-item');
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getInvestigation).mockResolvedValue({
    id: 'run-1',
    kind: 'suricata',
    reportedBy: 'sensor-1',
    summary: [],
    openQuestions: [],
    citations: [DOC, BARE].map((id) => ({ text: id, kind: 'id', target: id, resolved: true })),
    eventTimeline: {
      entries: [
        { id: DOC, at: ago(2), dataset: 'zeek.ssl', source: '192.0.2.10', destination: '198.51.100.7', host: null, label: 'TLS to 198.51.100.7' },
      ],
    },
  } as unknown as Investigation);
});
afterEach(cleanup);

describe('the two lines of a row', () => {
  it('leads with the rule, and states one short reason beside the buttons', async () => {
    const row = await show();
    const one = within(row).getByTestId('row-line-1');
    expect(within(one).getByRole('link')).toHaveTextContent(ITEM.title);
    expect(one).toHaveTextContent('Waits for 1 day');
    expect(within(row).getByTestId('needs-you-item-reason')).toHaveTextContent(/^Why: The certificate names a known tool\.$/);
    expect(row).not.toHaveTextContent(FULL);
    // The marks: the verdict, the impact beside it, and the confidence.
    const marks = within(row).getByTestId('needs-you-item-marks');
    expect(marks).toHaveTextContent(/True positive.*Attack attempted.*Confidence 0\.83/);
    expect(within(row).queryByTestId('severity-tag')).toBeNull();
  });

  it('puts the verdict and the impact on one line, and the confidence and the authorization on the next', async () => {
    const row = await show({ authorization: { beyond: true, label: 'the campaign host-a against app-1' } });
    const lines = [...within(row).getByTestId('needs-you-item-marks').children].map((l) => l.textContent);
    expect(lines).toEqual(['True positiveAttack attempted', 'Confidence 0.83Not authorized']);
    // The eye reads "Attempted". A screen reader and the hover keep the whole words.
    const chip = within(row).getByTestId('impact-chip');
    expect(within(chip).getByText('Attack')).toHaveClass('sr-only');
    expect(chip).toHaveAttribute('title', expect.stringMatching(/^Attack attempted:/));
  });

  it('labels an open question', async () => {
    const row = await show({ verdict: 'needs_more_info', reasonShort: 'Did the login succeed?', reasonShortLabel: 'open' });
    expect(within(row).getByTestId('needs-you-item-reason')).toHaveTextContent(/^Open: Did the login succeed\?$/);
  });

  it('shows the wait in amber only past 30 days', async () => {
    const row = await show();
    expect(within(row).getByTestId('needs-you-item-age').parentElement).not.toHaveClass('text-warn');
    cleanup();
    const old = await show({ since: ago(31) });
    expect(within(old).getByTestId('needs-you-item-age').parentElement).toHaveClass('text-warn');
  });

  it('names the count of a campaign: "4 alerts" on line 1', async () => {
    const campaign = { type: 'campaign' as const, id: '7', href: '/campaigns/7', stage: null, headline: null, detail: '4 alerts.' };
    const row = await show(campaign);
    expect(within(row).getByTestId('row-line-1')).toHaveTextContent('4 alerts');
    cleanup();
    // NEGATIVE CONTROL: a detail with another fact stands in the open row.
    const other = await show({ ...campaign, detail: '4 alerts, counted at 2026-11-14 08:00 UTC.' });
    expect(within(other).queryByTestId('needs-you-item-count')).toBeNull();
    fireEvent.click(within(other).getByRole('button', { name: /^Show the full reason/ }));
    expect(other).toHaveTextContent('4 alerts, counted at 2026-11-14 08:00 UTC.');
  });
});

describe('the machines of a row', () => {
  // The chip was plain text, and its press opened the investigation.
  it('links each chip to the page of its machine', async () => {
    const row = await show({
      machines: [
        { name: 'ws-1', address: '192.0.2.10', machineKey: 'mac:02:00:5e:00:00:01' },
        { name: null, address: '198.51.100.7', machineKey: null },
      ],
      machinesDirected: true,
    });
    const chips = within(row).getAllByTestId('needs-you-machine');
    expect(chips.map((c) => c.getAttribute('href'))).toEqual([
      entityHref('192.0.2.10', null, 'mac:02:00:5e:00:00:01'),
      '/entity/198.51.100.7',
    ]);
    expect(chips[0].getAttribute('href')).toMatch(/^\/hosts\//);
  });
});

describe('the persons of a row', () => {
  it('names the owner of the alert group with the time', async () => {
    const row = await show({ owner: 'analyst2', ownerSince: '2026-11-14T17:16:00Z' });
    expect(within(row).getByTestId('needs-you-item-person-owner')).toHaveTextContent(
      'analyst2 owns this alert group since 2026-11-14 17:16 UTC.',
    );
  });

  it('names the person who changed the verdict, with the two verdicts, the time and the reason', async () => {
    const verdictChange = {
      by: 'analyst2',
      at: '2026-11-14T14:41:00Z',
      fromVerdict: 'needs_more_info',
      toVerdict: 'true_positive',
      reason: 'ws-13 is not a scanner',
    };
    const row = await show({ verdictChange, headline: 'Verdict set by analyst2: ws-13 is not a scanner' });
    const line = within(row).getByTestId('needs-you-item-person-verdict');
    expect(line).toHaveTextContent(
      'analyst2 changed the verdict from Needs more info to True positive at 2026-11-14 14:41 UTC. Reason: ws-13 is not a scanner.',
    );
    // One line names the person.
    expect(within(row).queryByTestId('needs-you-item-set-by')).toBeNull();
    cleanup();
    // A long reason stands whole in the open row.
    const reason = 'The host is a new application server, and the owner of the service confirms no planned work on that day.';
    const long = await show({ verdictChange: { ...verdictChange, reason } });
    expect(long).not.toHaveTextContent(reason);
    fireEvent.click(within(long).getByTestId('needs-you-item-expand'));
    expect(within(long).getByTestId('needs-you-item-change-reason')).toHaveTextContent(reason);
  });

  it('NEGATIVE CONTROL: a row with no person has no such line', async () => {
    const row = await show({ owner: null, ownerSince: null, verdictChange: null });
    expect(within(row).queryByTestId(/^needs-you-item-person/)).toBeNull();
  });
});

describe('the open row', () => {
  it('states the full reason, the cited records, the detector and the sensor', async () => {
    const row = await show();
    fireEvent.click(within(row).getByRole('button', { name: /^Show the evidence/ }));
    expect(within(row).getByTestId('needs-you-item-rest')).toHaveTextContent(FULL);
    expect(within(row).getByTestId('needs-you-item-detail')).toHaveTextContent('3 questions are open.');
    const events = await within(row).findByTestId('needs-you-item-events');
    // A record of the timeline reads as a line with its type one time, and an id with no entry stays.
    expect(within(events).getByTestId('cited-line')).toHaveTextContent('TLS, 192.0.2.10 to 198.51.100.7, to 198.51.100.7');
    expect(within(events).getAllByTestId('cited-bare')).toHaveLength(1);
    const source = within(row).getByTestId('needs-you-item-source');
    expect(source).toHaveTextContent('suricata');
    expect(source).toHaveTextContent('Reported by sensor-1');
  });
});
