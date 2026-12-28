// Review 2026-12-06, objects-f1, objects-f3 and objects-f8: an ended
// campaign keeps the grid read of an earlier set of parties. The Alerts
// table sent 903 alerts to "ip:10.99.0.50", a raw key with no link, under a
// title that named one target. The page now names such a machine, links it,
// and each machine link of the page hands the host page the way back.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { outsideFacts, outsideMachines, outsideWords } from '../../lib/campaignWords';
import { ACTOR, EVENTS, PAIR, PARTIES, TARGET, pair } from '../../test/campaign';
import { CampaignAlerts } from './CampaignAlerts';
import { PartyLink } from './shared';

const OUTSIDE = 'ip:198.51.100.50';
const RULES = PAIR.rules;
const TO_OUTSIDE = pair(ACTOR.machineKey, OUTSIDE, { rules: RULES, alerts: PAIR.alerts, otherAlerts: PAIR.otherAlerts });
const TABLE_SUM = RULES.reduce((n, r) => n + r.alerts, 0);
const PARTY_KEYS = PARTIES.map((p) => p.machineKey);

function HostProbe() {
  const location = useLocation();
  const state = location.state as { fromCampaign?: { to: string; label: string } } | null;
  return <p data-testid="host-probe">{state?.fromCampaign?.label ?? 'no way back'}</p>;
}

const table = (pairs = [TO_OUTSIDE]) =>
  render(
    <MemoryRouter initialEntries={['/campaigns/1?open=alerts']}>
      <Routes>
        <Route
          path="/campaigns/:id"
          element={<CampaignAlerts pairs={pairs} parties={PARTIES} readAt="2026-11-22T20:39:48Z" />}
        />
        <Route path="/hosts/:key" element={<HostProbe />} />
      </Routes>
    </MemoryRouter>,
  );

describe('the alerts of a machine that is no party', () => {
  // Skeptic round 4, objects-w3: the note summed every rule, 949 alerts,
  // while the Campaigns list and Needs you counted the confirmed rules, 903.
  // The note now names the two parts, and their sum is the sum of the table.
  it('finds each pair end that is no party, with the confirmed and the other alerts of the table', () => {
    const out = outsideMachines([TO_OUTSIDE], PARTY_KEYS);
    expect(out).toEqual([{ key: OUTSIDE, alerts: PAIR.alerts, other: PAIR.otherAlerts, to: true, from: false }]);
    expect(PAIR.alerts + PAIR.otherAlerts).toBe(TABLE_SUM);
    expect(outsideWords(out, '2026-11-22T20:39:48Z')).toBe(
      `${PAIR.alerts} alerts of the confirmed rules and ${PAIR.otherAlerts} alerts of other rules go to 198.51.100.50. ` +
        '198.51.100.50 is not a party of this campaign. soc-ai counted the alerts at 2026-11-22 20:39 UTC.',
    );
  });

  it('finds nothing when each end of each pair is a party', () => {
    // NEGATIVE CONTROL: the pair of the fixture joins two parties.
    expect(outsideMachines([PAIR], PARTY_KEYS)).toEqual([]);
    expect(outsideWords([], '2026-11-22T20:39:48Z')).toBe('');
  });

  it('names a source that is no party, and two machines in one sentence', () => {
    const from = pair(OUTSIDE, TARGET.machineKey, { alerts: 1, rules: [{ ...RULES[0], alerts: 1 }] });
    const other = pair(ACTOR.machineKey, 'ip:198.51.100.60', { alerts: 4, rules: [{ ...RULES[0], alerts: 4 }] });
    const words = outsideWords(outsideMachines([from, other], PARTY_KEYS));
    expect(words).toBe(
      '4 alerts of the confirmed rules go to 198.51.100.60. 1 alert of the confirmed rules comes from 198.51.100.50. ' +
        '198.51.100.60 and 198.51.100.50 are not parties of this campaign.',
    );
  });

  it('states the note under the bottom line only for a pair end that is no party', () => {
    const outside = outsideFacts({ ...EVENTS, pairs: [TO_OUTSIDE] }, PARTY_KEYS);
    expect(outside).toContain('198.51.100.50 is not a party of this campaign.');
    // NEGATIVE CONTROL: the same events with parties at each end, and events
    // of the source none, state no note.
    expect(outsideFacts(EVENTS, PARTY_KEYS)).toBe('');
    expect(outsideFacts({ ...EVENTS, source: 'none', pairs: [TO_OUTSIDE] }, PARTY_KEYS)).toBe('');
    expect(outsideFacts(null, PARTY_KEYS)).toBe('');
    // The note names the grid read once: the line "Confirmed alerts" states
    // a read that is behind, so the note then does not.
    const current = { ...EVENTS, pairs: [TO_OUTSIDE], readAt: '2026-11-22T20:39:48Z', behind: false };
    expect(outsideFacts(current, PARTY_KEYS)).toMatch(/soc-ai counted the alerts at 2026-11-22 20:39 UTC\.$/);
    expect(outsideFacts({ ...current, behind: true }, PARTY_KEYS)).not.toContain('counted the alerts');
  });

  it('links the machine that is no party and states the note above the table', () => {
    table();
    expect(screen.getByTestId('alerts-outside')).toHaveTextContent('198.51.100.50 is not a party of this campaign.');
    const cells = screen.getAllByTestId('alert-outside-machine');
    expect(cells).toHaveLength(RULES.length);
    const link = within(cells[0]).getByRole('link', { name: '198.51.100.50' });
    expect(link).toHaveAttribute('href', `/hosts/${encodeURIComponent(OUTSIDE)}`);
    // Walk 3, objects-x13: with no row between two parties, the sentence
    // above the table states the fact once, and no row repeats it.
    expect(cells[0]).not.toHaveTextContent('Not a party');
  });

  it('marks a machine that is no party in a table that also holds a row between parties', () => {
    // NEGATIVE CONTROL of the rule above: a mixed table needs the mark to
    // tell the rows apart.
    table([PAIR, TO_OUTSIDE]);
    const cells = screen.getAllByTestId('alert-outside-machine');
    expect(cells.length).toBeGreaterThan(0);
    expect(cells[0]).toHaveTextContent('Not a party');
  });

  it('states no note when each machine is a party', () => {
    // NEGATIVE CONTROL.
    table([PAIR]);
    expect(screen.queryByTestId('alerts-outside')).toBeNull();
    expect(screen.queryByTestId('alert-outside-machine')).toBeNull();
  });

  it('hands the host page the way back to the campaign from a party link', () => {
    table([PAIR]);
    const row = screen.getAllByTestId('alert-row')[0];
    fireEvent.click(within(row).getByRole('link', { name: ACTOR.name }));
    expect(screen.getByTestId('host-probe')).toHaveTextContent('Campaign 1');
  });

  it('hands no way back from a page that is no campaign page', () => {
    // NEGATIVE CONTROL: the same link on the page of an investigation.
    render(
      <MemoryRouter initialEntries={['/investigation/run-1']}>
        <Routes>
          <Route path="/investigation/:id" element={<PartyLink party={ACTOR} />} />
          <Route path="/hosts/:key" element={<HostProbe />} />
        </Routes>
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('link', { name: ACTOR.name }));
    expect(screen.getByTestId('host-probe')).toHaveTextContent('no way back');
  });
});
