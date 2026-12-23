// The Dashboard's Untriaged tile lands here. It counts alert GROUPS over the
// operator's chosen range with acked groups included; Alerts defaults to
// range=24h with hide_acked ON. Unless the link's params actually seed the
// screen's state, a 7d dashboard — or a fully-acked untriaged group — arrives
// at a list that structurally cannot contain the row it just counted (prod
// 2026-08-07: 46 groups vs 37, 13,053 events vs 9,930 across that default).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';

const GROUP = vi.hoisted(() => ({
  id: 'g1',
  name: 'ET SCAN Test Detection',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'untriaged',
  conf: null,
  latest: '2m ago',
  inherited: false,
  events: [],
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [GROUP], truncated: false, other_docs: 0 }),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));

import { Alerts } from './Alerts';
import { alertsHref } from '../components/HostKpis';
import { getAlerts } from '../lib/api';

const mount = (url: string) =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );

/** Last query the screen actually sent to GET /alerts. */
const lastQuery = () => {
  const calls = vi.mocked(getAlerts).mock.calls;
  return calls[calls.length - 1][0];
};

describe('Alerts deep-link seeding', () => {
  beforeEach(() => {
    vi.mocked(getAlerts).mockClear();
  });

  it('still seeds the Severity filter from ?sev=', async () => {
    mount('/alerts?sev=critical,high,bogus');
    expect(await screen.findByText('Severity · 2')).toBeTruthy();
  });

  it('seeds the Verdict filter from ?verdict=', async () => {
    mount('/alerts?verdict=untriaged');
    // The MultiSelect trigger shows its active count.
    const trigger = await screen.findByText('Verdict · 1');
    fireEvent.click(trigger);
    const box = screen.getByLabelText('Untriaged') as HTMLInputElement;
    expect(box.checked).toBe(true);
  });

  it('accepts several verdicts and drops unknown ones', async () => {
    mount('/alerts?verdict=untriaged,inconclusive,bogus');
    expect(await screen.findByText('Verdict · 2')).toBeTruthy();
  });

  it('leaves the Verdict filter open when the param is absent', async () => {
    mount('/alerts');
    // The filter trigger, and no count beside its label. The sort menu also
    // holds the word "Verdict", as an option.
    expect(await screen.findByRole('button', { name: 'Verdict' })).toBeTruthy();
  });

  it('seeds the time range from ?range= so the Dashboard window survives', async () => {
    mount('/alerts?range=7d');
    await screen.findByText(GROUP.name);
    expect(lastQuery()).toMatchObject({ range: '7d' });
  });

  it('ignores an unknown ?range= rather than querying a bogus window', async () => {
    mount('/alerts?range=nonsense');
    await screen.findByText(GROUP.name);
    expect(lastQuery()).toMatchObject({ range: '24h' });
  });

  it('carries a custom range through with its from/to', async () => {
    mount('/alerts?range=custom&from=2026-08-01T00:00&to=2026-08-02T00:00');
    await screen.findByText(GROUP.name);
    // As ISO UTC: the link holds a wall time in the browser zone, and the
    // server reads a bound without an offset in the zone of Security Onion.
    expect(lastQuery()).toMatchObject({
      range: 'custom',
      from: new Date('2026-08-01T00:00').toISOString(),
      to: new Date('2026-08-02T00:00').toISOString(),
    });
  });

  it('turns off "Hide acknowledged" on ?hide_acked=false', async () => {
    mount('/alerts?hide_acked=false');
    await screen.findByText(GROUP.name);
    expect(lastQuery()!.hideAcked).toBeFalsy();
  });

  it('keeps "Hide acknowledged" on by default', async () => {
    mount('/alerts');
    await screen.findByText(GROUP.name);
    expect(lastQuery()).toMatchObject({ hideAcked: true });
  });

  it('lands the whole Dashboard untriaged link on a list that can hold the group', async () => {
    mount('/alerts?verdict=untriaged&range=7d&hide_acked=false');
    const row = await screen.findByText(GROUP.name);
    expect(row).toBeTruthy();
    expect(lastQuery()).toMatchObject({ range: '7d' });
    expect(lastQuery()!.hideAcked).toBeFalsy();
    fireEvent.click(screen.getByText('Verdict · 1'));
    expect((screen.getByLabelText('Untriaged') as HTMLInputElement).checked).toBe(true);
  });

  it('lands the host page\'s Alerts KPI on a list scoped to the host it counted', async () => {
    // The host page's Alerts tile is a fixed 7-day raw grid count with no ack
    // join, scoped to one host. All three params have to be honoured, or a
    // host whose only detections are older than a day, or acked — or a QUIET
    // host on a noisy network — lands on a list that cannot hold (or drowns)
    // the rows just counted.
    mount(alertsHref('192.0.2.10'));
    await screen.findByText(GROUP.name);
    expect(lastQuery()).toMatchObject({
      range: '7d',
      q: '(source.ip:192.0.2.10 OR destination.ip:192.0.2.10)',
    });
    expect(lastQuery()!.hideAcked).toBeFalsy();
  });

  it('shows the deep-linked OQL filter as a chip, so the narrowing is visible', async () => {
    // A list silently narrowed by an invisible filter reads as the whole
    // network having only these detections.
    mount(alertsHref('192.0.2.10'));
    const chip = await screen.findByTestId('alerts-q-chip');
    expect(chip.textContent).toContain('(source.ip:192.0.2.10 OR destination.ip:192.0.2.10)');
  });

  it('clears the filter from its chip and re-fetches the whole feed', async () => {
    mount(alertsHref('192.0.2.10'));
    const chip = await screen.findByTestId('alerts-q-chip');
    fireEvent.click(within(chip).getByRole('button', { name: /clear the alert filter/i }));
    await screen.findByText(GROUP.name);
    expect(screen.queryByTestId('alerts-q-chip')).toBeNull();
    expect(lastQuery()!.q).toBeUndefined();
  });

  it('ignores a blank ?q= rather than sending whitespace to the parser', async () => {
    mount('/alerts?q=%20%20');
    await screen.findByText(GROUP.name);
    expect(lastQuery()!.q).toBeUndefined();
    expect(screen.queryByTestId('alerts-q-chip')).toBeNull();
  });
});

describe('Alerts verdict filter actually filters', () => {
  it('hides a group whose verdict is not selected', async () => {
    mount('/alerts?verdict=true_positive');
    // Every count on this screen describes the rows the analyst can see, so
    // there is no number left that proves the fetch landed while the list is
    // empty. The chips carry no badge at all until it does, so wait on that.
    await waitFor(() =>
      expect(
        screen
          .getAllByRole('button')
          .some((b) => b.hasAttribute('aria-pressed') && /All\d/.test(b.textContent ?? '')),
      ).toBe(true),
    );
    expect(screen.queryByText(GROUP.name)).toBeNull();
    expect(screen.getByText(/untriaged ·/).textContent).toBe(
      '0 untriaged · 0 detections · 0 events in window · acknowledged and escalated alerts hidden',
    );
  });
});

// The view chip is the one URL-seeded facet that had no allow-list. A ?view=
// the chips cannot show ('myqueue' from the palette, a stale bookmark) fell
// through matchView's default to "every row" with no chip highlighted: the
// analyst who asked for their own queue got the whole network's detections and
// no sign on screen that the ask had been dropped.
describe('Alerts ?view= seeding', () => {
  const OWNED = { ...GROUP, id: 'g2', name: 'ET POLICY Owned Detection', owner: 'me' };

  /** The "All" preset chip: the only aria-pressed button whose label starts with All. */
  const allChip = () =>
    screen
      .getAllByRole('button')
      .find((b) => b.hasAttribute('aria-pressed') && /^All/.test((b.textContent ?? '').trim()));

  it('falls back to All, and highlights it, for a ?view= the chips cannot show', async () => {
    mount('/alerts?view=myqueue');
    await screen.findByText(GROUP.name);
    expect(allChip()?.getAttribute('aria-pressed')).toBe('true');
  });

  it('applies the Mine preset from ?view=mine', async () => {
    vi.mocked(getAlerts).mockResolvedValueOnce({
      groups: [GROUP, OWNED],
      truncated: false,
      other_docs: 0,
    } as never);
    mount('/alerts?view=mine');
    await screen.findByText(OWNED.name);
    expect(screen.queryByText(GROUP.name)).toBeNull();
  });
});
