// Hunt-fit batch: the template picker (a) polls itself so amber clears without
// a reload, and (b) renders THREE distinct states — normal, missing-telemetry
// (amber, a fixable gap), and not-applicable (demoted into a collapsed cluster,
// grayed, never hidden, still runnable). The demotion must never become
// blindness: a demoted chip launches exactly like any other.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';
import type { HuntTemplate } from '../lib/api';

const getHuntTemplatesMock = vi.hoisted(() => vi.fn());
const startHuntConsoleMock = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  getHuntTemplates: getHuntTemplatesMock,
  startHuntConsole: startHuntConsoleMock,
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  // The three surfaces above the list, in their quiet state.
  getAnalyticHits: vi.fn().mockResolvedValue({
    hits: [],
    counts: { all: 0, unread: 0, live: 0, shadow: 0 },
  }),
  getNeedsYou: vi
    .fn()
    .mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
}));

import { ShellProvider } from '../shell/ShellContext';
import { Hunts } from './Hunts';

// `availabilityKnown` is optional on the shared type, so a payload from a
// server predating the degraded-grid round reads as "known" — which is what it
// was. The fixtures below that care about the axis set it explicitly.
type Template = HuntTemplate;

let nextId = 1;
function tpl(over: Partial<Template>): Template {
  return {
    id: nextId++,
    name: 'A template',
    objectiveTemplate: 'Hunt for something.',
    requiredDatasets: [],
    defaultWindowMinutes: 1440,
    builtin: true,
    createdBy: 'system',
    createdAt: '2026-08-01T00:00:00+00:00',
    available: true,
    missingDatasets: [],
    applicable: true,
    missingEnvironment: [],
    ...over,
  };
}

// The starters live in the New hunt drawer now. `?new=1` opens it, so these
// tests drive the picker where an analyst meets it.
function renderHunts() {
  return render(
    <MemoryRouter initialEntries={['/hunts?new=1']}>
      <DemoProvider demo={false}>
        <ShellProvider>
          <Routes>
            <Route path="/hunts" element={<Hunts />} />
            <Route path="/hunts/:id" element={<div>HUNT DETAIL</div>} />
          </Routes>
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
}

afterEach(() => {
  // Unmount first. The unmount runs the effects React still owes, and those
  // call the mocks. A reset mock returns undefined and breaks the next tests.
  cleanup();
  getHuntTemplatesMock.mockReset();
  startHuntConsoleMock.mockReset();
});

describe('TemplatePicker auto-refresh', () => {
  it('re-fetches the template list on the 60s poll (house fake-timer pattern)', async () => {
    getHuntTemplatesMock.mockResolvedValue([tpl({ name: 'Beaconing to rare IPs' })]);
    vi.useFakeTimers();
    try {
      renderHunts();
      // flush the initial foreground load
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(getHuntTemplatesMock).toHaveBeenCalledTimes(1);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(60_000);
      });
      expect(getHuntTemplatesMock).toHaveBeenCalledTimes(2);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(60_000);
      });
      expect(getHuntTemplatesMock).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('TemplatePicker three-state catalogue', () => {
  const THREE: Template[] = [
    tpl({ name: 'Beaconing to rare IPs', objectiveTemplate: 'Hunt for beaconing.' }),
    tpl({
      name: 'DNS / C2 exfiltration',
      objectiveTemplate: 'Hunt for DNS tunneling.',
      available: false,
      missingDatasets: ['zeek.dns'],
    }),
    tpl({
      name: 'Lateral movement',
      objectiveTemplate: 'Hunt for lateral movement.',
      applicable: false,
      missingEnvironment: ['a Windows host'],
    }),
  ];

  it('renders the normal chip inline and demotes missing-telemetry and not-applicable into a collapsed cluster', async () => {
    getHuntTemplatesMock.mockResolvedValue(THREE);
    renderHunts();

    // Wait for the TEMPLATE-fed render (the fallback pills paint first, while
    // the fetch is in flight, and share names with the builtins) — the cluster
    // expander only exists once real templates are in.
    const expander = await screen.findByText(/Not applicable here · 2/);

    // normal chip: plain objective tooltip, no warning copy
    const normal = screen.getByText('Beaconing to rare IPs');
    expect(normal.closest('button')!.getAttribute('title')).toBe('Hunt for beaconing.');

    // demoted chips: NOT in the strip until the cluster is expanded. A
    // starter with missing telemetry is one of them (RH8/F16/RA8).
    expect(screen.queryByText('DNS / C2 exfiltration')).toBeNull();
    expect(screen.queryByText('Lateral movement')).toBeNull();
    fireEvent.click(expander);

    // amber chip inside the cluster: the missing-telemetry copy stays (a
    // FIXABLE gap, listed with its reason, never hidden)
    const amber = screen.getByText('DNS / C2 exfiltration').closest('button')!;
    expect(amber.getAttribute('data-availability')).toBe('missing');
    expect(amber.closest('[data-demoted]')).not.toBeNull();
    expect(amber.getAttribute('title')).toContain('missing telemetry: zeek.dns');
    expect(amber.getAttribute('title')).toContain('You can still run this hunt.');
    // Neutral, with no icon: a starter that does not apply waits on no one
    // (review 2026-12-06, hunt-x13). Amber is for a thing that waits on the
    // analyst.
    expect(amber.className).not.toMatch(/warn/);
    expect(amber.querySelector('svg')).toBeNull();

    const demoted = screen.getByText('Lateral movement');
    const title = demoted.closest('button')!.getAttribute('title')!;
    expect(title).toContain('This hunt needs a Windows host. The network shows none of it.');
    expect(title).toContain('Each dossier sweep checks this again.');
    expect(title).toContain('You can still run this hunt.');

    // collapsing hides it again
    fireEvent.click(expander);
    expect(screen.queryByText('Lateral movement')).toBeNull();
    expect(screen.queryByText('DNS / C2 exfiltration')).toBeNull();
  });

  it('a demoted chip still fills the objective and launches the hunt', async () => {
    getHuntTemplatesMock.mockResolvedValue(THREE);
    startHuntConsoleMock.mockResolvedValue({ hunt_id: 'h-99' });
    renderHunts();

    fireEvent.click(await screen.findByText(/Not applicable here · 2/));
    fireEvent.click(screen.getByText('Lateral movement'));

    const box = screen.getByPlaceholderText(/hunt for beaconing to rare external IPs/i);
    expect((box as HTMLTextAreaElement).value).toBe('Hunt for lateral movement.');

    fireEvent.click(screen.getByText('Start hunt'));
    expect(startHuntConsoleMock).toHaveBeenCalledWith(
      'Hunt for lateral movement.',
      undefined,
      THREE[2].id,
      // The range the dialog offers. Unset, the objective states its own.
      undefined,
    );
    expect(await screen.findByText('HUNT DETAIL')).toBeTruthy();
  });

  // RH8/F16/RA8: a starter whose telemetry is missing sat among the
  // highlighted starters. It belongs in the cluster, with its reason.
  it('puts a missing-telemetry starter inside the Not applicable cluster, not the highlighted strip', async () => {
    getHuntTemplatesMock.mockResolvedValue([
      tpl({ name: 'Beaconing to rare IPs' }),
      tpl({
        name: 'DCE-RPC abuse',
        objectiveTemplate: 'Hunt for DC attacks.',
        available: false,
        missingDatasets: ['zeek.dce_rpc'],
      }),
    ]);
    const { container } = renderHunts();
    const expander = await screen.findByText(/Not applicable here · 1/);

    // Collapsed: only the runnable starter is in the strip.
    const inline = [...container.querySelectorAll('[data-availability]')].map(
      (c) => c.textContent,
    );
    expect(inline).toEqual(['Beaconing to rare IPs']);
    expect(screen.queryByText('DCE-RPC abuse')).toBeNull();

    fireEvent.click(expander);
    const chip = screen.getByText('DCE-RPC abuse').closest('button')!;
    expect(chip.closest('[data-demoted]')).not.toBeNull();
    expect(chip.getAttribute('title')).toContain('missing telemetry: zeek.dce_rpc');
    // NEGATIVE CONTROL: the runnable starter is not in the cluster.
    const beacon = screen.getByText('Beaconing to rare IPs').closest('button')!;
    expect(beacon.closest('[data-demoted]')).toBeNull();
  });

  // An unknown availability is not a measurement: it must not demote.
  it('keeps an availability-unknown starter out of the cluster', async () => {
    getHuntTemplatesMock.mockResolvedValue([
      tpl({ name: 'DCE-RPC abuse', availabilityKnown: false }),
    ]);
    renderHunts();
    await screen.findByText(UNKNOWN_CAPTION);
    expect(screen.queryByText(/Not applicable here/)).toBeNull();
    const chip = screen.getByText('DCE-RPC abuse').closest('button')!;
    expect(chip.getAttribute('data-availability')).toBe('unknown');
  });

  // A requirement that names alternatives ("zeek.rdp|system.security") is
  // missing as a whole. The chip must read it back as a choice, not paste the
  // separator at the operator.
  it('reads an unmet alternative requirement back as "either … or …"', async () => {
    getHuntTemplatesMock.mockResolvedValue([
      tpl({
        name: 'Lateral movement',
        objectiveTemplate: 'Hunt for lateral movement.',
        available: false,
        missingDatasets: ['zeek.rdp|system.security'],
      }),
    ]);
    renderHunts();

    // Wait for the TEMPLATE-fed render: the legend only exists once a real,
    // flagged template is in (the fallback pills share the builtin names).
    await screen.findByText(/highlighted starters match the telemetry/);
    fireEvent.click(screen.getByText(/Not applicable here · 1/));

    const chip = screen.getByText('Lateral movement').closest('button')!;
    expect(chip.getAttribute('data-availability')).toBe('missing');
    expect(chip.getAttribute('title')).toContain(
      'missing telemetry: zeek.rdp or system.security',
    );
  });

  // Present only as imported history: the chip stays available (hunting
  // history is legitimate) and says so, because "available" alone reads as
  // "this grid is seeing it".
  it('says when a template is available only through imported history', async () => {
    getHuntTemplatesMock.mockResolvedValue([
      tpl({
        name: 'DNS / C2 exfiltration',
        objectiveTemplate: 'Hunt for DNS tunneling.',
        backfillOnlyDatasets: ['zeek.dns'],
      }),
      // A flagged sibling so the legend renders, which is what marks the
      // template-fed pass (the fallback pills share the builtin names).
      tpl({ name: 'Lateral movement', available: false, missingDatasets: ['zeek.rdp'] }),
    ]);
    renderHunts();
    await screen.findByText(/highlighted starters match the telemetry/);

    const chip = screen.getByText('DNS / C2 exfiltration').closest('button')!;
    expect(chip.getAttribute('data-availability')).toBe('available');
    expect(chip.getAttribute('data-backfill')).toBe('true');
    expect(chip.getAttribute('title')).toContain('Backfill only: zeek.dns');
    // NEGATIVE CONTROL: a live plane carries no such note.
    fireEvent.click(screen.getByText(/Not applicable here · 1/));
    const other = screen.getByText('Lateral movement').closest('button')!;
    expect(other.getAttribute('data-backfill')).toBeNull();
  });
});

// A starter can name analytics to run before the hunt itself
// (t.analytics). The chip must hand the starter's id to `startHuntConsole`
// so the server renders those analytics into the objective, and the
// tooltip must tell the analyst what "Start hunt" is about to run first.
describe('TemplatePicker starter analytics', () => {
  it('passes the template id as the third argument to startHuntConsole', async () => {
    const withAnalytics = tpl({
      name: 'Credential abuse',
      objectiveTemplate: 'Hunt for credential abuse.',
      analytics: ['lockout_burst', 'rare_admin_logon'],
    });
    getHuntTemplatesMock.mockResolvedValue([withAnalytics]);
    startHuntConsoleMock.mockResolvedValue({ hunt_id: 'h-100' });
    renderHunts();

    fireEvent.click(await screen.findByText('Credential abuse'));
    fireEvent.click(screen.getByText('Start hunt'));

    expect(startHuntConsoleMock).toHaveBeenCalledWith(
      'Hunt for credential abuse.',
      undefined,
      withAnalytics.id,
      // The range the dialog offers. Unset, the objective states its own.
      undefined,
    );
    expect(await screen.findByText('HUNT DETAIL')).toBeTruthy();
  });

  it('names the analytics in the chip tooltip', async () => {
    getHuntTemplatesMock.mockResolvedValue([
      tpl({
        name: 'Credential abuse',
        objectiveTemplate: 'Hunt for credential abuse.',
        analytics: ['lockout_burst', 'rare_admin_logon'],
      }),
    ]);
    renderHunts();

    const chip = await screen.findByText('Credential abuse');
    const title = chip.closest('button')!.getAttribute('title')!;
    expect(title).toContain('Hunt for credential abuse.');
    expect(title).toContain('Runs first: lockout_burst, rare_admin_logon.');
  });
});

describe('TemplatePicker fallback presets (template service unreachable)', () => {
  it('shows one muted availability-unknown note beside the static pills', async () => {
    getHuntTemplatesMock.mockRejectedValue(new Error('api down'));
    renderHunts();

    // the seven static pills still render (the picker never vanishes) …
    expect(await screen.findAllByText('Beaconing to rare IPs')).toBeTruthy();
    // … under a single un-annotated note, not per-pill flags.
    //
    // findBy, not getBy: the pills are the STATIC fallback and paint on first
    // render, while the note waits on the rejected fetch settling. The await
    // above can therefore resolve a tick before the note exists, and a
    // synchronous getBy then loses the race — which is what it did on CI when
    // two pipelines shared the one runner, failing with "Unable to find an
    // element with the text: /availability unknown…/" while passing on every
    // idle box and on five local reruns.
    expect(
      await screen.findByText(/The availability is unknown\. The list of starters could not be read/i),
    ).toBeTruthy();
  });

  it('does not show the note when templates load', async () => {
    getHuntTemplatesMock.mockResolvedValue([tpl({ name: 'Beaconing to rare IPs' })]);
    renderHunts();

    await screen.findByText('Beaconing to rare IPs');
    expect(
      screen.queryByText(/The availability is unknown\. The list of starters could not be read/i),
    ).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// D14 (degraded-grid dogfood) — the FOURTH state, and the one that was silently
// collapsed into the first. On a half-read grid GET /hunt-templates answers 200
// with the availability axis unevaluated ("hunt-template availability: inventory
// discovery failed"), so every template comes back available=true — fail-open,
// which is right, and indistinguishable from a measured yes, which is not. The
// picker drew six confident accent chips and dropped the legend, and a hunt got
// launched against telemetry the grid could not read.
//
// The fallback caption above is not this case: there the FETCH failed. Here the
// list is real and only the annotation is missing.
// ---------------------------------------------------------------------------

const UNKNOWN_CAPTION = /The availability is unknown\. The grid inventory could not be read/i;

describe('TemplatePicker availability unknown (inventory unreadable)', () => {
  const UNCHECKED: Template[] = [
    tpl({ name: 'Beaconing to rare IPs', availabilityKnown: false }),
    tpl({ name: 'DNS / C2 exfiltration', availabilityKnown: false }),
  ];

  it('says the axis was never evaluated instead of dropping the annotation', async () => {
    getHuntTemplatesMock.mockResolvedValue(UNCHECKED);
    renderHunts();

    // findBy, not getBy: the static fallback pills paint on first render and
    // share names with the builtins, so the caption has to be what we wait on.
    expect(await screen.findByText(UNKNOWN_CAPTION)).toBeTruthy();
  });

  it('lets no chip claim the grid is seeing its telemetry', async () => {
    getHuntTemplatesMock.mockResolvedValue(UNCHECKED);
    const { container } = renderHunts();
    await screen.findByText(UNKNOWN_CAPTION);

    const chips = container.querySelectorAll('[data-availability]');
    expect(chips.length).toBe(UNCHECKED.length); // the selector matches something
    for (const chip of chips) {
      expect(chip.getAttribute('data-availability')).toBe('unknown');
      expect(chip.getAttribute('title')).toContain('The availability is unknown');
    }
  });

  it('drops the legend whose claim the unread inventory cannot support', async () => {
    getHuntTemplatesMock.mockResolvedValue(UNCHECKED);
    renderHunts();
    await screen.findByText(UNKNOWN_CAPTION);

    expect(screen.queryByText(/highlighted starters match the telemetry/i)).toBeNull();
  });

  it('keeps the amber flag and the legend on a HEALTHY grid', async () => {
    // The over-correction guard. "Unknown" and "unavailable" are different
    // states: a template the server CHECKED and found unbacked must keep its
    // warning glyph and the legend that contrasts it, or this fix trades a
    // false all-clear for a permanent shrug.
    getHuntTemplatesMock.mockResolvedValue([
      tpl({ name: 'Beaconing to rare IPs' }),
      tpl({ name: 'DNS / C2 exfiltration', available: false, missingDatasets: ['zeek.dns'] }),
    ]);
    const { container } = renderHunts();

    expect(await screen.findByText(/highlighted starters match the telemetry/i)).toBeTruthy();
    expect(screen.queryByText(UNKNOWN_CAPTION)).toBeNull();
    fireEvent.click(screen.getByText(/Not applicable here · 1/));

    const states = [...container.querySelectorAll('[data-availability]')].map((c) =>
      c.getAttribute('data-availability'),
    );
    expect(states).toEqual(['available', 'missing']);
  });

});
