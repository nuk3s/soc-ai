// The behavior line of the host page (design refresh 2026-11-22). The page
// had no line on usual behavior (usability study 2026-11-22, C13).
import { describe, expect, it } from 'vitest';
import { behaviorOf, departuresOf, windowEventsOf, workIsClear, type WorkHeld } from './hostSituation';

const obs = (o: Record<string, unknown>) =>
  ({
    id: 1,
    kind: 'off_hours',
    source: 'profile',
    shadow: false,
    summary: 'host-a was active in an hour it has not used in 30 days.',
    born_at: '2026-11-22T10:30:00Z',
    first_seen_at: '2026-11-22T10:30:00Z',
    lead_id: null,
    ...o,
  }) as never;

const MEASURED = [{ coverage: 'measured' }, { coverage: 'learning' }];

describe('departuresOf', () => {
  it('keeps the live observations of a profile analytic, newest first', () => {
    const rows = [
      obs({ id: 1, born_at: '2026-11-21T23:15:00Z', summary: 'older' }),
      obs({ id: 2, born_at: '2026-11-22T10:30:00Z', summary: 'newer', lead_id: 4 }),
      // A shadow observation is a trial of the analytic and no departure.
      obs({ id: 3, shadow: true }),
      // An alert verdict and a model observation are no departure.
      obs({ id: 4, source: 'alert' }),
      obs({ id: 5, source: 'model' }),
    ];
    expect(departuresOf(rows).map((d) => [d.id, d.summary, d.leadId])).toEqual([
      [2, 'newer', 4],
      [1, 'older', null],
    ]);
  });

  // HHC-43: the mark stood at the time of the sweep, hours after the events.
  it('takes the start of the events, then the time of the sweep', () => {
    const rows = [
      obs({ id: 1, event_start: '2026-11-22T03:00:00Z', event_end: '2026-11-22T06:00:00Z' }),
      // NEGATIVE CONTROL: an older server sends no window.
      obs({ id: 2 }),
      obs({ id: 3, event_start: null, event_end: null, born_at: '2026-11-22T09:00:00Z' }),
    ];
    expect(departuresOf(rows).map((d) => [d.id, d.at, d.end ?? null])).toEqual([
      [2, '2026-11-22T10:30:00Z', null],
      [3, '2026-11-22T09:00:00Z', null],
      [1, '2026-11-22T03:00:00Z', '2026-11-22T06:00:00Z'],
    ]);
  });
});

describe('behaviorOf', () => {
  it('states the count of the departures and the window', () => {
    const line = behaviorOf([obs({ id: 1 }), obs({ id: 2 })], MEASURED, 'last 7 days', true);
    expect(line.state).toBe('departed');
    expect(line.text).toBe('2 departures from the baseline in the last 7 days.');
    expect(behaviorOf([obs({})], MEASURED, 'last 24 hours', true).text).toBe(
      '1 departure from the baseline in the last 24 hours.',
    );
  });

  it('says that the machine behaves as usual only with a baseline, no departure and no work', () => {
    const line = behaviorOf([obs({ source: 'alert' })], MEASURED, 'last 24 hours', true, false, 'events', true);
    expect(line.state).toBe('usual');
    expect(line.text).toBe(
      'The machine behaves as usual. soc-ai measured no departure from the baseline in the last 24 hours.',
    );
  });

  // WK-07, decision D-25: the sentence stood above a true positive of today.
  it('states only the measured sentence when the Work box holds work, or is not known', () => {
    for (const line of [
      behaviorOf([], MEASURED, 'last 24 hours', true, false, 'events', false),
      behaviorOf([], MEASURED, 'last 24 hours', true, false, 'events'),
    ]) {
      expect(line.state).toBe('usual');
      expect(line.text).toBe('soc-ai measured no departure from the baseline in the last 24 hours.');
    }
  });

  // NEGATIVE CONTROL. No baseline is no "as usual": soc-ai cannot tell.
  it('says that soc-ai has no baseline when no dimension is measured', () => {
    for (const profile of [[], [{ coverage: 'learning' }, { coverage: 'blind' }], null, undefined]) {
      const line = behaviorOf([], profile, 'last 24 hours', true);
      expect(line.state).toBe('unknown');
      expect(line.text).toBe('soc-ai has no baseline for this machine. It cannot tell a departure from usual behavior.');
    }
  });

  // A read in work states no result: a loading block shows no count.
  it('states no result while the read is in work', () => {
    const line = behaviorOf([], MEASURED, 'last 24 hours', false);
    expect(line.state).toBe('loading');
    expect(line.text).not.toMatch(/usual|departure/);
  });

  // Review R40: a failed read is no read in work.
  it('states the failure of the read, and no result', () => {
    const line = behaviorOf([], MEASURED, 'last 24 hours', false, true);
    expect(line.state).toBe('failed');
    expect(line.text).toBe('soc-ai could not read the observations of this machine.');
    expect(line.departures).toEqual([]);
    // NEGATIVE CONTROL: data of the window wins over the error of a later poll.
    expect(behaviorOf([], MEASURED, 'last 24 hours', true, true).state).toBe('usual');
  });

  // Walk O3: dc01 read "The machine behaves as usual." while the same page
  // stated "last grid event 51d ago" and no connection record in 24 hours.
  // soc-ai measured no departure because the window held no event to measure.
  it('claims no usual behavior for a machine that sent no event in the window', () => {
    const line = behaviorOf([obs({ source: 'alert' })], MEASURED, 'last 24 hours', true, false, 'silent');
    expect(line.state).toBe('silent');
    expect(line.text).toBe(
      'The machine sent no event to the grid in the last 24 hours. soc-ai cannot compare this window with the baseline.',
    );
    expect(line.text).not.toMatch(/usual/);
  });

  // The claim waits for the read of the events. It flashed "as usual" first.
  it('states no result while the read of the events is in work', () => {
    const line = behaviorOf([], MEASURED, 'last 24 hours', true, false, 'loading');
    expect(line.state).toBe('loading');
    expect(line.text).toBe('soc-ai reads the events of this machine.');
  });

  // NEGATIVE CONTROLS: a machine with events keeps "as usual", a failed read
  // of the events keeps the result of the observations, a departure stays a
  // departure, and a machine with no baseline keeps the line on the baseline.
  it('keeps the other lines of a machine with no event', () => {
    expect(behaviorOf([], MEASURED, 'last 7 days', true, false, 'events').state).toBe('usual');
    expect(behaviorOf([], MEASURED, 'last 7 days', true, false, 'unknown').state).toBe('usual');
    expect(behaviorOf([obs({})], MEASURED, 'last 7 days', true, false, 'silent').state).toBe('departed');
    expect(behaviorOf([], [], 'last 7 days', true, false, 'silent').state).toBe('unknown');
    expect(behaviorOf([], MEASURED, 'last 7 days', false, false, 'silent').state).toBe('loading');
  });
});

describe('workIsClear (decision D-25)', () => {
  const held = (o: Partial<WorkHeld> = {}): WorkHeld => ({
    leads: 'read',
    investigations: 'read',
    openLeads: 0,
    truePositives: 0,
    campaigns: 0,
    observations: [],
    ...o,
  });

  it('is clear with no true positive, no lead and no campaign', () => {
    expect(workIsClear(held())).toBe(true);
    // An alert that needs more information is none of the three.
    expect(workIsClear(held({ observations: [obs({ source: 'alert', verdict: 'needs_more_info' })] }))).toBe(true);
  });

  it('is not clear with one of the three', () => {
    expect(workIsClear(held({ openLeads: 1 }))).toBe(false);
    expect(workIsClear(held({ truePositives: 1 }))).toBe(false);
    expect(workIsClear(held({ campaigns: 1 }))).toBe(false);
    expect(workIsClear(held({ observations: [obs({ source: 'alert', verdict: 'true_positive' })] }))).toBe(false);
  });

  // The all clear never shows before the reads answer, or after one failed.
  it('is not clear while a read is in work or after it failed', () => {
    for (const state of ['loading', 'failed'] as const) {
      expect(workIsClear(held({ leads: state }))).toBe(false);
      expect(workIsClear(held({ investigations: state }))).toBe(false);
    }
  });
});

describe('windowEventsOf', () => {
  const read = (o: Record<string, unknown> = {}) =>
    ({
      volume: [
        { ts: '2026-11-22T10:00:00Z', events: 0 },
        { ts: '2026-11-22T11:00:00Z', events: 0 },
      ],
      users: null,
      alerts: 0,
      alerts_7d: 0,
      newest_event: null,
      ...o,
    }) as never;

  it('reads a window with no connection record, no logon and no alert as silent', () => {
    expect(windowEventsOf(read(), true)).toBe('silent');
    expect(windowEventsOf(read({ users: [] }), true)).toBe('silent');
  });

  // NEGATIVE CONTROL: one event of any source is an event.
  it('reads a connection record, a logon or an alert of the window as an event', () => {
    expect(windowEventsOf(read({ volume: [{ ts: '2026-11-22T10:00:00Z', events: 1 }] }), true)).toBe('events');
    expect(windowEventsOf(read({ newest_event: '2026-11-22T10:05:00Z' }), true)).toBe('events');
    expect(windowEventsOf(read({ users: [{ user: 'ana' }] }), true)).toBe('events');
    expect(windowEventsOf(read({ alerts: 2 }), true)).toBe('events');
    // An older server sends no count of the window. The count of 7 days
    // stands in, so the row keeps its older claim.
    expect(windowEventsOf(read({ alerts: undefined, alerts_7d: 1 }), true)).toBe('events');
  });

  it('reads no window while the read is in work, and an unknown window after a failure', () => {
    expect(windowEventsOf(null, true)).toBe('loading');
    expect(windowEventsOf(null, false)).toBe('unknown');
  });
});
