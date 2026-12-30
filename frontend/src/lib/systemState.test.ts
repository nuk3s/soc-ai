// The count of system warnings and its sentence (design refresh 2026-11-22).
// The Operator entry of the sidebar and the situation strip of the home page
// state this one count. The system state sat on five surfaces with five
// names (usability study 2026-11-22, E2).
import { describe, expect, it } from 'vitest';
import type { Health } from './api';
import { downDeps, systemStateSentence, systemWarningCount, type SystemState } from './systemState';
import { AUDIT_FAILING, AUDIT_LOSES, AUDIT_RECOVERED, AUDIT_STOPS } from './writeWords';

const UP = { ok: true, detail: 'ok' };
const health = (o: Partial<Health> = {}): Health => ({ es: UP, llm: UP, so: UP, pcap: null, ...o }) as Health;
const state = (o: Partial<SystemState>): SystemState => ({ health: null, preflight: null, healthFailed: false, ...o });
const checks = (failing: number, warned: number) => ({
  status: failing ? ('degraded' as const) : ('green' as const),
  failing,
  warned,
  checked_at: '2026-11-22T00:00:00+00:00',
});

describe('downDeps', () => {
  it('names each dependency that does not answer, in the words of the operator', () => {
    const deps = downDeps(
      health({
        es: { ok: false, detail: 'answered in 4.3 s', kind: 'slow' } as never,
        llm: { ok: false, detail: 'refused' },
        so: { ok: false, detail: '429', kind: 'overloaded' } as never,
      }),
    );
    expect(deps.map((d) => [d.key, d.headline, d.tone])).toEqual([
      ['es', 'Elasticsearch is slow. Counts can be late.', 'warn'],
      ['llm', 'The model gateway is not reachable.', 'danger'],
      // Overloaded is degraded on the health pill: amber (walk 2026-12-12).
      ['so', 'Security Onion is overloaded. Retry later.', 'warn'],
    ]);
  });

  // Production 2026-12-12: the grid refused every audit write for five days,
  // and the system state named no failure.
  it('names failing audit writes as a failure, and the fallback as a warning', () => {
    const failing = downDeps(health({ audit: { ok: false, detail: '412 failed', kind: 'failing' } as never }));
    expect(failing.map((d) => [d.key, d.headline, d.tone])).toEqual([
      // One fact, one sentence: the bell states the same second sentence
      // (walk 2026-12-12).
      [
        'audit',
        'soc-ai cannot write the audit trail. Each acknowledge, escalation and comment stops until an audit write succeeds.',
        'danger',
      ],
    ]);
    const fallback = downDeps(health({ audit: { ok: false, detail: 'older index', kind: 'fallback' } as never }));
    expect(fallback.map((d) => [d.key, d.tone])).toEqual([['audit', 'warn']]);
    // The words of the health leg and the doctor (merge 2026-12-12). The strip
    // said "The audit records go to an older index."
    expect(fallback[0].headline).toBe(
      'soc-ai writes the audit records to an older index. The grid has no free shard to create the audit index.',
    );
    expect(downDeps(health({ audit: { ok: true, detail: 'ok' } }))).toEqual([]);
  });

  // Review 2026-12-12, round 3, state G: the strip said only "6 setup checks
  // warn." while Security Onion refused each acknowledge.
  // The server states each type of write in the detail (F13), so the
  // headline names no single type.
  it('names a failed write to Security Onion, in amber', () => {
    const deps = downDeps(health({ so: { ok: false, detail: 'x', kind: 'writes_refused' } as never }));
    expect(deps.map((d) => [d.key, d.headline, d.tone])).toEqual([
      ['so', 'A write to Security Onion failed.', 'warn'],
    ]);
  });

  // Panel of 1.6.2, F10: an acknowledge and an escalate that landed and lost
  // their answer read "A write to Security Onion failed."
  it('names a write that Security Onion did not confirm, in amber', () => {
    const deps = downDeps(health({ so: { ok: false, detail: 'x', kind: 'writes_unconfirmed' } as never }));
    expect(deps.map((d) => [d.key, d.headline, d.tone])).toEqual([
      ['so', 'Security Onion did not confirm a write.', 'warn'],
    ]);
  });

  // The pause of automatic acknowledge does not hold whether Security Onion
  // refused the write or did not answer it, so the headline claims neither.
  it('names a pause of automatic acknowledge, in amber', () => {
    const deps = downDeps(health({ so: { ok: false, detail: 'x', kind: 'writes_paused' } as never }));
    expect(deps.map((d) => [d.key, d.headline, d.tone])).toEqual([
      ['so', 'Automatic acknowledge is paused.', 'warn'],
    ]);
  });

  // Review 2026-12-12, round 3, state F: an audit trail that soc-ai does not
  // know yet is no failure and no warning. The setup check states the unread
  // fact, and the count holds it once.
  it('counts no unknown audit trail as a down dependency', () => {
    expect(downDeps(health({ audit: { ok: false, detail: 'x', kind: 'unknown' } as never }))).toEqual([]);
  });

  // Review 2026-12-12, round 3: the Dependencies row said "The audit writes
  // succeed again." and the strip said "An audit write failed in the last
  // hour." for one recovered state.
  it('states the recovered state in the sentence of the Dependencies row', () => {
    const recovered = downDeps(health({ audit: { ok: false, detail: 'x', kind: 'recovered' } as never }));
    expect(recovered[0].headline).toBe(AUDIT_RECOVERED);
  });

  // Review 2026-12-12, round 3: with audit_fail_closed off no write stops, and
  // the bell says that soc-ai keeps the audit records. The strip said that
  // each write stops.
  it('states the effect of the bell under fail-open', () => {
    const open = downDeps(
      health({ audit: { ok: false, detail: 'x', kind: 'failing', fail_closed: false } as never }),
    );
    expect(open[0].headline).toBe(`${AUDIT_FAILING} ${AUDIT_LOSES}`);
    const closed = downDeps(
      health({ audit: { ok: false, detail: 'x', kind: 'failing', fail_closed: true } as never }),
    );
    expect(closed[0].headline).toBe(`${AUDIT_FAILING} ${AUDIT_STOPS}`);
  });

  // NEGATIVE CONTROL. PCAP is optional, and an absent field is no failure.
  it('ignores PCAP and a field that an older server does not send', () => {
    expect(downDeps(health({ pcap: { ok: false, detail: 'off' } as never }))).toEqual([]);
    expect(downDeps({ es: UP, llm: UP } as Health)).toEqual([]);
    expect(downDeps(null)).toEqual([]);
  });
});

describe('systemWarningCount', () => {
  // Decision D-33 of the dogfood of 2026-12-25 (SS-15): one outage made the
  // pill say "3 down" and the mark 6, and then 12. Most of the checks failed
  // for the same cause.
  it('counts only the dependencies while one is down', () => {
    const down = { ok: false, detail: 'refused' };
    expect(systemWarningCount(state({ health: health({ llm: down }), preflight: checks(3, 6) }))).toBe(1);
    // A degraded dependency beside it is on the pill too, so it counts.
    const both = health({ llm: down, es: { ok: false, detail: 'late', kind: 'slow' } });
    expect(systemWarningCount(state({ health: both, preflight: checks(3, 6) }))).toBe(2);
    // The audit trail is a dependency too.
    const audit = health({ audit: { ok: false, detail: 'x', kind: 'failing' } } as Partial<Health>);
    expect(systemWarningCount(state({ health: audit, preflight: checks(1, 0) }))).toBe(1);
  });

  // The pill counts the sensor PCAP, so the mark counts it during an outage.
  it('counts the sensor PCAP while a dependency is down, as the pill does', () => {
    const down = { ok: false, detail: 'refused' };
    const both = state({ health: health({ es: down, pcap: down }), preflight: checks(3, 6) });
    expect(systemWarningCount(both)).toBe(2);
    expect(systemStateSentence(both)).toBe(
      'Elasticsearch is not reachable. The sensor PCAP is not reachable. Setup health lists the checks that fail or warn.',
    );
    // NEGATIVE CONTROL: PCAP is optional, so alone it adds nothing to the count.
    const alone = state({ health: health({ pcap: down }), preflight: checks(1, 0) });
    expect(systemWarningCount(alone)).toBe(1);
    expect(systemStateSentence(alone)).toBe('1 setup check fails.');
    // NEGATIVE CONTROL: PCAP that is up adds nothing.
    expect(systemWarningCount(state({ health: health({ es: down, pcap: UP }) }))).toBe(1);
  });

  // NEGATIVE CONTROL: with no dependency down or degraded, each check counts. A
  // degraded one leaves the checks out since decision E-19 of 2026-12-27.
  it('counts the checks that fail or warn while each dependency answers', () => {
    const slow = health({ es: { ok: false, detail: 'late', kind: 'slow' } });
    expect(systemWarningCount(state({ health: slow, preflight: checks(1, 2) }))).toBe(1);
    expect(systemWarningCount(state({ health: health(), preflight: checks(1, 2) }))).toBe(3);
  });

  it('is zero when each dependency answers and each check passes', () => {
    expect(systemWarningCount(state({ health: health(), preflight: checks(0, 0) }))).toBe(0);
  });

  // A count that the console did not read is no zero.
  it('is null before any read landed', () => {
    expect(systemWarningCount(state({}))).toBeNull();
    expect(systemWarningCount(state({ healthFailed: true }))).toBeNull();
  });
});

describe('systemStateSentence', () => {
  it('states each failure and each count of checks', () => {
    expect(
      systemStateSentence(state({ health: health({ es: { ok: false, detail: 'refused' } }), preflight: checks(1, 2) })),
    ).toBe('Elasticsearch is not reachable. Setup health lists the checks that fail or warn.');
    // With no check to list, the sentence states the outage alone.
    const down = health({ es: { ok: false, detail: 'refused' } });
    expect(systemStateSentence(state({ health: down, preflight: checks(0, 0) }))).toBe('Elasticsearch is not reachable.');
    expect(systemStateSentence(state({ health: down }))).toBe('Elasticsearch is not reachable.');
    const slow = health({ es: { ok: false, detail: 'late', kind: 'slow' } });
    expect(systemStateSentence(state({ health: slow, preflight: checks(1, 2) }))).toBe(
      'Elasticsearch is slow. Counts can be late. Setup health lists the checks that fail or warn.',
    );
  });

  it('states the good state only for the parts that the console read', () => {
    expect(systemStateSentence(state({ health: health(), preflight: checks(0, 0) }))).toBe(
      'Each dependency answers. Each setup check passes.',
    );
    expect(systemStateSentence(state({ health: health() }))).toBe('Each dependency answers.');
  });

  // An analyst has no setup checks, and the check "audit writes" holds the
  // unread fact of the audit trail. The hover read "Each dependency answers."
  it('states an unknown audit trail when no setup check holds it', () => {
    const unread = health({ audit: { ok: false, detail: 'not read', kind: 'unknown' } } as Partial<Health>);
    expect(systemStateSentence(state({ health: unread }))).toBe('soc-ai does not know the state of the audit trail yet.');
    // NEGATIVE CONTROLS: the setup checks hold the fact, and a trail that answers is good.
    expect(systemStateSentence(state({ health: unread, preflight: checks(0, 1) }))).toBe('1 setup check warns.');
    expect(systemStateSentence(state({ health: health({ audit: UP } as Partial<Health>) }))).toBe('Each dependency answers.');
  });

  it('says that the read failed, or that the read is in work', () => {
    expect(systemStateSentence(state({ healthFailed: true }))).toBe('The console could not read the system state.');
    expect(systemStateSentence(state({}))).toBe('The console reads the system state.');
  });

  // Design refresh review, R45. A good first read and then failed reads: the
  // top bar reads "soc-ai does not answer", and the strip kept "Each
  // dependency answers." with the green mark from the old answer.
  it('states no good state from an older answer after the newest read of the health route failed', () => {
    const failedAfterGood = state({ health: health(), preflight: checks(0, 0), healthFailed: true });
    expect(systemStateSentence(failedAfterGood)).toBe('The console could not read the system state.');
    expect(systemWarningCount(failedAfterGood)).toBeNull();
    // The first read failed, and the preflight read answered.
    const failedFirst = state({ preflight: checks(0, 0), healthFailed: true });
    expect(systemStateSentence(failedFirst)).toBe('The console could not read the system state.');
    expect(systemWarningCount(failedFirst)).toBeNull();
  });

  it('states no dependency fact before the health route answered', () => {
    expect(systemStateSentence(state({ preflight: checks(0, 0) }))).toBe('Each setup check passes.');
    expect(systemStateSentence(state({ preflight: checks(0, 1) }))).toBe('1 setup check warns.');
  });

  // NEGATIVE CONTROL. A read that answers again clears the failure, and a
  // dependency that is down still counts.
  it('states the read of the system state again after the health route answers', () => {
    const recovered = state({ health: health({ llm: { ok: false, detail: 'refused' } }), preflight: checks(0, 1) });
    expect(systemStateSentence(recovered)).toBe(
      'The model gateway is not reachable. Setup health lists the checks that fail or warn.',
    );
    expect(systemWarningCount(recovered)).toBe(1);
  });
});
