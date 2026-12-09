// The count of system warnings and its sentence (design refresh 2026-11-22).
// The Operator entry of the sidebar and the situation strip of the home page
// state this one count. The system state sat on five surfaces with five
// names (usability study 2026-11-22, E2).
import { describe, expect, it } from 'vitest';
import type { Health } from './api';
import { downDeps, systemStateSentence, systemWarningCount, type SystemState } from './systemState';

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
      ['es', 'The grid is slow. Counts can be late.', 'warn'],
      ['llm', 'The model gateway is not reachable.', 'danger'],
      ['so', 'The Security Onion API is overloaded. Retry later.', 'danger'],
    ]);
  });

  // NEGATIVE CONTROL. PCAP is optional, and an absent field is no failure.
  it('ignores PCAP and a field that an older server does not send', () => {
    expect(downDeps(health({ pcap: { ok: false, detail: 'off' } as never }))).toEqual([]);
    expect(downDeps({ es: UP, llm: UP } as Health)).toEqual([]);
    expect(downDeps(null)).toEqual([]);
  });
});

describe('systemWarningCount', () => {
  it('adds the dependencies that are down and the checks that fail or warn', () => {
    expect(
      systemWarningCount(state({ health: health({ llm: { ok: false, detail: 'refused' } }), preflight: checks(1, 2) })),
    ).toBe(4);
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
    ).toBe('The grid is not reachable. 1 setup check fails. 2 setup checks warn.');
  });

  it('states the good state only for the parts that the console read', () => {
    expect(systemStateSentence(state({ health: health(), preflight: checks(0, 0) }))).toBe(
      'Each dependency answers. Each setup check passes.',
    );
    expect(systemStateSentence(state({ health: health() }))).toBe('Each dependency answers.');
  });

  it('says that the read failed, or that the read is in work', () => {
    expect(systemStateSentence(state({ healthFailed: true }))).toBe('The console could not read the system state.');
    expect(systemStateSentence(state({}))).toBe('The console reads the system state.');
  });

  // Design refresh review, R45. A good first read and then failed reads: the
  // top bar reads "soc-ai API unreachable", and the strip kept "Each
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
    expect(systemStateSentence(recovered)).toBe('The model gateway is not reachable. 1 setup check warns.');
    expect(systemWarningCount(recovered)).toBe(2);
  });
});
