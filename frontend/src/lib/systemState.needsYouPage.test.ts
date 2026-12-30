// Second visual dogfood of 2026-12-27 (lane needs-you-page). One outage had
// five names for two dependencies, and Status has no row "grid" and no row
// "Security Onion API" (WK2-03, decision E-23). With one dependency degraded
// the health pill read "1 degraded" beside the Operator mark 6 (SS-15,
// decision E-19).
import { describe, expect, it } from 'vitest';
import type { Health, HealthComponent } from './api';
import { chatReadiness } from './chatReadiness';
import { depRows } from './depRows';
import { downDeps, systemStateSentence, systemWarningCount, type SystemState } from './systemState';

const UP = { ok: true, detail: 'ok' };
const bad = (kind?: string) => ({ ok: false, detail: 'x', kind }) as HealthComponent;
const health = (o: Partial<Health>): Health => ({ es: UP, llm: UP, so: UP, pcap: null, ...o }) as Health;
const headlines = (o: Partial<Health>) => downDeps(health(o)).map((d) => d.headline);
const OLD = /The grid|Security Onion API/;

describe('the names of a dependency in an outage', () => {
  it('are the names of the rows of Status', () => {
    const down = health({ es: bad(), so: bad() });
    const status = depRows({ ok: true, health: down }).map((r) => r.name);
    for (const dep of downDeps(down)) expect(status).toContain(dep.label);
  });

  it.each([undefined, 'slow', 'overloaded', 'partial'])('hold in each sentence of a fault: %s', (kind) => {
    const [es, so] = headlines({ es: bad(kind), so: bad(kind) });
    expect(es).toMatch(/^Elasticsearch /);
    expect(so).toMatch(/^Security Onion /);
    expect(`${es} ${so}`).not.toMatch(OLD);
  });

  it('hold in the sentence of a refused write', () => {
    expect(headlines({ so: bad('writes_refused') })).toEqual(['A write to Security Onion failed.']);
  });

  it('hold in the note of the chat', () => {
    expect(chatReadiness(health({ es: bad() })).note).toBe(
      'Elasticsearch does not answer. An answer can use only the records soc-ai stores.',
    );
    expect(chatReadiness(health({ es: bad('slow') })).note).toBe(
      'Elasticsearch is slow. A query in the answer can take longer.',
    );
  });
});

describe('the Operator mark while a dependency is degraded', () => {
  const state = (o: Partial<Health>): SystemState => ({
    health: health(o),
    preflight: { status: 'degraded', failing: 1, warned: 4, checked_at: '2026-12-27T00:00:00+00:00' },
    healthFailed: false,
  });

  it('counts the dependency alone, as the health pill does, and the hover names the checks', () => {
    const one = state({ es: bad('slow') });
    expect(systemWarningCount(one)).toBe(1);
    expect(systemStateSentence(one)).toBe(
      'Elasticsearch is slow. Counts can be late. Setup health lists the checks that fail or warn.',
    );
    // The pill counts the sensor PCAP too.
    expect(systemWarningCount(state({ es: bad('slow'), pcap: bad() }))).toBe(2);
    // A write that failed in the last hour degrades the audit trail.
    expect(systemWarningCount(state({ audit: bad('recovered') } as Partial<Health>))).toBe(1);
  });

  it('NEGATIVE CONTROL: counts each check when each dependency answers', () => {
    expect(systemWarningCount(state({}))).toBe(5);
    expect(systemStateSentence(state({}))).toBe('1 setup check fails. 4 setup checks warn.');
    // An audit trail that soc-ai does not know yet is no degraded dependency.
    expect(systemWarningCount(state({ audit: bad('unknown') } as Partial<Health>))).toBe(5);
  });
});
