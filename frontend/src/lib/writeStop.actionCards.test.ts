// The fault that stops each write to Security Onion (decision E-05).
import { describe, expect, it } from 'vitest';
import type { Health, HealthComponent } from './api';
import type { SystemState } from './systemState';
import { WRITE_STOPPED, writeStop } from './writeStop';

const OK: HealthComponent = { ok: true, detail: 'connected' };
const DOWN: HealthComponent = { ok: false, detail: 'connection refused', kind: 'unreachable' };
const state = (health: Partial<Health>, over: Partial<SystemState> = {}): SystemState => ({
  health: { es: OK, llm: OK, so: OK, pcap: OK, audit: OK, ...health } as Health,
  preflight: null,
  healthFailed: false,
  ...over,
});

describe('writeStop', () => {
  it.each([
    ['Elasticsearch', { es: DOWN }],
    ['the Security Onion API', { so: DOWN }],
    ['the audit trail that stops each write', { audit: { ...DOWN, kind: 'failing', fail_closed: true } }],
    ['the audit trail of an older server', { audit: { ...DOWN, kind: 'failing' } }],
  ])('stops the write while %s is down', (_name, health) => {
    expect(writeStop(state(health))).toBe(WRITE_STOPPED);
  });

  it.each([
    ['each dependency answers', {}],
    ['the model gateway is down', { llm: DOWN }],
    ['the audit trail loses its records and stops no write', { audit: { ...DOWN, kind: 'failing', fail_closed: false } }],
    ['Elasticsearch is slow', { es: { ...DOWN, kind: 'slow' } }],
    ['Security Onion did not confirm a write', { so: { ...DOWN, kind: 'writes_unconfirmed' } }],
    ['the audit records go to an older index', { audit: { ...DOWN, kind: 'fallback' } }],
  ])('NEGATIVE CONTROL: stops nothing while %s', (_name, health) => {
    expect(writeStop(state(health))).toBeNull();
  });

  it('NEGATIVE CONTROL: stops nothing before the first read and after a failed one', () => {
    expect(writeStop({ health: null, preflight: null, healthFailed: false })).toBeNull();
    expect(writeStop(state({ es: DOWN }, { healthFailed: true }))).toBeNull();
  });
});
