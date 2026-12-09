// Walk 4, objects-y9: one instant broke across two lines: "from 2026-09-02"
// then "13:19 UTC" on the quiet line of a host page, "last report
// 2026-10-02" then "12:05 UTC" in the host header, and "00:39:44" then "UTC"
// on the stage ladder. Each element that shows one instant keeps one line.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const src = (p: string) => readFileSync(resolve(__dirname, p), 'utf8');

describe('one instant on one line', () => {
  it.each([
    ['HostHero.tsx', 'data-testid="hero-last-report"'],
    ['HostQuietWindow.tsx', 'data-testid="host-quiet-last-time"'],
    ['campaign/StageLadder.tsx', '<UtcTime iso={step.firstAt} />'],
  ])('%s keeps %s on one line', (file, anchor) => {
    const text = src(file);
    // The ladder time is the div around the time of the first proof.
    const at = anchor.startsWith('<UtcTime') ? text.lastIndexOf('<div', text.indexOf(anchor)) : text.indexOf(anchor);
    expect(at).toBeGreaterThan(-1);
    const tag = text.slice(at, text.indexOf('>', at));
    expect(tag).toContain('whitespace-nowrap');
  });

  it('NEGATIVE CONTROL: the scan finds no nowrap on an element without it', () => {
    const text = src('HostHero.tsx');
    const at = text.indexOf('data-testid="hero-primary"');
    expect(text.slice(at, text.indexOf('>', at))).not.toContain('whitespace-nowrap');
  });
});
