// False positive and untriaged are both grey, and the two greys differ by
// 1.2 to 1 (review 2, G4). The volume bars stacked the verdicts by colour
// alone, and the hover named the total only. Untriaged is now a hatch, each
// part names its verdict and count, and the legend rows show the same fill.
import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AlertGroup } from '../lib/types';
import { AlertOutcomes, OUTCOMES_OPEN_KEY, verdictFill } from './AlertOutcomes';

const FROM = Date.parse('2026-11-21T12:00:00Z');
const TO = Date.parse('2026-11-22T12:00:00Z');

const group = (o: Partial<AlertGroup>): AlertGroup =>
  ({
    id: 'g',
    name: 'ET EXAMPLE',
    kind: 'suricata',
    sev: 'high',
    count: 10,
    verdict: 'true_positive',
    conf: 0.9,
    latest: '1h',
    latestTs: '2026-11-22T11:00:00Z',
    inherited: false,
    events: [],
    ...o,
  }) as AlertGroup;

const GROUPS = [
  group({ id: 'b', verdict: 'false_positive', sev: 'low', count: 7, latestTs: '2026-11-22T11:05:00Z' }),
  group({ id: 'c', verdict: 'untriaged', conf: null, sev: 'unknown', count: 3, latestTs: '2026-11-22T11:10:00Z' }),
  group({ id: 'd', verdict: 'untriaged', conf: null, sev: 'unknown', count: 3, latestTs: '2026-11-22T11:12:00Z' }),
];

function mount() {
  render(
    <AlertOutcomes
      groups={GROUPS}
      truncated={false}
      from={FROM}
      to={TO}
      windowLabel="last 24 hours"
      onVerdict={() => {}}
      onSeverity={() => {}}
    />,
  );
}

describe('the false positive and untriaged greys on the Alerts charts', () => {
  // The panel starts folded (panel of 1.6.2, O1), so the open charts of these
  // cases need the kept open state.
  beforeEach(() => localStorage.setItem(OUTCOMES_OPEN_KEY, 'true'));
  afterEach(() => localStorage.removeItem(OUTCOMES_OPEN_KEY));

  it('draws untriaged as a hatch and a false positive as a solid fill', () => {
    expect(verdictFill('untriaged')).toContain('repeating-linear-gradient');
    expect(verdictFill('false_positive')).not.toContain('gradient');
  });

  it('names the verdict and the count of each part of a volume bar', () => {
    mount();
    const parts = screen.getAllByTestId('alert-volume-part');
    const fp = parts.find((p) => p.dataset.verdict === 'false_positive')!;
    const un = parts.find((p) => p.dataset.verdict === 'untriaged')!;
    expect(fp.getAttribute('title')).toBe('False positive: 1 alert group');
    expect(un.getAttribute('title')).toBe('Untriaged: 2 alert groups');
    expect(un.style.background).toContain('repeating-linear-gradient');
    expect(fp.style.background).not.toContain('gradient');
  });

  it('shows in the legend the fill of each verdict on the charts', () => {
    mount();
    for (const v of ['false_positive', 'untriaged'] as const) {
      const swatch = screen.getByTestId(`outcome-swatch-${v}`);
      const share = screen.getAllByTestId('outcome-share-part').find((p) => p.dataset.verdict === v)!;
      expect(swatch.style.background).toBe(share.style.background);
    }
    // NEGATIVE CONTROL: the two swatches differ by more than the grey.
    expect(screen.getByTestId('outcome-swatch-untriaged').style.background).not.toBe(
      screen.getByTestId('outcome-swatch-false_positive').style.background,
    );
  });

  it('draws the closed bar with the same fills', () => {
    localStorage.setItem(OUTCOMES_OPEN_KEY, 'false');
    mount();
    const parts = [...screen.getByTestId('alert-outcomes-bar').children] as HTMLElement[];
    const part = (label: string) => parts.find((p) => p.title.startsWith(label))!;
    expect(part('Untriaged').style.background).toContain('repeating-linear-gradient');
    expect(part('False positive').style.background).not.toContain('gradient');
  });
});
