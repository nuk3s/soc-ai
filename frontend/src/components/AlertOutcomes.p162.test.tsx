// AL-21, decision D-02: the square of Inconclusive was gold beside the amber
// of Needs more info, and its chip was grey. The chart now draws it in a grey
// pattern of its own. The time chart had no count, so its highest bar has one.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { VERDICT } from '../lib/tokens';
import type { AlertGroup } from '../lib/types';
import { AlertOutcomes, OUTCOMES_OPEN_KEY, verdictFill } from './AlertOutcomes';

const group = (id: string, o: Partial<AlertGroup> = {}): AlertGroup =>
  ({
    id, name: 'ET EXAMPLE', kind: 'suricata', sev: 'high', count: 1, verdict: 'inconclusive', conf: 0.5,
    latest: '1h', latestTs: '2026-11-22T11:00:00Z', inherited: false, events: [], ...o,
  }) as AlertGroup;

const mount = (groups: AlertGroup[], truncated = false) =>
  render(
    <AlertOutcomes
      groups={groups}
      truncated={truncated}
      from={Date.parse('2026-11-21T12:00:00Z')}
      to={Date.parse('2026-11-22T12:00:00Z')}
      windowLabel="last 24 hours"
      onVerdict={() => {}}
      onSeverity={() => {}}
    />,
  );

describe('the Alerts chart (AL-21)', () => {
  beforeEach(() => localStorage.setItem(OUTCOMES_OPEN_KEY, 'true'));
  afterEach(() => localStorage.removeItem(OUTCOMES_OPEN_KEY));

  it('draws Inconclusive in the grey of a decision that asks for nothing, with a pattern of its own', () => {
    const fill = verdictFill('inconclusive');
    expect(fill).toContain('gradient');
    expect(fill).toContain(VERDICT.false_positive.color);
    expect(fill).not.toContain(VERDICT.inconclusive.color);
    const fills = (['true_positive', 'needs_more_info', 'inconclusive', 'false_positive', 'untriaged'] as const).map(verdictFill);
    expect(new Set(fills).size).toBe(5);
  });

  it('uses that fill in the bars, in the share bar and in the legend', () => {
    mount([group('a')]);
    const legend = screen.getByTestId('outcome-swatch-inconclusive').style.background;
    expect(legend).toContain('gradient');
    expect(screen.getByTestId('outcome-share-part').style.background).toBe(legend);
    expect(screen.getByTestId('alert-volume-part').style.background).toBe(legend);
  });

  it('names the count of the highest bar', () => {
    const three = [group('a'), group('b'), group('c', { latestTs: '2026-11-21T13:00:00Z' })];
    mount(three);
    expect(screen.getByTestId('alert-volume-peak').textContent).toBe('Highest bar: 2 alert groups');
    cleanup();
    mount(three, true);
    expect(screen.getByTestId('alert-volume-peak').textContent).toBe('Highest bar: 2+ alert groups');
  });

  it('NEGATIVE CONTROL: a chart with no bar names no highest bar', () => {
    mount([group('a', { latestTs: undefined })]);
    expect(screen.getByTestId('alert-volume')).toBeTruthy();
    expect(screen.queryByTestId('alert-volume-peak')).toBeNull();
  });
});
