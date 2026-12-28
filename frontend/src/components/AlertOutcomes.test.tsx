// The picture of the window on the Alerts page: the volume on a time axis, and
// the alert groups by verdict and by severity (design refresh 2026-11-22). The
// outcome chart was a panel of the Dashboard. The chart counts the alert
// groups that the page read, so the page time filter scopes each number, and
// a press sets the filter of the list.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';
import { AlertOutcomes, OUTCOMES_OPEN_KEY, VOLUME_BUCKETS, volumeBuckets } from './AlertOutcomes';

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
  group({ id: 'a', verdict: 'true_positive', sev: 'high', count: 40 }),
  group({ id: 'b', verdict: 'false_positive', sev: 'low', count: 7, latestTs: '2026-11-21T13:00:00Z' }),
  group({ id: 'c', verdict: 'untriaged', conf: null, sev: 'unknown', count: 3, latestTs: '2026-11-22T11:10:00Z' }),
];

describe('volumeBuckets', () => {
  it('puts each group in the bar of its newest alert, under its verdict', () => {
    const bars = volumeBuckets(GROUPS, FROM, TO);
    expect(bars).toHaveLength(VOLUME_BUCKETS);
    expect(bars.reduce((sum, b) => sum + b.total, 0)).toBe(3);
    // 13:00 is one hour into a window of 24 hours with 36 bars: bar 1.
    expect(bars[1]).toMatchObject({ total: 1, verdict: { false_positive: 1 } });
    // 11:00 and 11:10 of the next day share bar 34.
    expect(bars[34]).toMatchObject({ total: 2, verdict: { true_positive: 1, untriaged: 1 } });
  });

  // NEGATIVE CONTROL. A group outside the window and a group with no time
  // are in no bar: the chart states the window of the page.
  it('leaves out a group outside the window and a group with no time', () => {
    const bars = volumeBuckets(
      [group({ latestTs: '2026-11-20T00:00:00Z' }), group({ latestTs: undefined })],
      FROM,
      TO,
    );
    expect(bars.every((b) => b.total === 0)).toBe(true);
  });
});

describe('AlertOutcomes', () => {
  // The panel starts folded (panel of 1.6.2, O1). These tests read the open
  // charts, so each one starts from the kept open state.
  beforeEach(() => localStorage.setItem(OUTCOMES_OPEN_KEY, 'true'));
  afterEach(() => localStorage.removeItem(OUTCOMES_OPEN_KEY));
  const mount = (groups = GROUPS, onVerdict = vi.fn(), onSeverity = vi.fn(), truncated = false) => {
    render(
      <AlertOutcomes
        groups={groups}
        truncated={truncated}
        from={FROM}
        to={TO}
        windowLabel="last 24 hours"
        onVerdict={onVerdict}
        onSeverity={onSeverity}
      />,
    );
    return { onVerdict, onSeverity };
  };

  it('names the window and the unit of its counts', () => {
    mount();
    expect(screen.getByText('Volume and outcomes · last 24 hours')).toBeInTheDocument();
    expect(screen.getByTestId('alert-outcomes-count')).toHaveTextContent('3 alert groups · 50 alert events');
    // The sentence on the unit is the hover of the heading. Inside the panel
    // it took a line above the chart (review round 3, T7).
    expect(screen.getByTestId('alert-outcomes-title')).toHaveAttribute(
      'title',
      'Alert groups by the time of the newest alert. Times are in UTC.',
    );
    expect(screen.getByTestId('alert-outcomes').textContent).not.toContain('Alert groups by the time');
    expect(screen.getByTestId('alert-volume')).toHaveTextContent('2026-11-21 12:00 UTC');
    expect(screen.getByTestId('alert-volume')).toHaveTextContent('2026-11-22 12:00 UTC');
  });

  it('counts the groups by verdict and by severity', () => {
    mount();
    expect(screen.getByTestId('outcome-true_positive')).toHaveTextContent('1');
    expect(screen.getByTestId('outcome-false_positive')).toHaveTextContent('1');
    expect(screen.getByTestId('outcome-untriaged')).toHaveTextContent('1');
    expect(screen.getByTestId('outcome-needs_more_info')).toHaveTextContent('0');
    expect(within(screen.getByTestId('severity-high')).getByText('1')).toBeInTheDocument();
    expect(within(screen.getByTestId('severity-unknown')).getByText('1')).toBeInTheDocument();
  });

  // A count of decisions is no threat and no wait: the chip carries the
  // colour, and the count is neutral (review of the triage lane).
  it('shows each verdict count in a neutral colour', () => {
    mount();
    for (const v of ['true_positive', 'needs_more_info', 'false_positive', 'untriaged']) {
      const count = screen.getByTestId(`outcome-count-${v}`);
      expect(count.getAttribute('style')).toBeNull();
      expect(count.className).toContain('text-text');
    }
  });

  it('hands a press on a verdict or on a severity to the page', () => {
    const { onVerdict, onSeverity } = mount();
    fireEvent.click(screen.getByTestId('outcome-false_positive'));
    expect(onVerdict).toHaveBeenCalledWith('false_positive');
    fireEvent.click(screen.getByTestId('severity-low'));
    expect(onSeverity).toHaveBeenCalledWith('low');
  });

  // Review 2026-11-23, R42: the grid stopped at its group limit. The header
  // of the page marked each count with "+", and this panel under it stated
  // the same counts as totals.
  it('marks each count as a floor when the grid stopped at its group limit', () => {
    mount(GROUPS, vi.fn(), vi.fn(), true);
    expect(screen.getByTestId('alert-outcomes-count')).toHaveTextContent('3+ alert groups · 50+ alert events');
    expect(screen.getByRole('img')).toHaveAccessibleName('Volume chart. 3+ alert groups in the window.');
    expect(screen.getByTestId('outcome-true_positive')).toHaveTextContent('1+');
    expect(screen.getByTestId('outcome-needs_more_info')).toHaveTextContent('0+');
    expect(within(screen.getByTestId('severity-high')).getByText('1+')).toBeInTheDocument();
    // The hovers of the share bar and of the volume bars stated a total.
    for (const id of ['outcome-share-part', 'alert-volume-part']) {
      const parts = screen.getAllByTestId(id);
      expect(parts).toHaveLength(3);
      for (const part of parts) expect(part.getAttribute('title')).toMatch(/: 1\+/);
    }
  });

  it('NEGATIVE CONTROL: states each count with no mark when the grid returned every group', () => {
    mount();
    expect(screen.getByTestId('alert-outcomes-count').textContent).not.toContain('+');
    expect(screen.getByTestId('alert-outcomes').textContent).not.toContain('+');
  });

  // Review round 3, T7: the panel was about 270 px tall, and the first row
  // of the list started at y=560 at 1440 by 1000 px. The verdict column and
  // the severity column are six rows of 20 px each: a share bar or a label,
  // then five rows. JSDOM has no layout, so the test reads the classes.
  it('keeps the verdict and severity columns on six rows of 20 px', () => {
    mount();
    for (const id of ['outcome-verdicts', 'outcome-severities']) {
      const col = screen.getByTestId(id);
      const rows = [...col.querySelectorAll('.h-5')];
      expect(rows).toHaveLength(6);
      expect(col.className).not.toMatch(/\bgap-|\bpy-3\b/);
    }
    for (const v of ['true_positive', 'untriaged']) {
      expect(screen.getByTestId(`outcome-${v}`).className).toContain('h-5');
    }
  });

  it('states the inherited groups under the chart, and NEGATIVE CONTROL: no line when none inherit', () => {
    mount([...GROUPS, group({ id: 'd', inherited: true, windowVerdict: null, windowInvId: null })]);
    const line = screen.getByTestId('outcome-inherited');
    expect(line).toHaveTextContent('1 of 4 groups: verdict inherited from an investigation of an event outside this window.');
    // The investigation can come after a past window (triage-y9).
    expect(line.textContent).not.toContain('before this window');
    expect(screen.getByTestId('alert-volume')).toContainElement(line);
    expect(within(screen.getByTestId('outcome-verdicts')).queryByTestId('outcome-inherited')).toBeNull();
    cleanup();
    mount();
    expect(screen.queryByTestId('outcome-inherited')).toBeNull();
  });

  // A page with no alert group folds the panel to its head line. The panel
  // of 132 px with "No detection in this window." stated the zero a second
  // time (review 2026-12-06, shell-y6, triage-y8).
  it('folds the panel to its head line for a window with no alert group', () => {
    mount([]);
    const panel = screen.getByTestId('alert-outcomes');
    expect(panel).toHaveAttribute('data-empty', 'true');
    expect(screen.getByTestId('alert-outcomes-title')).toBeTruthy();
    expect(screen.queryByText('No detection in this window.')).toBeNull();
    expect(screen.queryByTestId('alert-outcomes-fold')).toBeNull();
    expect(screen.queryByTestId('alert-volume')).toBeNull();
  });

  it('NEGATIVE CONTROL: a window with groups draws the chart and no empty line', () => {
    mount();
    expect(screen.getByTestId('alert-volume')).toBeTruthy();
    expect(screen.getByTestId('alert-outcomes')).not.toHaveAttribute('data-empty');
    expect(screen.getByTestId('alert-outcomes-fold')).toBeTruthy();
    expect(screen.getByTestId('alert-outcomes')).not.toHaveAttribute('aria-busy');
  });
});

// triage-x8 (review 2026-12-06): at 1100 by 800 the chart and the bands above
// the list took 430 px, and the first screen held two rows.
describe('the fold of the panel', () => {
  it('folds the charts to the title and the share bar, and keeps the state', () => {
    localStorage.setItem(OUTCOMES_OPEN_KEY, 'true');
    const props = { groups: GROUPS, from: FROM, to: TO, windowLabel: 'last 24 hours', onVerdict: vi.fn(), onSeverity: vi.fn() };
    render(<AlertOutcomes {...props} />);
    // NEGATIVE CONTROL: a kept open state shows the charts and no lone bar.
    expect(screen.getByTestId('outcome-verdicts')).toBeTruthy();
    expect(screen.queryByTestId('alert-outcomes-bar')).toBeNull();
    fireEvent.click(screen.getByTestId('alert-outcomes-fold'));
    expect(screen.queryByTestId('outcome-verdicts')).toBeNull();
    expect(screen.getByTestId('alert-outcomes-bar')).toBeTruthy();
    expect(screen.getByTestId('alert-outcomes-fold')).toHaveAttribute('aria-expanded', 'false');
    expect(localStorage.getItem(OUTCOMES_OPEN_KEY)).toBe('false');
    cleanup();
    render(<AlertOutcomes {...props} />);
    expect(screen.queryByTestId('outcome-verdicts')).toBeNull();
    localStorage.removeItem(OUTCOMES_OPEN_KEY);
  });

  // Panel of 1.6.2, O1: 8 of 11 testers asked for the fold, because the open
  // charts left five rows of the list on a 1440 by 900 window.
  it('starts folded with no kept state, and keeps the open state of a press', () => {
    localStorage.removeItem(OUTCOMES_OPEN_KEY);
    const props = { groups: GROUPS, from: FROM, to: TO, windowLabel: 'last 24 hours', onVerdict: vi.fn(), onSeverity: vi.fn() };
    render(<AlertOutcomes {...props} />);
    expect(screen.queryByTestId('outcome-verdicts')).toBeNull();
    expect(screen.getByTestId('alert-outcomes-title')).toBeTruthy();
    expect(screen.getByTestId('alert-outcomes-bar')).toBeTruthy();
    expect(screen.getByTestId('alert-outcomes-fold')).toHaveAttribute('aria-expanded', 'false');
    // The frame of the closed panel is the line under its head.
    const head = () => screen.getByTestId('alert-outcomes').querySelector('[data-section-head]')!.className;
    expect(head()).not.toContain('border-b');
    fireEvent.click(screen.getByTestId('alert-outcomes-fold'));
    expect(screen.getByTestId('outcome-verdicts')).toBeTruthy();
    expect(head()).toContain('border-b');
    expect(localStorage.getItem(OUTCOMES_OPEN_KEY)).toBe('true');
    cleanup();
    render(<AlertOutcomes {...props} />);
    expect(screen.getByTestId('outcome-verdicts')).toBeTruthy();
    localStorage.removeItem(OUTCOMES_OPEN_KEY);
  });

  it('names the counts of the closed bar, with "+" only when the grid stopped at its limit', () => {
    localStorage.setItem(OUTCOMES_OPEN_KEY, 'false');
    const props = { groups: GROUPS, from: FROM, to: TO, windowLabel: 'last 24 hours', onVerdict: vi.fn(), onSeverity: vi.fn() };
    const titles = () => [...screen.getByTestId('alert-outcomes-bar').children].map((p) => p.getAttribute('title'));
    render(<AlertOutcomes {...props} truncated />);
    expect(titles()).toEqual(['True positive: 1+', 'False positive: 1+', 'Untriaged: 1+']);
    expect(screen.getByRole('img')).toHaveAccessibleName(
      'Alert groups by verdict. True positive: 1+. False positive: 1+. Untriaged: 1+.',
    );
    cleanup();
    // NEGATIVE CONTROL: the grid returned every group.
    render(<AlertOutcomes {...props} />);
    expect(titles()).toEqual(['True positive: 1', 'False positive: 1', 'Untriaged: 1']);
    localStorage.removeItem(OUTCOMES_OPEN_KEY);
  });
});
