// The records of an entity on a time axis (design refresh 2026-11-22).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { EntityTimelineItem } from '../../lib/types';
import { RecordTimeline, placeRecords, recordMarkOf, recordTicks } from './RecordTimeline';
import { localTitle } from '../../lib/timeRange';

const HOUR = 3_600_000;
const T0 = Date.parse('2026-11-20T08:00:00Z');
const at = (h: number) => new Date(T0 + h * HOUR).toISOString();

const inv = (h: number, verdict: string | null, n: number): EntityTimelineItem =>
  ({ ts: at(h), kind: 'investigation', title: `Rule ${n}`, verdict, link: `/app/investigation/01INV${n}` }) as never;
const finding = (h: number, n: number): EntityTimelineItem => ({
  ts: at(h),
  kind: 'hunt_finding',
  title: `Finding ${n}`,
  severity: 'medium',
  link: `/hunts/01HUNT${n}`,
});

const mount = (items: EntityTimelineItem[]) =>
  render(
    <MemoryRouter>
      <RecordTimeline items={items} value="203.0.113.7" />
    </MemoryRouter>,
  );

describe('recordMarkOf', () => {
  it('gives each verdict its mark, and one mark to every other verdict', () => {
    expect(recordMarkOf(inv(0, 'true_positive', 1))).toBe('true_positive');
    expect(recordMarkOf(inv(0, 'needs_more_info', 1))).toBe('needs_more_info');
    expect(recordMarkOf(inv(0, 'false_positive', 1))).toBe('false_positive');
    expect(recordMarkOf(inv(0, 'inconclusive', 1))).toBe('other');
    expect(recordMarkOf(inv(0, null, 1))).toBe('other');
    expect(recordMarkOf(finding(0, 1))).toBe('hunt_finding');
  });
});

describe('placeRecords', () => {
  it('fits the axis to the records, with a margin at each end', () => {
    const axis = placeRecords([inv(0, 'true_positive', 1), inv(48, 'false_positive', 2)]);
    expect(axis).not.toBeNull();
    const xs = axis!.placed.map((p) => p.x);
    expect(xs[0]).toBeGreaterThan(0);
    expect(xs[0]).toBeLessThan(0.1);
    expect(xs[1]).toBeGreaterThan(0.9);
    expect(xs[1]).toBeLessThan(1);
    expect([axis!.first, axis!.last]).toEqual([T0, T0 + 48 * HOUR]);
  });

  it('puts one record in the middle of an axis of two hours', () => {
    const axis = placeRecords([inv(0, 'true_positive', 1)]);
    expect(axis!.placed[0].x).toBeCloseTo(0.5);
    expect(axis!.to - axis!.from).toBe(2 * HOUR);
    // An axis of two hours has a tick at each hour.
    expect(recordTicks(axis!.from, axis!.to).length).toBeGreaterThanOrEqual(2);
  });

  // NEGATIVE CONTROL. A record with no time has no place, and no record
  // gives no axis.
  it('gives no axis for no record, and no place to a record with no time', () => {
    expect(placeRecords([])).toBeNull();
    expect(placeRecords([{ ...inv(0, 'true_positive', 1), ts: 'not a time' }])).toBeNull();
    expect(placeRecords([{ ...inv(0, 'true_positive', 1), ts: 'not a time' }, finding(3, 2)])!.placed).toHaveLength(1);
  });

  it('holds at most eight ticks for a long period', () => {
    expect(recordTicks(T0, T0 + 90 * 24 * HOUR).length).toBeLessThanOrEqual(8);
    expect(recordTicks(T0, T0 + 5 * 24 * HOUR).map((t) => t.label)).toEqual(['11-21', '11-22', '11-23', '11-24', '11-25']);
  });
});

describe('RecordTimeline', () => {
  it('draws one mark for each record, as a link to the record', () => {
    mount([inv(0, 'true_positive', 1), inv(20, 'false_positive', 2), finding(30, 3)]);
    const marks = screen.getAllByTestId('record-timeline-mark');
    expect(marks).toHaveLength(3);
    expect(marks.map((m) => m.getAttribute('href')).sort()).toEqual([
      '/hunts/01HUNT3',
      '/investigation/01INV1',
      '/investigation/01INV2',
    ]);
    expect(marks[0].getAttribute('aria-label')).toMatch(/^Investigation, true positive: Rule 1\. 2026-11-20 08:00 UTC\. Open the record\.$/);
    expect(screen.getByTestId('record-timeline-count').textContent).toBe(
      '3 records, 2026-11-20 08:00 UTC to 2026-11-21 14:00 UTC',
    );
  });

  // The legend holds each mark in use and no other mark (study 2026-11-22, C5).
  it('holds in the legend only the marks that the chart draws', () => {
    mount([inv(0, 'false_positive', 1), inv(20, 'false_positive', 2)]);
    const legend = screen.getByTestId('record-timeline-legend');
    expect(within(legend).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['False positive']);
    const drawn = new Set(screen.getAllByTestId('record-timeline-mark').map((m) => m.getAttribute('data-mark')));
    expect([...drawn]).toEqual(['false_positive']);
  });

  it('states one time for one record', () => {
    mount([inv(0, 'needs_more_info', 1)]);
    expect(screen.getByTestId('record-timeline-count').textContent).toBe('1 record, 2026-11-20 08:00 UTC');
  });

  // Review R21: GET /entity sends the newest 50 investigations of a value,
  // and the summary counts all of them. The chart stated "50 records" over
  // the period of the newest 50, and no text stated the bound.
  it('states the bound when the read holds fewer investigations than the value has', () => {
    render(
      <MemoryRouter>
        <RecordTimeline
          items={[inv(0, 'false_positive', 1), inv(20, 'true_positive', 2), finding(30, 3)]}
          value="203.0.113.7"
          investigationTotal={128}
        />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('record-timeline-bound').textContent).toBe(
      'The chart holds the newest 2 of the 128 investigations that name 203.0.113.7.',
    );
  });

  // NEGATIVE CONTROL: a read that holds every investigation states no bound.
  it('states no bound when the read holds every investigation', () => {
    render(
      <MemoryRouter>
        <RecordTimeline items={[inv(0, 'false_positive', 1), finding(30, 3)]} value="203.0.113.7" investigationTotal={1} />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('record-timeline-bound')).toBeNull();
    mount([inv(0, 'false_positive', 1)]);
    expect(screen.queryByTestId('record-timeline-bound')).toBeNull();
  });

  it('renders nothing with no record', () => {
    mount([]);
    expect(screen.queryByTestId('record-timeline')).toBeNull();
  });

  // Walk O10: two investigations of 198.51.100.77 at 2026-09-04 18:29:34 drew
  // one mark on top of the other. The second record could not be opened from
  // the chart, and nothing stated that the mark held two.
  it('draws one mark with a count for the records of one place, and its title lists each record', () => {
    mount([inv(0, 'true_positive', 1), inv(0, 'true_positive', 2)]);
    const marks = screen.getAllByTestId('record-timeline-mark');
    expect(marks).toHaveLength(1);
    expect(marks[0].getAttribute('data-count')).toBe('2');
    expect(within(screen.getByTestId('record-timeline')).getByTestId('record-timeline-mark-count').textContent).toBe('2');
    const local = localTitle('2026-11-20T08:00:00Z');
    expect(marks[0].getAttribute('title')).toBe(
      `Investigation, true positive: Rule 1. 2026-11-20 08:00 UTC. ${local}\n` +
        `Investigation, true positive: Rule 2. 2026-11-20 08:00 UTC. ${local}`,
    );
    expect(marks[0].getAttribute('aria-label')).toBe(
      '2 records. Investigation, true positive: Rule 1. 2026-11-20 08:00 UTC. ' +
        'Investigation, true positive: Rule 2. 2026-11-20 08:00 UTC. Open the newest record.',
    );
    // The mark opens the first record of the list under the chart.
    expect(marks[0].getAttribute('href')).toBe('/investigation/01INV1');
    expect(screen.getByTestId('record-timeline-group-note').textContent).toBe(
      'A mark with a number holds more than one record. The mark opens the newest one. The list under the chart holds each record.',
    );
    // The count of the header still counts each record.
    expect(screen.getByTestId('record-timeline-count').textContent).toBe('2 records, 2026-11-20 08:00 UTC');
  });

  // Marks 30 seconds apart on an axis of 60 days lie on one another too.
  it('groups the records that lie closer than a mark on the axis, the newest last in the title', () => {
    const near = { ...inv(0, 'false_positive', 2), ts: new Date(T0 + 30_000).toISOString() };
    mount([near, inv(0, 'false_positive', 1), inv(60 * 24, 'false_positive', 3)]);
    const marks = screen.getAllByTestId('record-timeline-mark');
    expect(marks.map((m) => m.getAttribute('data-count'))).toEqual(['2', '1']);
    expect(marks[0].getAttribute('title')?.split('\n').map((l) => l.split(':')[0])).toEqual([
      'Investigation, false positive',
      'Investigation, false positive',
    ]);
    expect(marks[0].getAttribute('title')).toMatch(/Rule 1\..*\n.*Rule 2\./s);
    expect(marks[0].getAttribute('href')).toBe('/investigation/01INV2');
  });

  // NEGATIVE CONTROLS: records three days apart keep a mark each, records of
  // one time in two lanes keep a mark each, and no group states no note.
  it('keeps one mark for each record of another place or another lane', () => {
    mount([inv(0, 'true_positive', 1), inv(72, 'true_positive', 2), inv(0, 'false_positive', 3), finding(0, 4)]);
    const marks = screen.getAllByTestId('record-timeline-mark');
    expect(marks).toHaveLength(4);
    expect(marks.every((m) => m.getAttribute('data-count') === '1')).toBe(true);
    expect(screen.queryByTestId('record-timeline-mark-count')).toBeNull();
    expect(screen.queryByTestId('record-timeline-group-note')).toBeNull();
  });

  // Walk O10: the line under the header read "last soc-ai record 34d ago"
  // beside a chart of records 80 days old. The chart places a record at the
  // time of its event, and the line reads the time soc-ai wrote the record.
  // Review 2026-12-06, objects-f13: the explainer stood under the chart in
  // the first screen. It is in a closed fold, as on the campaign page.
  it('holds the way to read the chart in a closed fold', () => {
    mount([inv(0, 'true_positive', 1), inv(0, 'true_positive', 2)]);
    const help = screen.getByTestId('record-timeline-help') as HTMLDetailsElement;
    expect(help.tagName).toBe('DETAILS');
    expect(help.open).toBe(false);
    expect(help.querySelector('summary')?.textContent).toBe('How to read the chart');
    expect(help.contains(screen.getByTestId('record-timeline-basis'))).toBe(true);
    expect(help.contains(screen.getByTestId('record-timeline-group-note'))).toBe(true);
  });

  it('states the time that places each type of record', () => {
    mount([inv(0, 'true_positive', 1), finding(30, 2)]);
    expect(screen.getByTestId('record-timeline-basis').textContent).toBe(
      'The axis is in UTC. The chart puts each investigation at the time of its event. ' +
        'The chart puts each hunt finding at the time soc-ai made its hunt.',
    );
    mount([inv(0, 'true_positive', 1)]);
    expect(screen.getAllByTestId('record-timeline-basis')[1].textContent).toBe(
      'The axis is in UTC. The chart puts each investigation at the time of its event.',
    );
  });
});
