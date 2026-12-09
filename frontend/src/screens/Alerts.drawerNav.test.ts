// The drawer walks the list both ways and states its place (triage-5). It
// had Next only, and no place: "3 of 14".
import { describe, expect, it } from 'vitest';
import type { AlertGroup } from '../lib/types';
import { nextReportAfter, previousReportBefore, reportPosition, rowWalk } from './Alerts';

/** The key of a row: the type and the rule (Alerts.tsx groupKey). */
const groupKey = (x: AlertGroup) => `${x.kind}:${x.name}`;

const g = (id: string, invId?: string): AlertGroup =>
  ({ id, name: `Rule ${id}`, kind: 'suricata', sev: 'high', count: 1, verdict: 'untriaged', conf: null, latest: '', inherited: false, events: [], invId }) as unknown as AlertGroup;

const LIST = [g('a', 'INV-A'), g('b'), g('c', 'INV-C'), g('d'), g('e', 'INV-E')];

describe('the walk of the drawer', () => {
  it('finds the previous row with a report, past the rows with none', () => {
    expect(previousReportBefore(LIST, 'INV-E', null)?.id).toBe('c');
    expect(previousReportBefore(LIST, 'INV-C', null)?.id).toBe('a');
    expect(previousReportBefore(LIST, 'INV-A', null)).toBeNull();
    // NEGATIVE CONTROL: Next still walks forward.
    expect(nextReportAfter(LIST, 'INV-A', null)?.id).toBe('c');
  });

  it('states the place among the rows that have a report', () => {
    expect(reportPosition(LIST, 'INV-A', null)).toEqual({ at: 1, of: 3 });
    expect(reportPosition(LIST, 'INV-E', null)).toEqual({ at: 3, of: 3 });
  });

  it('reads the row by its key when the report of the drawer is a newer one', () => {
    expect(previousReportBefore(LIST, 'INV-NEW', groupKey(LIST[2]))?.id).toBe('a');
    expect(reportPosition(LIST, 'INV-NEW', groupKey(LIST[2]))).toEqual({ at: 2, of: 3 });
  });

  // NEGATIVE CONTROL. A report that is not in the list has no place.
  it('gives no place to a report that is not in the list', () => {
    expect(reportPosition(LIST, 'INV-X', null)).toBeNull();
    expect(previousReportBefore(LIST, 'INV-X', null)).toBeNull();
  });
});

// triage-5: the walk goes over every row, with or without an investigation.
describe('rowWalk', () => {
  it('gives the rows before and after, and the place among every row', () => {
    const w = rowWalk(LIST, 1);
    expect(w.prev?.id).toBe(LIST[0].id);
    expect(w.next?.id).toBe(LIST[2].id);
    expect(w.place).toEqual({ at: 2, of: LIST.length });
  });
  it('stops at the ends, and gives nothing for a row out of the list', () => {
    expect(rowWalk(LIST, 0).prev).toBeNull();
    expect(rowWalk(LIST, LIST.length - 1).next).toBeNull();
    expect(rowWalk(LIST, -1)).toEqual({ prev: null, next: null, place: null });
  });
});
