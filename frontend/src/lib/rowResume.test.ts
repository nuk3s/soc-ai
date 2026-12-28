import { describe, expect, it } from 'vitest';
import { resumeIndex } from './rowResume';

// Panel 1.6.2, F1: an acknowledge took the highlighted row out of the list,
// and the next j went to row 1. The next a then wrote a row that nobody chose.
describe('the row that j and k reach after the highlighted row left the list', () => {
  const order = ['a', 'b', 'c', 'd'];

  it('goes to the neighbour of a row in the middle', () => {
    expect(resumeIndex(order, 'b', ['a', 'c', 'd'], 1)).toBe(1);
    expect(resumeIndex(order, 'b', ['a', 'c', 'd'], -1)).toBe(0);
  });

  it('skips a neighbour that left the list too', () => {
    expect(resumeIndex(order, 'b', ['a', 'd'], 1)).toBe(1);
  });

  it('goes to the nearest row on the other side at an end of the list', () => {
    expect(resumeIndex(order, 'd', ['a', 'b', 'c'], 1)).toBe(2);
    expect(resumeIndex(order, 'a', ['b', 'c', 'd'], -1)).toBe(0);
  });

  it('finds the row in a list that a reload put in another order', () => {
    expect(resumeIndex(order, 'b', ['d', 'new', 'c', 'a'], 1)).toBe(2);
  });

  it('returns -1 when no row of the old order is left, or the row is unknown', () => {
    expect(resumeIndex(order, 'b', ['x', 'y'], 1)).toBe(-1);
    expect(resumeIndex(order, 'z', ['a', 'b'], 1)).toBe(-1);
    expect(resumeIndex([], 'a', ['a'], 1)).toBe(-1);
  });
});
