// The gap line of an unsettled verdict (pilot item 5). The server owns the
// rule that picks the sentence (tests/test_needs_you_items_facts.py).
import { describe, expect, it } from 'vitest';
import { gapLine } from './openQuestions';

describe('gapLine', () => {
  it('names the reasoning as the source of the sentence', () => {
    expect(gapLine({ openQuestions: [], openQuestionGap: 'The auth log is missing.' })).toBe(
      'The reasoning says: The auth log is missing.',
    );
  });
  it('NEGATIVE CONTROLS: a recorded question, no gap, and an older server', () => {
    expect(gapLine({ openQuestions: ['Which host?'], openQuestionGap: 'The auth log is missing.' })).toBeNull();
    expect(gapLine({ openQuestions: [], openQuestionGap: null })).toBeNull();
    expect(gapLine({})).toBeNull();
  });
});
