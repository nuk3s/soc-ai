// The question before an acknowledge names the groups of other people (visual
// dogfood, AL-16). Whether it opens does not depend on the owner.
import { describe, expect, it } from 'vitest';
import { ASK_ABOVE_GROUPS, bulkAckAsk } from './AckConfirm';

describe('the owner in the bulk question', () => {
  const text = (groups: number, tps: string[], owners: string[]) => bulkAckAsk(groups, tps, 9, owners)?.text ?? null;

  it('counts the alert groups of another person and names the person one time', () => {
    expect(text(31, [], ['analyst2', 'analyst2'])).toMatch(/ 2 of these alert groups have another owner: analyst2\.$/);
    expect(text(3, ['Rule 1'], ['analyst2'])).toMatch(/: Rule 1\. 1 of these alert groups has another owner: analyst2\.$/);
    expect(text(1, ['Rule 1'], ['analyst2'])).toMatch(/ The alert group has another owner: analyst2\.$/);
  });

  it('names three people and counts the others', () => {
    const owners = ['a', 'b', 'c', 'd', 'e'].map((x) => `analyst-${x}`);
    expect(text(31, [], owners)).toMatch(/another owner: analyst-a, analyst-b, analyst-c, and 2 more\.$/);
  });

  it('NEGATIVE CONTROL: an owned group opens no question, and no owner adds no sentence', () => {
    expect(text(ASK_ABOVE_GROUPS, [], ['analyst2'])).toBeNull();
    expect(text(31, [], [])).not.toContain('owner');
  });
});
