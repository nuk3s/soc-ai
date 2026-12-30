// The count 0 of the true positives that wait (P-07, HHC2-07).
import { describe, expect, it } from 'vitest';
import { partPhrases, partsSentence, partTone } from './truePositiveParts';
import type { TruePositiveParts } from './types';

const parts = (over: Partial<TruePositiveParts> = {}): TruePositiveParts => ({
  total: 1,
  waiting: 0,
  decided: 0,
  authorized: 0,
  superseded: 0,
  other: 0,
  campaigns: [],
  waitingInCampaign: 0,
  waitingCampaigns: [],
  ...over,
});

const inCampaigns = (n: number, ids: number[]) =>
  parts({
    total: n,
    waiting: n,
    waitingInCampaign: n,
    waitingCampaigns: ids.map((id) => ({ id, title: `Campaign ${id}`, investigations: 1 })),
  });

describe('the count 0 of the true positives that wait', () => {
  it('names the subject', () => {
    expect(partPhrases(parts({ decided: 1 })).map((p) => p.text)).toEqual([
      'No true positive waits on you.',
      '1 is in a decided campaign.',
    ]);
    expect(partTone(partPhrases(parts())[0]!)).toBe('text-text-2');
  });

  it('names the subject for an older server that sends no split', () => {
    const old = parts({ decided: 12, superseded: 2, total: 14 });
    delete old.waitingInCampaign;
    expect(partsSentence(old)).toBe(
      '14 true positives. No true positive waits on you. 12 are in a decided campaign. 2 are superseded.',
    );
  });

  it('leaves the sentence out when a campaign holds the true positives', () => {
    expect(partPhrases(inCampaigns(7, [3])).map((p) => p.text)).toEqual([
      '7 true positives wait on the decision of campaign 3.',
    ]);
    expect(partPhrases(inCampaigns(1, [3])).map((p) => p.text)).toEqual([
      '1 true positive waits on the decision of campaign 3.',
    ]);
    expect(partPhrases(inCampaigns(3, [3, 4])).map((p) => p.text)).toEqual([
      '3 true positives wait on the decisions of 2 campaigns.',
    ]);
  });

  it('NEGATIVE CONTROL: a count above 0 keeps its words', () => {
    const both = parts({ ...inCampaigns(7, [3]), waiting: 10, total: 10 });
    expect(partPhrases(both).map((p) => p.text)).toEqual([
      '3 wait on you.',
      '7 wait on the decision of campaign 3.',
    ]);
  });
});
