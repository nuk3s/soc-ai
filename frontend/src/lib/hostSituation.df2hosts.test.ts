// The verdict lines of the Work box of a host (HHC2-05, HHC2-06).
import { describe, expect, it } from 'vitest';
import type { EntityObservation, Lead } from './api';
import { SCOPE_DAY, SCOPE_VERDICTS, leadLine, statedTruePositives, verdictLines } from './hostSituation';
import { pageWindow } from './timeRange';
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

const NOW = Date.parse('2026-12-20T12:00:00Z');
const obs = (id: number, verdict: string, hoursAgo: number) =>
  ({
    id,
    source: 'alert',
    verdict,
    born_at: new Date(NOW - hoursAgo * 3_600_000).toISOString(),
  }) as EntityObservation;

describe('the verdict lines of the Work box', () => {
  const rows = [obs(1, 'true_positive', 2), obs(2, 'needs_more_info', 3), obs(3, 'needs_more_info', 4)];

  it('states the last 24 hours one time', () => {
    expect(SCOPE_DAY).toBe(pageWindow('24h', null).label);
    expect(verdictLines(rows, NOW, SCOPE_DAY)).toMatchObject([
      { text: '1 investigated alert with the verdict True positive.', scope: 'last 24 hours' },
      { text: '2 investigated alerts with the verdict Needs more info.', scope: 'last 24 hours' },
    ]);
  });

  it('NEGATIVE CONTROL: a longer window keeps the time of the event', () => {
    const old = [obs(1, 'true_positive', 5 * 24 + 1), obs(2, 'needs_more_info', 2)];
    for (const scope of [SCOPE_VERDICTS, 'last 30 days']) {
      expect(verdictLines(old, NOW, scope).map((l) => l.text)).toEqual([
        '1 investigated alert with the verdict True positive, 5 days ago.',
        '1 investigated alert with the verdict Needs more info, in the last 24 hours.',
      ]);
    }
  });
});

describe('one true positive is one line of the Work box', () => {
  const alerts = (n: number) => Array.from({ length: n }, (_, i) => obs(i + 1, 'true_positive', 1));
  const texts = (n: number, stated: number) => verdictLines(alerts(n), NOW, SCOPE_DAY, stated).map((l) => l.text);

  it('leaves the alert line out when the investigation lines state each true positive', () => {
    expect(texts(1, statedTruePositives(1, inCampaigns(1, [3])))).toEqual([]);
    expect(texts(1, statedTruePositives(3, inCampaigns(3, [3])))).toEqual([]);
    // An older server sends no parts, and its line counts each true positive.
    expect(texts(1, statedTruePositives(1, null))).toEqual([]);
    // A superseded investigation has a newer one, which holds the verdict.
    expect(texts(1, statedTruePositives(2, parts({ total: 2, waiting: 1, superseded: 1 })))).toEqual([]);
  });

  it('keeps the line of the alerts that need more information', () => {
    const rows = [...alerts(1), obs(9, 'needs_more_info', 1)];
    expect(verdictLines(rows, NOW, SCOPE_DAY, 1).map((l) => l.text)).toEqual(['1 investigated alert with the verdict Needs more info.']);
  });

  it('NEGATIVE CONTROL: more alerts than investigations keep the line', () => {
    expect(texts(5, statedTruePositives(1, inCampaigns(1, [3])))).toEqual(['5 investigated alerts with the verdict True positive.']);
  });

  it('NEGATIVE CONTROL: the line stays while the read of the investigations is in work', () => {
    expect(verdictLines(alerts(1), NOW, SCOPE_DAY).map((l) => l.text)).toEqual(['1 investigated alert with the verdict True positive.']);
  });

  it.each(['handled', 'authorized', 'other'] as const)(
    'NEGATIVE CONTROL: the part %s has no investigation line, so the alert line stays',
    (part) => {
      const p = parts({ total: 2, decided: 1, [part]: 1 });
      expect(texts(1, statedTruePositives(2, p))).toEqual(['1 investigated alert with the verdict True positive.']);
    },
  );
});

// The pill of the lead read "In progress", and this line said "Its hunt
// finished: Investigating 0 of 1 finding." (P-09).
describe('the line of a lead whose hunt investigates its findings', () => {
  const lead = (hunt_status: string) =>
    ({ id: 10, status: 'hunting', hunt_status, hunt_outcome_label: 'Investigating 0 of 1 finding' }) as unknown as Lead;

  it('says that the hunt is in progress', () => {
    const { text } = leadLine(lead('investigating'));
    expect(text).toBe(leadLine(lead('running')).text);
    expect(text).not.toContain('waits on a decision');
  });

  it('NEGATIVE CONTROL: a finished hunt waits on a decision', () => {
    expect(leadLine(lead('complete')).text).toContain('Lead 10 waits on a decision.');
  });
});
