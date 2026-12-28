// RU3d: the drawer button that opens cases for the alerts of the detection
// reads "Open N cases" with the count of one press, at most 25, and it does
// not show on a false positive verdict. Walk 2026-11-23, Q4: the button and
// the confirm state the window of the write, the last 24 hours. The window
// showed only in the tooltip.
import { JOIN_SENTENCE } from '../lib/escalateScope';
import { describe, expect, it } from 'vitest';
import {
  ACK_CAP,
  DRAWER_ESCALATE_TITLE,
  ESCALATE_CAP,
  drawerCanEscalate,
  drawerEscalateLabel,
  escalateConfirmText,
  pageCountsDrawerEscalate,
  pressPlan,
  writeWindowPlan,
} from './Alerts';
import type { AlertGroup } from '../lib/types';

const group = (over: Partial<AlertGroup>): AlertGroup =>
  ({
    id: 'g1',
    name: 'ET SCAN Test Detection A',
    kind: 'suricata',
    sev: 'high',
    count: 4,
    ackedCount: 0,
    escalatedCount: 0,
    verdict: 'true_positive',
    conf: 0.9,
    latest: '2m ago',
    inherited: false,
    events: [],
    ...over,
  }) as AlertGroup;

const planOf = (g: AlertGroup) => pressPlan([{ name: g.name, kind: g.kind }], [g], ESCALATE_CAP);
const inv = (over: Record<string, unknown> = {}) =>
  ({ kind: 'suricata', verdict: 'true_positive', status: 'complete', actions: [{}], fallback: false, ...over }) as never;

describe('the drawer button that opens a case for each pair of machines', () => {
  it('reads the count of one press', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 4 })))).toBe('Open cases for 4 alerts · last 24 hours');
    expect(drawerEscalateLabel(planOf(group({ count: 1 })))).toBe('Open 1 case · last 24 hours');
    // An alert that is already acknowledged or on a case gets no case.
    expect(drawerEscalateLabel(planOf(group({ count: 9, ackedCount: 3, escalatedCount: 2 })))).toBe(
      'Open cases for 6 alerts · last 24 hours',
    );
  });

  it('reads at most 25, the cap of one press', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 613 })))).toBe('Open cases for 25 alerts · last 24 hours');
  });

  it('says "at most" when the grid cannot count the handled alerts', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 7, ackedCount: null, escalatedCount: null })))).toBe(
      'Open cases for at most 7 alerts · last 24 hours',
    );
  });

  // NEGATIVE CONTROL: a press that opens no case offers no button.
  it('is absent when every alert is already handled', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 3, ackedCount: 3, escalatedCount: 3 })))).toBeNull();
  });

  // NEGATIVE CONTROL: with no count of the write, the label states no number.
  it('states no number when the count of the write is unknown', () => {
    expect(drawerEscalateLabel(null)).toBe('Open one case for each pair of machines · last 24 hours');
    expect(DRAWER_ESCALATE_TITLE).toBe(
      'Open one Security Onion case for each pair of machines and attach the alerts of this rule from the last 24 hours. ' +
        'One press takes at most 25 alerts.',
    );
  });

  // The server opens no case for an alert that a campaign holds. The button and
  // the confirm offered one (final review, pages 1).
  describe('a campaign holds the investigation of the row', () => {
    const campaign = { id: 7, title: '10.0.0.5 to web01', status: 'open', differs: false, decision: null } as never;

    it('plans no case for the one alert of the row, and names the campaign', () => {
      const plan = planOf(group({ name: 'ET X', count: 1, campaign }));
      expect(drawerEscalateLabel(plan)).toBeNull();
      expect(plan?.campaigns).toEqual([{ id: 7, title: '10.0.0.5 to web01' }]);
      expect(escalateConfirmText([{ name: 'ET X', kind: 'suricata' }], plan)).toEqual({
        lines: ['The campaign 10.0.0.5 to web01 holds the open alert of ET X.', 'soc-ai opens no case for it.'],
        details: [],
      });
    });

    it('says "at most" for more alerts, because the row does not count the held ones', () => {
      const plan = planOf(group({ name: 'ET X', count: 3, campaign }));
      expect(drawerEscalateLabel(plan)).toBe('Open cases for at most 3 alerts · last 24 hours');
      expect(escalateConfirmText([{ name: 'ET X', kind: 'suricata' }], plan).lines[0]).toMatch(/attach at most 3 of the 3 alerts of ET X\.$/);
    });

    it('NEGATIVE CONTROL: an inherited verdict is of another alert, so the press can open a case', () => {
      expect(drawerEscalateLabel(planOf(group({ count: 1, inherited: true, campaign })))).toBe('Open at most 1 case · last 24 hours');
    });

    it('NEGATIVE CONTROL: an acknowledge writes the alert that a campaign holds', () => {
      const g = group({ count: 1, campaign });
      expect(pressPlan([g], [g], ACK_CAP)).toMatchObject({ press: 1, held: 0, heldSome: false, campaigns: [] });
    });
  });

  it('does not show on a false positive verdict', () => {
    expect(drawerCanEscalate(inv())).toBe(true);
    expect(drawerCanEscalate(inv({ verdict: 'needs_more_info' }))).toBe(true);
    expect(drawerCanEscalate(inv({ verdict: 'false_positive' }))).toBe(false);
    // The rules from before stay: a hunt has no alert, and a settled investigation has its own button.
    expect(drawerCanEscalate(inv({ kind: 'hunt' }))).toBe(false);
    expect(drawerCanEscalate(inv({ actions: [] }))).toBe(false);
  });

  it('counts from the rows only when the page shows the window of the write with no filter', () => {
    expect(pageCountsDrawerEscalate({ range: '24h' })).toBe(true);
    // NEGATIVE CONTROL: another window, a filter or hidden rows count other alerts than the write.
    expect(pageCountsDrawerEscalate({ range: '7d' })).toBe(false);
    expect(pageCountsDrawerEscalate({ range: '24h', q: 'source.ip:192.0.2.10' })).toBe(false);
    expect(pageCountsDrawerEscalate({ range: '24h', hideAcked: true })).toBe(false);
    expect(pageCountsDrawerEscalate({ range: 'custom', from: '2026-11-21T00:00', to: '2026-11-22T00:00' })).toBe(false);
  });
});

describe('the confirm of the drawer escalate states the window of the write (walk Q4)', () => {
  const T = [{ name: 'GPL ATTACK_RESPONSE id check returned root', kind: 'suricata' as const }];
  const W = 'the last 24 hours';

  it('names the window when no read gives the count', () => {
    expect(escalateConfirmText(T, null, W)).toEqual({
      lines: [
        'Open one Security Onion case for each pair of machines and attach the alerts of GPL ATTACK_RESPONSE id check returned root in the last 24 hours.',
        'One press takes at most 25 alerts.',
      ],
      details: [JOIN_SENTENCE],
    });
  });

  it('names the window with the count of a read', () => {
    const g = group({ name: T[0].name, count: 3 });
    expect(escalateConfirmText(T, pressPlan(T, [g], ESCALATE_CAP), W)).toEqual({
      lines: [
        'Open one Security Onion case for each pair of machines and attach the 3 alerts of GPL ATTACK_RESPONSE id check returned root in the last 24 hours.',
      ],
      details: [JOIN_SENTENCE],
    });
  });

  it('says that the window holds no alert of the rule', () => {
    const plan = writeWindowPlan(T[0], { groups: [group({ name: 'Another rule' })], truncated: false, other_docs: 0 });
    expect(plan).not.toBeNull();
    expect(escalateConfirmText(T, plan, W).lines).toEqual([
      'No alert of GPL ATTACK_RESPONSE id check returned root fired in the last 24 hours.',
      'soc-ai opens no case.',
    ]);
  });

  // NEGATIVE CONTROL: a cut list can hide the rule, so it gives no count.
  it('gives no count when the read of the window is cut', () => {
    expect(writeWindowPlan(T[0], { groups: [], truncated: true, other_docs: 40 })).toBeNull();
  });

  // Panel 1.6.2, F4: the confirm said "No alert of X fired" while a cluster
  // did not answer. A count of a part of the grid is no count of the write.
  it('gives no count when a cluster did not answer the read of the window', () => {
    const incomplete = '1 of 2 clusters did not answer in full (sensor-b skipped)';
    const over = { truncated: false, other_docs: 0, incomplete };
    expect(writeWindowPlan(T[0], { groups: [], ...over })).toBeNull();
    expect(writeWindowPlan(T[0], { groups: [group({ name: T[0].name, count: 3 })], ...over })).toBeNull();
  });

  // NEGATIVE CONTROL: the bulk bar and the `e` key write under the window of
  // the page, and their confirm keeps its words.
  it('keeps the words of a confirm with no window', () => {
    expect(escalateConfirmText(T, null)).toEqual({
      lines: [
        'Open one Security Onion case for each pair of machines and attach the alerts of GPL ATTACK_RESPONSE id check returned root.',
        'One press takes at most 25 alerts.',
      ],
      details: [JOIN_SENTENCE],
    });
  });
});
