// RU3d: the drawer button that opens one case for each alert of the detection
// reads "Open N cases" with the count of one press, at most 25, and it does
// not show on a false positive verdict. Walk 2026-11-23, Q4: the button and
// the confirm state the window of the write, the last 24 hours. The window
// showed only in the tooltip.
import { describe, expect, it } from 'vitest';
import {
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

describe('the drawer button that opens one case for each alert', () => {
  it('reads the count of one press', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 4 })))).toBe('Open 4 cases · last 24 hours');
    expect(drawerEscalateLabel(planOf(group({ count: 1 })))).toBe('Open 1 case · last 24 hours');
    // An alert that is already acknowledged or on a case gets no case.
    expect(drawerEscalateLabel(planOf(group({ count: 9, ackedCount: 3, escalatedCount: 2 })))).toBe(
      'Open 6 cases · last 24 hours',
    );
  });

  it('reads at most 25, the cap of one press', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 613 })))).toBe('Open 25 cases · last 24 hours');
  });

  it('says "at most" when the grid cannot count the handled alerts', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 7, ackedCount: null, escalatedCount: null })))).toBe(
      'Open at most 7 cases · last 24 hours',
    );
  });

  // NEGATIVE CONTROL: a press that opens no case offers no button.
  it('is absent when every alert is already handled', () => {
    expect(drawerEscalateLabel(planOf(group({ count: 3, ackedCount: 3, escalatedCount: 3 })))).toBeNull();
  });

  // NEGATIVE CONTROL: with no count of the write, the label states no number.
  it('states no number when the count of the write is unknown', () => {
    expect(drawerEscalateLabel(null)).toBe('Open cases · last 24 hours');
    expect(DRAWER_ESCALATE_TITLE).toBe(
      'Open one Security Onion case for each alert of this detection from the last 24 hours. ' +
        'One press opens at most 25 cases.',
    );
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
    expect(escalateConfirmText(T, null, W)).toBe(
      'Open one Security Onion case for each alert of GPL ATTACK_RESPONSE id check returned root in the last 24 hours. ' +
        'One press opens at most 25 cases.',
    );
  });

  it('names the window with the count of a read', () => {
    const g = group({ name: T[0].name, count: 3 });
    expect(escalateConfirmText(T, pressPlan(T, [g], ESCALATE_CAP), W)).toBe(
      'Open 3 Security Onion cases, one for each alert of GPL ATTACK_RESPONSE id check returned root in the last 24 hours.',
    );
  });

  it('says that the window holds no alert of the rule', () => {
    const plan = writeWindowPlan(T[0], { groups: [group({ name: 'Another rule' })], truncated: false, other_docs: 0 });
    expect(plan).not.toBeNull();
    expect(escalateConfirmText(T, plan, W)).toBe(
      'No alert of GPL ATTACK_RESPONSE id check returned root fired in the last 24 hours. soc-ai opens no case.',
    );
  });

  // NEGATIVE CONTROL: a cut list can hide the rule, so it gives no count.
  it('gives no count when the read of the window is cut', () => {
    expect(writeWindowPlan(T[0], { groups: [], truncated: true, other_docs: 40 })).toBeNull();
  });

  // NEGATIVE CONTROL: the bulk bar and the `e` key write under the window of
  // the page, and their confirm keeps its words.
  it('keeps the words of a confirm with no window', () => {
    expect(escalateConfirmText(T, null)).toBe(
      'Open one Security Onion case for each alert of GPL ATTACK_RESPONSE id check returned root. One press opens at most 25 cases.',
    );
  });
});
