// QU3 (usability study 2026-11-22, A3). "38 investigations wait on your
// decision" on the Dashboard opened the queue, and the sidebar badge "38"
// opened the Needs you view of the Investigations list. One count now opens
// one list: every decision line reads needsYouPartLink. A count in the sidebar
// is text of its entry and no link (panel 1.6.2, O13).
import { describe, expect, it } from 'vitest';
import type { NeedsYouCount } from './api';
import { needsYouLines, needsYouPartLink, needsYouReviewLine } from './needsYou';

const COUNT: NeedsYouCount = {
  leads_needing_decision: 1,
  campaigns: 2,
  unread_shadow_hits: 236,
  untriaged_groups: 9,
  needs_more_info: 1,
  pending_actions: 2,
  investigations_waiting: 3,
  decisions: 16,
  review: 236,
  total: 252,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
  rules_waiting: 1,
};

describe('needsYouPartLink', () => {
  it('opens the queue with the type filter of each decision part', () => {
    expect(needsYouPartLink('campaigns', COUNT)).toBe('/needs-you?type=campaign');
    expect(needsYouPartLink('investigations_waiting', COUNT)).toBe('/needs-you?type=investigation');
    expect(needsYouPartLink('leads_needing_decision', COUNT)).toBe('/needs-you?type=lead');
    expect(needsYouPartLink('untriaged_groups', COUNT)).toBe('/needs-you?type=alerts');
    expect(needsYouPartLink('rules_waiting', COUNT)).toBe('/needs-you?type=rule');
    // The two details of the investigations open the investigations of the queue.
    expect(needsYouPartLink('needs_more_info', COUNT)).toBe('/needs-you?type=investigation');
    expect(needsYouPartLink('pending_actions', COUNT)).toBe('/needs-you?type=investigation');
  });

  it('keeps the Hunts page for the review of shadow hits', () => {
    // NEGATIVE CONTROL. The unread hits are review work and no decision.
    expect(needsYouPartLink('unread_shadow_hits', COUNT)).toBe('/hunts?tab=analytics&hits=unread#analytic-hits');
    expect(needsYouReviewLine(COUNT)?.to).toBe('/hunts?tab=analytics&hits=unread#analytic-hits');
  });

  it('gives each decision line of the bell the link of its part', () => {
    const lines = needsYouLines(COUNT);
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      expect(line.to).toBe(needsYouPartLink(line.key, COUNT));
      expect(line.to.startsWith('/needs-you?type=')).toBe(true);
    }
  });
});
