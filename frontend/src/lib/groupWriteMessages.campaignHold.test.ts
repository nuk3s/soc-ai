// Panel of 1.6.2, M8: the key e opened a case for each alert of a campaign. The
// server now leaves these alerts to the campaign, and the message says so. With
// no sentence it read "No alert of X waits for a case."
import { describe, expect, it } from 'vitest';
import type { EscalateGroupResult } from './api';
import { escalateManyToast, escalateMessage } from './groupWriteMessages';

const NOTE = 'Part of the campaign devbox against mainsrv. Decide on the campaign.';
const esc = (o: Partial<EscalateGroupResult>): EscalateGroupResult => ({
  escalated: 0,
  failed: 0,
  total: 0,
  capped: false,
  remaining: 0,
  campaigns: [{ id: 4, title: 'devbox against mainsrv', note: NOTE }],
  ...o,
});

describe('an escalate of alerts that a campaign holds', () => {
  it('names the campaign and the next step when the press opened no case', () => {
    expect(escalateMessage(esc({ campaign_held: 2 }), 'ET INFO Java')).toBe(
      `The 2 alerts of ET INFO Java are in a campaign. ${NOTE} soc-ai opened no case.`,
    );
  });

  it('names the campaign after the cases of the other alerts', () => {
    const r = esc({
      campaign_held: 1,
      escalated: 1,
      total: 1,
      cases: [{ id: 'case-1', url: null }],
    });
    expect(escalateMessage(r, 'ET INFO Java')).toBe(
      `soc-ai opened 1 case for ET INFO Java: case-1. 1 alert of ET INFO Java is in a campaign. ${NOTE}`,
    );
    // The press on many groups names it too.
    expect(escalateManyToast([{ name: 'ET INFO Java', result: r }]).message).toContain(NOTE);
  });

  it('says nothing of a campaign when none holds an alert', () => {
    expect(escalateMessage(esc({ campaigns: [] }), 'ET INFO Java')).toBe(
      'No alert of ET INFO Java waits for a case. soc-ai opened no case.',
    );
  });
});
