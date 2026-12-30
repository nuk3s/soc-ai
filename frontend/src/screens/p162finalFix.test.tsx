// The final repairs of the visual dogfood: texts that agree with the page they
// stand on, and with the rule of the code.
import { describe, expect, it } from 'vitest';
import { rowHelpNote } from '../components/KeyHelpOverlay';
import { actionConfirmText } from '../components/WaitingActions';
import { findingCitation } from '../lib/citations';
import { namedSentence, sessionTail, TIMELINE_ALERT_KEY } from '../lib/campaignWords';
import { ESCALATE_ONE_ALERT } from '../lib/escalateScope';
import { daysAgo, SCOPE_OPEN_LEADS } from '../lib/hostSituation';
import { promotedFindingSentence } from '../lib/leadWords';
import { ACTION_REOPEN, LEAD_LEGEND, TAB_CLOSED } from '../lib/tooltips';
import { findingWaitsText } from './HuntDetail';
import { HUNT_AGAIN_TITLE } from './Hunts';

describe('the note of the key sheet of Alerts (M5)', () => {
  it('states the rule of the code and sends nobody to another row', () => {
    expect(rowHelpNote).toBe(
      'Row shortcuts act on the highlighted alert group. On a button outside the row, a, e and Enter do not act on the row. ' +
        'The keys do not fire while you type in a field.',
    );
    // j moves the highlight, so the next press acted on another alert group.
    expect(rowHelpNote).not.toMatch(/press j/i);
  });
});

describe('one name for one thing', () => {
  it('counts events on the campaign page', () => {
    expect(sessionTail({ port: 22, documents: 14, firstAt: '2026-10-23T03:10:00Z', lastAt: '2026-10-23T03:40:00Z' })).toContain('22: 14 events');
    expect(namedSentence({ value: 'web-1', documents: 1, documentIds: [] })).toBe(
      'web-1: named in 1 event of the campaign. No stored event shows a target in a connection to it.',
    );
  });

  it('counts the alerts of a machine in the legend of the timeline', () => {
    expect(TIMELINE_ALERT_KEY).toBe('Alerts of a machine');
  });

  it('names a community id a connection', () => {
    const ref = findingCitation('1:abcDEF+/=');
    expect(ref).toMatchObject({
      label: 'Connection 1:abcDEF+/=',
      title: 'A community id. It names a connection, and no single event.',
    });
  });

  it('gives the open leads of a host the scope of each other page', () => {
    expect(SCOPE_OPEN_LEADS).toBe('at any age');
  });

  it('says that an investigation is in progress', () => {
    expect(
      promotedFindingSentence({ finding_ordinal: 0, promoted_by: 'analyst1', status: 'running' } as never),
    ).toContain('The investigation is in progress.');
  });
});

describe('the end of a lead (NY-06)', () => {
  it('names the close with an investigation, and no dismissal on Reopen', () => {
    expect(LEAD_LEGEND).toContain('Closed: an analyst dismissed the lead, or closed it with an investigation.');
    expect(TAB_CLOSED).toContain('Leads an analyst dismissed or closed with an investigation,');
    expect(ACTION_REOPEN).toBe('Put this lead back in the queue. The decision stays on the timeline.');
  });
});

describe('the time of a verdict in the Work box', () => {
  const now = Date.parse('2026-12-27T02:29:00Z');
  it('does not call the day before today', () => {
    expect(daysAgo('2026-12-26T10:50:08Z', now)).toBe('in the last 24 hours');
    expect(daysAgo('2026-12-27T01:00:00Z', now)).toBe('in the last 24 hours');
    expect(daysAgo('2026-12-25T10:50:08Z', now)).toBe('1 day ago');
    expect(daysAgo('2026-12-22T02:29:00Z', now)).toBe('5 days ago');
  });
});

describe('the cards of a page', () => {
  it('has the words of a hunt, and no batch, on Hunt again', () => {
    expect(HUNT_AGAIN_TITLE).toBe(
      'Hunt again with each selected objective. A few hunts start at once, and the others wait.',
    );
  });
});

describe('the escalate of one alert', () => {
  it('says that Security Onion also acknowledges the alert', () => {
    const mark = 'Security Onion marks the alert escalated and acknowledged.';
    expect(ESCALATE_ONE_ALERT).toBe(`Open one Security Onion case for this alert. ${mark}`);
    expect(actionConfirmText({ type: 'escalate', target: '', targetType: 'alert' } as never, 'ET Rule', null, 'idle')).toBe(
      `Open a Security Onion case for the alert of ET Rule. ${mark}`,
    );
  });
});

describe('what waits on the card of a finding', () => {
  const words = (verdict: string, pending: number, category?: string) =>
    findingWaitsText({ category } as never, verdict, pending);

  it('agrees with "What waits on you": a verdict that settles nothing waits', () => {
    expect(words('needs_more_info', 0)).toBe('The verdict waits on you');
    expect(words('inconclusive', 0)).toBe('The verdict waits on you');
  });

  it('NEGATIVE CONTROL: a settled verdict, an open action and an observation keep their words', () => {
    expect(words('true_positive', 0)).toBe('No action waits');
    expect(words('false_positive', 0)).toBe('No action waits');
    expect(words('needs_more_info', 2)).toBe('2 actions wait');
    expect(words('needs_more_info', 0, 'observation')).toBe('No action waits');
  });
});
