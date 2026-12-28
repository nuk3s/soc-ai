// The first lines of the host page (dogfood 2026-10-19, R4-D7 and R4-D3).
// The hero said "Lead 6 waits on a decision. Its hunt found no threat." and
// then "1 more open lead names this host." The other lead was Lead 5, whose
// hunt found a threat. The page also had no line for 6 true-positive
// investigations of the machine.
import { describe, expect, it } from 'vitest';
import type { Lead } from './api';
import { investigationCountLine, investigationLines, leadLines, openLeads } from './hostSituation';
import { situationTarget } from '../components/HostHero';

const lead = (id: number, over: Partial<Lead> = {}): Lead => ({
  id,
  status: 'open',
  formed_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
  entities: [['host', '192.0.2.10']],
  kinds: ['alert'],
  weight_at_formation: 1,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const decided = (id: number, outcome: string, label: string, over: Partial<Lead> = {}) =>
  lead(id, { hunt_id: `h${id}`, hunt_status: 'complete', hunt_outcome: outcome, hunt_outcome_label: label, ...over });

// Skeptic round 4, objects-w1: a lead of a campaign waits on its campaign.
// The Hosts list and Needs you leave it out of the waiting leads, and the
// host page said "Lead 11 waits on a decision." in red.
describe('a lead of a campaign', () => {
  const CAMPAIGN = { id: 1, title: 'Campaign 1', status: 'open', stage: 'access' } as Lead['campaign'];

  it('states that the lead waits on its campaign, in the info tone, with a link to the campaign', () => {
    const held = decided(11, 'threat_found', 'Threat found', { status: 'hunting', campaign: CAMPAIGN });
    const [line] = leadLines([held]);
    expect(line).toMatchObject({ text: 'Lead 11 waits on campaign 1.', tone: 'info', to: '/campaigns/1' });
  });

  it('puts a lead that waits on a decision before a lead of a campaign', () => {
    const held = decided(11, 'threat_found', 'Threat found', { status: 'hunting', campaign: CAMPAIGN });
    const own = decided(4, 'clean', 'No threat found', { status: 'hunting' });
    expect(openLeads([held, own]).map((l) => l.id)).toEqual([4, 11]);
  });

  it('NEGATIVE CONTROL: the same lead with no campaign waits on a decision in red', () => {
    const own = decided(11, 'threat_found', 'Threat found', { status: 'hunting', campaign: null });
    expect(leadLines([own])[0]).toMatchObject({ text: 'Lead 11 waits on a decision. Its hunt found a threat.', tone: 'alarm' });
  });
});

describe('a new lead that waits on auto-hunt', () => {
  const queued = lead(8, { hunt_queued: true });

  it('states that its hunt starts within a minute on a live deployment', () => {
    expect(leadLines([queued])[0].text).toBe('Lead 8 is new. soc-ai starts its hunt within a minute.');
  });

  it('promises no hunt in the demo, in the words of the lead page', () => {
    expect(leadLines([queued], null, true)[0]).toMatchObject({
      text: 'Lead 8 waits on auto-hunt. The demo starts no hunt.',
      to: '/leads/8',
      tone: 'info',
    });
  });
});

describe('openLeads', () => {
  it('puts a lead whose hunt found a threat first', () => {
    const clean = decided(6, 'clean', 'No threat found');
    const threat = decided(5, 'threats', 'Threat found');
    expect(openLeads([clean, threat]).map((l) => l.id)).toEqual([5, 6]);
    const lines = leadLines([clean, threat]);
    expect(lines[0].text).toBe('Lead 5 waits on a decision. Its hunt found a threat.');
    expect(lines[0].tone).toBe('alarm');
  });

  it('reads a threat count on a lead with no outcome code', () => {
    // An older server sends the count and the label only.
    const clean = decided(8, '', 'No threat found', { hunt_outcome: null });
    const threat = decided(7, '', 'Threat found', { hunt_outcome: null, hunt_threat_count: 2 });
    expect(openLeads([clean, threat]).map((l) => l.id)).toEqual([7, 8]);
  });

  // Review of 2026-11-23. The server sends no_answer for a hunt that gave no
  // answer, where an older server sent the gap code for a hunt of visibility
  // gaps only. The lead then ranked with the clean leads.
  it('puts a lead whose hunt gave no answer before a hunt that could not run and a clean hunt', () => {
    const clean = decided(12, 'clean', 'No threat found');
    const failed = decided(11, 'failed', 'Could not run', { hunt_status: 'error' });
    const noAnswer = decided(10, 'no_answer', 'No answer');
    expect(openLeads([clean, failed, noAnswer]).map((l) => l.id)).toEqual([10, 11, 12]);
    expect(leadLines([clean, failed, noAnswer])[0].text).toBe(
      'Lead 10 waits on a decision. Its hunt gave no answer.',
    );
  });

  // NEGATIVE CONTROL: a threat still leads a lead whose hunt gave no answer.
  it('NEGATIVE CONTROL: keeps a threat before a hunt that gave no answer', () => {
    const noAnswer = decided(10, 'no_answer', 'No answer');
    const threat = decided(5, 'threats', 'Threat found');
    expect(openLeads([noAnswer, threat]).map((l) => l.id)).toEqual([5, 10]);
  });

  it('keeps the newest first among leads of one rank', () => {
    // NEGATIVE CONTROL: two clean leads keep the old order.
    expect(openLeads([decided(3, 'clean', 'No threat found'), decided(4, 'clean', 'No threat found')]).map((l) => l.id)).toEqual([4, 3]);
  });
});

describe('investigationLines', () => {
  it('says how many investigations reached a true positive, over all time', () => {
    const lines = investigationLines(7, 6, '/investigations?entity=agent%3Aea2d&range=all');
    expect(lines).toEqual([
      {
        text: '6 investigations of this host reached a true positive verdict.',
        to: '/investigations?entity=agent%3Aea2d&range=all',
        tone: 'alarm',
        scope: 'at any age',
        count: 6,
      },
    ]);
  });

  // Round 3 part 2 (W2): the true positives that the earlier close of a
  // reopened campaign covered are a neutral line to the campaign.
  it('states the true positives that the close of a reopened campaign covered as a neutral line', () => {
    const parts = {
      total: 30,
      waiting: 2,
      decided: 0,
      authorized: 0,
      superseded: 0,
      other: 0,
      campaigns: [],
      earlier: 28,
      earlierCampaigns: [
        { id: 2, title: 'actor-a against web-1', investigations: 28, decision: 'closed', decidedAt: '2026-11-15T01:01:12Z' },
      ],
    };
    const lines = investigationLines(40, 30, '/investigations?entity=ip%3Am1&range=all', parts);
    expect(lines.map((l) => [l.text, l.tone, l.to])).toEqual([
      ['2 true positive investigations of this host wait.', 'alarm', '/investigations?entity=ip%3Am1&range=all&verdict=true_positive&waits=true'],
      [
        '28 true positive investigations of this host are in a campaign that opened again. The close of 2026-11-15 covered them.',
        'info',
        '/campaigns/2',
      ],
    ]);
  });

  // Review 2026-12-05, objects-2: machine 10.99.0.40 read "1 true positive
  // waits on you" on Hosts and "8 true positive investigations of this host
  // wait." on its page. 7 of the 8 were in campaign 1, which waits on a
  // decision, and Needs you lists the campaign. The line now reads Needs you.
  it('states the count of Needs you, and the true positives that wait on a campaign apart', () => {
    const parts = {
      total: 12,
      waiting: 8,
      decided: 0,
      authorized: 0,
      superseded: 3,
      other: 0,
      handled: 1,
      campaigns: [],
      waitingInCampaign: 7,
      waitingCampaigns: [{ id: 1, title: '10.99.0.40 against 10.99.0.50 and 10.99.0.30', investigations: 7 }],
    };
    const lines = investigationLines(20, 12, '/investigations?entity=ip%3A10.99.0.40&range=all', parts);
    expect(lines.map((l) => [l.text, l.to])).toEqual([
      [
        '1 true positive investigation of this host waits on you.',
        '/investigations?entity=ip%3A10.99.0.40&range=all&view=needs_you&verdict=true_positive',
      ],
      ['7 true positive investigations of this host are in campaign 1. The campaign waits on your decision.', '/campaigns/1'],
    ]);
    // 10.99.0.30: the Hosts row shows no true positive that waits on you, so
    // the page states none either. Its two wait on the campaign.
    const target = investigationLines(5, 3, '/x', { ...parts, waiting: 2, waitingInCampaign: 2 });
    expect(target.map((l) => l.text)).toEqual([
      '2 true positive investigations of this host are in campaign 1. The campaign waits on your decision.',
    ]);
    // NEGATIVE CONTROL: two campaigns open the list of campaigns that wait.
    const two = investigationLines(5, 3, '/x', {
      ...parts,
      waiting: 3,
      waitingInCampaign: 3,
      waitingCampaigns: [
        { id: 1, title: 'a', investigations: 2 },
        { id: 2, title: 'b', investigations: 1 },
      ],
    });
    expect(two.map((l) => [l.text, l.to])).toEqual([
      ['3 true positive investigations of this host are in 2 campaigns. Each campaign waits on your decision.', '/campaigns?decision=waits'],
    ]);
  });

  // Walk 3, objects-x3: 10.99.0.50 is no party of campaign 1, but a true
  // positive that names it waits on the campaign. The page said the campaign
  // waits, and the campaign page said that the machine is not a party.
  it('says that the machine is not a party of the campaign that holds its true positive', () => {
    const parts = {
      total: 1,
      waiting: 1,
      decided: 0,
      authorized: 0,
      superseded: 0,
      other: 0,
      handled: 0,
      campaigns: [],
      waitingInCampaign: 1,
      waitingCampaigns: [{ id: 1, title: 'c', investigations: 1 }],
    };
    expect(investigationLines(1, 1, '/x', parts, new Set<number>()).map((l) => l.text)).toEqual([
      '1 true positive investigation of this host is in campaign 1. The campaign waits on your decision. ' +
        'This machine is not a party of the campaign.',
    ]);
    // NEGATIVE CONTROL: a party, and a page with no party read, get no such sentence.
    for (const parties of [new Set([1]), null]) {
      expect(investigationLines(1, 1, '/x', parts, parties)[0].text).not.toMatch(/not a party/);
    }
  });

  // Round "decide once" (DC5): the line splits by the parts of the true positives.
  it('splits the line: the ones that wait as an alarm, the decided ones as a neutral line to the campaign', () => {
    const parts = {
      total: 51,
      waiting: 3,
      decided: 46,
      authorized: 0,
      superseded: 2,
      other: 0,
      campaigns: [{ id: 2, title: 'actor-a against web-1', state: 'closed', investigations: 46 }],
    };
    expect(investigationLines(139, 51, '/investigations?entity=ip%3Am1&range=all', parts)).toEqual([
      {
        text: '3 true positive investigations of this host wait.',
        to: '/investigations?entity=ip%3Am1&range=all&verdict=true_positive&waits=true',
        tone: 'alarm',
        scope: 'at any age',
        count: 3,
      },
      {
        text: '46 true positive investigations of this host are in a decided campaign.',
        to: '/campaigns/2',
        tone: 'info',
        count: 1,
        scope: 'at any age',
      },
    ]);
    // NEGATIVE CONTROL: nothing waits, so no line is an alarm.
    const quiet = investigationLines(139, 51, '/x', { ...parts, waiting: 0, decided: 49 });
    expect(quiet.map((l) => l.tone)).toEqual(['info']);
  });

  it('adds no line when no investigation reached a true positive', () => {
    // NEGATIVE CONTROL: the block below the hero carries the count.
    expect(investigationLines(7, 0, '/x')).toEqual([]);
    expect(investigationLines(0, 0, '/x')).toEqual([]);
  });
});

// Walk O17: 10.20.30.42 read "Lead 9 waits on a decision. Its hunt found a
// threat." and nothing more. Its 2 true-positive investigations of all time
// were missing, though none of them waits. The Work row with no line states
// them; a lead line hid them.
describe('investigationCountLine', () => {
  const parts = (waiting: number, over = {}) => ({
    total: 2,
    waiting,
    decided: 0,
    authorized: 2 - waiting,
    superseded: 0,
    other: 0,
    campaigns: [],
    ...over,
  });

  it('states the investigations of all time when no true positive waits', () => {
    expect(investigationCountLine(2, 2, '/inv', parts(0))).toEqual({
      text: '2 investigations name this machine. 2 reached a true positive verdict, and none of them waits.',
      to: '/inv',
      tone: 'info',
      scope: 'at any age',
      count: 2,
    });
    expect(investigationCountLine(1, 1, '/inv', parts(0, { total: 1 }))?.text).toBe(
      '1 investigation names this machine. 1 reached a true positive verdict, and it does not wait.',
    );
    expect(investigationCountLine(4, 0, '/inv', null)?.text).toBe(
      '4 investigations name this machine. None reached a true positive verdict.',
    );
  });

  // NEGATIVE CONTROLS: a true positive that waits has its alarm line, with
  // the parts or without them, and no investigation gives no line.
  it('gives no line when a true positive waits, or with no investigation', () => {
    expect(investigationCountLine(2, 2, '/inv', parts(1))).toBeNull();
    expect(investigationCountLine(2, 2, '/inv', null)).toBeNull();
    expect(investigationCountLine(0, 0, '/inv', null)).toBeNull();
  });
});

// Seams Y7: the line "1 true positive investigation of this host waits on
// you." had the link "Open the investigations". The line carries the count
// of the list that its link opens, so the link names one item.
describe('the link words of a situation line', () => {
  const parts = {
    total: 12,
    waiting: 1,
    decided: 0,
    authorized: 0,
    superseded: 0,
    other: 0,
    handled: 0,
    campaigns: [],
    waitingInCampaign: 0,
    waitingCampaigns: [],
  };
  it('names one investigation for a count of one', () => {
    const [line] = investigationLines(12, 1, '/investigations?entity=ip%3A10.99.0.30&range=all', parts);
    expect(line.text).toBe('1 true positive investigation of this host waits on you.');
    expect(situationTarget(line.to!, line.count)).toBe('Open the investigation');
    const count = investigationCountLine(1, 0, '/investigations?entity=ip%3A10.99.0.30&range=all');
    expect(situationTarget(count!.to!, count!.count)).toBe('Open the investigation');
    const [old] = investigationLines(3, 1, '/investigations?entity=ip%3A10.99.0.30&range=all');
    expect(situationTarget(old.to!, old.count)).toBe('Open the investigation');
  });

  it('NEGATIVE CONTROL: a count of two or more keeps the plural', () => {
    const [line] = investigationLines(12, 3, '/investigations?entity=ip%3A10.99.0.30&range=all', { ...parts, waiting: 3 });
    expect(line.text).toBe('3 true positive investigations of this host wait on you.');
    expect(situationTarget(line.to!, line.count)).toBe('Open the investigations');
    expect(situationTarget('/campaigns?decision=waits', 2)).toBe('Open the campaigns');
    expect(situationTarget('/campaigns?decision=waits', 1)).toBe('Open the campaign');
    // A link to one object names one object whatever the count.
    expect(situationTarget('/investigation/abc')).toBe('Open the investigation');
  });
});
