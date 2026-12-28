import { describe, expect, it } from 'vitest';

import {
  leadClosedWords,
  leadDismissedWords,
  leadReopenedWords,
  verdictAskSentence,
  verdictToDecide,
  HUNT_AGAIN_CLOSE,
  HUNT_AGAIN_WAITS,
  LEAD_OUTCOME_WORDS,
  agoWords,
  entityCountWords,
  huntAgainClose,
  huntAgainWords,
  huntRecordSentence,
  moreEntityWords,
  kindCount,
  leadHuntLabel,
  leadHuntResult,
  leadHuntSentence,
  leadRowSentence,
  leadPrimary,
  leadSeenSentence,
  leadStateSentence,
  leadWaitSentence,
  runTime,
  staleHuntSentence,
  stoppedHuntWords,
} from './leadWords';
import type { Lead } from './api';
import { ago } from './timeRange';

describe('entityCountWords (K6)', () => {
  it('counts hosts and accounts by name', () => {
    expect(entityCountWords([['host', '192.0.2.1']])).toBe('1 host');
    expect(entityCountWords([['host', 'a'], ['host', 'b']])).toBe('2 hosts');
    expect(entityCountWords([['host', 'a'], ['user', 'u']])).toBe('1 host and 1 account');
    expect(entityCountWords([['user', 'u']])).toBe('1 account');
  });

  // Negative control: the word "entity" never reaches the screen.
  it('never says entity', () => {
    expect(entityCountWords([])).toBe('0 hosts');
    expect(entityCountWords([['host', 'a'], ['user', 'u']])).not.toMatch(/entit/);
  });
});

describe('leadSeenSentence', () => {
  const obs = (kind: string, at: string) => ({ kind, born_at: at, observed_at: at, evidence: null });

  it('counts by type in the order the types appear, and names the account', () => {
    expect(
      leadSeenSentence({
        entities: [['user', 'domainadmin']],
        kinds: ['catalog_match'],
        observations: [
          obs('catalog_match', '2026-10-06T03:00:00Z'),
          obs('alert', '2026-10-06T01:00:00Z'),
          obs('catalog_match', '2026-10-06T00:30:00Z'),
        ],
      }),
    ).toBe('soc-ai saw 2 analytic matches and 1 triaged alert on the account domainadmin in 3 hours.');
  });

  it('names the machine and its address, and counts the other entities', () => {
    const lead = {
      entities: [['host', '192.0.2.33']],
      kinds: ['above_baseline'],
      observations: [obs('above_baseline', '2026-10-06T03:00:00Z')],
    };
    expect(leadSeenSentence(lead, 'adguard2')).toBe(
      'soc-ai saw 1 rate spike on adguard2 at 192.0.2.33 in 1 hour.',
    );
    expect(leadSeenSentence(lead)).toBe('soc-ai saw 1 rate spike on 192.0.2.33 in 1 hour.');
    expect(
      leadSeenSentence({ ...lead, entities: [['host', '192.0.2.33'], ['host', 'b'], ['user', 'u']] }),
    ).toBe('soc-ai saw 1 rate spike on 192.0.2.33 in 1 hour. The lead also names 1 host and 1 account.');
  });

  // Panel 1.6.2, L4: "in 1 hour" in the list and "in 2 days" on the page of
  // one lead. The time that soc-ai wrote the row is no time of an event.
  it('spans the events, and reads the record time only for an observation with no event time', () => {
    const lead = (observations: Parameters<typeof leadSeenSentence>[0]['observations']) => ({
      entities: [['host', '192.0.2.33']],
      kinds: ['alert'],
      observations,
    });
    const dated = { kind: 'alert', born_at: '2026-10-08T01:00:00Z', observed_at: '2026-10-06T01:00:00Z', evidence: null };
    expect(leadSeenSentence(lead([dated]))).toContain('in 1 hour.');
    const window = {
      kind: 'alert',
      born_at: '2026-10-08T01:00:00Z',
      observed_at: '2026-10-08T00:00:00Z',
      evidence: { first_seen: '2026-10-06T01:00:00Z', last_seen: '2026-10-06T04:00:00Z' },
    };
    expect(leadSeenSentence(lead([window]))).toContain('in 3 hours.');
    // CONTROL: with no event time the record time still counts.
    const bare = { ...dated, observed_at: null };
    expect(leadSeenSentence(lead([dated, bare]))).toContain('in 2 days.');
  });

  it('states one span on the row of the list and on the page', () => {
    const o = {
      kind: 'alert',
      born_at: '2026-10-08T01:00:00Z',
      observed_at: null,
      evidence: { first_seen: '2026-10-06T01:00:00Z', last_seen: '2026-10-06T06:00:00Z' },
    };
    const lead = { entities: [['host', '192.0.2.33']], kinds: ['alert'], observations: [o], status: 'open' } as unknown as Lead;
    expect(leadRowSentence(lead, leadHuntResult(lead))).toBe(leadSeenSentence(lead));
    expect(leadSeenSentence(lead)).toContain('in 5 hours.');
  });

  it('says what formed a lead whose observations are gone', () => {
    expect(
      leadSeenSentence({ entities: [['host', '192.0.2.1']], kinds: ['alert'], observations: [] }),
    ).toBe('This lead formed from triaged alerts on 192.0.2.1.');
  });

  // Negative control: a type the table does not name still counts.
  it('counts a type it does not know as observations', () => {
    expect(kindCount('new_thing', 2)).toBe('2 new thing observations');
    expect(kindCount('off_hours', 1)).toBe('1 off-hours sighting');
  });
});

describe('staleHuntSentence', () => {
  const NOW = Date.parse('2026-10-06T12:00:00Z');
  const hunt = { status: 'complete', started_at: '2026-09-19T12:00:00Z' };

  it('names the hunt age and the observations it could not see', () => {
    const obs = [
      { born_at: '2026-10-06T06:00:00Z' },
      { born_at: '2026-10-05T16:00:00Z' },
      { born_at: '2026-09-18T10:00:00Z' },
    ];
    expect(staleHuntSentence(hunt, obs, NOW)).toBe(
      'The hunt ran 17 days ago. 2 observations are newer than the hunt. Hunt again to read them.',
    );
    expect(staleHuntSentence(hunt, [obs[0]], NOW)).toBe(
      // Final review F15: "it" for one observation.
      'The hunt ran 17 days ago. 1 observation is newer than the hunt. Hunt again to read it.',
    );
  });

  // Negative controls: a hunt that saw every observation, a running hunt and
  // a lead with no hunt carry no warning.
  it('says nothing when the hunt is newer than every observation', () => {
    expect(staleHuntSentence(hunt, [{ born_at: '2026-09-18T10:00:00Z' }], NOW)).toBeNull();
    expect(
      staleHuntSentence({ ...hunt, status: 'running' }, [{ born_at: '2026-10-06T06:00:00Z' }], NOW),
    ).toBeNull();
    expect(staleHuntSentence(undefined, [{ born_at: '2026-10-06T06:00:00Z' }], NOW)).toBeNull();
  });
});

describe('agoWords', () => {
  const NOW = Date.parse('2026-10-06T12:00:00Z');
  it.each([
    ['2026-10-06T11:59:30Z', 'less than a minute ago'],
    ['2026-10-06T11:55:00Z', '5 minutes ago'],
    ['2026-10-06T06:00:00Z', '6 hours ago'],
    ['2026-09-19T12:00:00Z', '17 days ago'],
  ])('reads %s as %s', (iso, words) => {
    expect(agoWords(iso, NOW)).toBe(words);
  });

  // V1-H5: one hunt read "27 days ago" in the Hunt again confirm and "26d"
  // in the hunt row. The words now count whole units, the way ago() does.
  it.each([
    ['2026-09-09T23:00:00Z', '26 days ago', '26d ago'],
    ['2026-10-05T10:00:00Z', '1 day ago', '1d ago'],
    ['2026-10-06T10:31:00Z', '1 hour ago', '1h ago'],
    ['2026-10-06T11:58:31Z', '1 minute ago', '1m ago'],
  ])('reads %s as %s, the same count as ago()', (iso, words, short) => {
    expect(agoWords(iso, NOW)).toBe(words);
    expect(ago(iso, NOW)).toBe(short);
  });
});

// Round 3, H4: Lead 2 read "no answer" in the pill, in the found line and
// in the record. The lead page states the count alone.
describe('huntRecordSentence on a page that states the newest hunt', () => {
  it('states the count alone', () => {
    const h = (outcome: string) => ({ status: 'complete', outcome });
    expect(huntRecordSentence([h('no_answer'), h('clean'), h('no_answer')], { newest: false })).toBe(
      '0 of 3 hunts found a threat.',
    );
    // NEGATIVE CONTROL: the default keeps the sentence of the newest hunt.
    expect(huntRecordSentence([h('no_answer'), h('clean')])).toMatch(/^0 of 2 hunts found a threat\. The newest lead hunt /);
    expect(huntRecordSentence([h('no_answer')], { newest: false })).toBeNull();
  });
});

describe('huntRecordSentence', () => {
  const clean = { status: 'complete', outcome: 'clean' };
  const threat = { status: 'complete', outcome: 'threats' };

  // hunt-f9: Lead 2 read "The newest lead hunt found none." over a newest
  // hunt that gave no answer.
  it('names a newest hunt with no answer or with a gap', () => {
    const noAnswer = { status: 'complete', outcome: 'no_answer' };
    const gap = { status: 'complete', outcome: 'no_threat_gap' };
    expect(huntRecordSentence([noAnswer, clean, noAnswer])).toBe(
      '0 of 3 hunts found a threat. The newest lead hunt gave no answer.',
    );
    expect(huntRecordSentence([gap, clean])).toBe(
      '0 of 2 hunts found a threat. The newest lead hunt found no threat and reported a visibility gap.',
    );
    // Negative control: a clean newest hunt keeps "found none".
    expect(huntRecordSentence([clean, noAnswer])).toBe('0 of 2 hunts found a threat. The newest lead hunt found none.');
  });

  it('states the threat count and the newest answer', () => {
    expect(huntRecordSentence([clean, threat, threat, threat])).toBe(
      '3 of 4 hunts found a threat. The newest lead hunt found none.',
    );
    expect(huntRecordSentence([threat, clean])).toBe(
      '1 of 2 hunts found a threat. The newest lead hunt found a threat.',
    );
    expect(huntRecordSentence([{ status: 'running', outcome: '' }, threat])).toBe(
      '1 of 2 hunts found a threat. The newest lead hunt is running.',
    );
    expect(huntRecordSentence([{ status: 'complete', outcome: 'failed' }, clean])).toBe(
      '0 of 2 hunts found a threat. The newest lead hunt could not run.',
    );
  });

  it('counts a hunt that confirmed a threat through its finding investigations', () => {
    // Lead 18 on the range read "2 of 3 hunts found a threat. The newest
    // hunt found none." over a newest hunt that read "2 of 2 findings are
    // threats" (2026-10-07).
    const confirmed = { status: 'complete', outcome: 'threats_confirmed' };
    const refuted = { status: 'complete', outcome: 'no_threat_confirmed' };
    expect(huntRecordSentence([confirmed, threat, threat])).toBe(
      '3 of 3 hunts found a threat. The newest lead hunt confirmed a threat.',
    );
    expect(huntRecordSentence([refuted, threat])).toBe(
      '1 of 2 hunts found a threat. The newest lead hunt confirmed no threat.',
    );
    expect(huntRecordSentence([{ status: 'investigating', outcome: 'investigating' }, threat])).toBe(
      '1 of 2 hunts found a threat. The newest lead hunt investigates its findings.',
    );
  });

  // The hunt routes send the five public outcome keys, and the lead store
  // sends its own four codes. The record reads both through lib/labels.ts.
  it('reads the public outcome keys too', () => {
    const found = { status: 'complete', outcome: 'threat_found' };
    const none = { status: 'complete', outcome: 'no_threat' };
    expect(huntRecordSentence([none, found, threat])).toBe(
      '2 of 3 hunts found a threat. The newest lead hunt found none.',
    );
    expect(huntRecordSentence([{ status: 'complete', outcome: 'could_not_run' }, found])).toBe(
      '1 of 2 hunts found a threat. The newest lead hunt could not run.',
    );
    expect(huntRecordSentence([{ status: 'error', outcome: '' }, found])).toBe(
      '1 of 2 hunts found a threat. The newest lead hunt could not run.',
    );
  });

  // Negative control: one hunt states its own answer on its row.
  it('says nothing for fewer than two hunts', () => {
    expect(huntRecordSentence([threat])).toBeNull();
    expect(huntRecordSentence([])).toBeNull();
  });
});

describe('runTime', () => {
  it.each([
    [0, 'under 1 min'],
    [59, 'under 1 min'],
    [360, '6 min'],
    [453, '8 min'],
    [3600, '1 h'],
    [3900, '1 h 5 min'],
  ])('reads %i seconds as %s', (sec, words) => {
    expect(runTime(sec)).toBe(words);
  });
});

describe('leadHuntLabel', () => {
  const DONE = { status: 'complete', steps: 17, elapsed_sec: 360, threat_findings: 0 };

  it('names the type, the steps, the run time and the threat findings', () => {
    expect(leadHuntLabel(DONE)).toBe('Lead hunt · 17 steps · 6 min · 0 threat findings');
    expect(leadHuntLabel({ ...DONE, steps: 1, threat_findings: 1 })).toBe(
      'Lead hunt · 1 step · 6 min · 1 threat finding',
    );
  });

  it('says a running hunt runs and counts no finding', () => {
    expect(leadHuntLabel({ ...DONE, status: 'running', steps: 3 })).toBe(
      'Lead hunt · 3 steps · running',
    );
  });

  // Negative control: a hunt that did not complete has no threat count to state.
  it('states no threat count on a hunt that ended in error', () => {
    // The steps move to the outcome words of the row (dogfood 2026-11-17, b08).
    const label = leadHuntLabel({ ...DONE, status: 'error' });
    expect(label).toBe('Lead hunt · 6 min');
    expect(label).not.toContain('threat');
  });
});

// Dogfood 2026-11-17, b08: "14 steps · 3 min · Failed · Could not run" for a
// hunt that ran 14 steps and then stopped. "Could not run" is for a hunt
// with no step.
describe('a hunt that stopped after its steps', () => {
  it('states the stop and the steps', () => {
    expect(stoppedHuntWords({ status: 'error', steps: 14 })).toBe('Stopped with an error after 14 steps');
    expect(stoppedHuntWords({ status: 'cancelled', steps: 1 })).toBe('Cancelled after 1 step');
    expect(
      huntRecordSentence([
        { status: 'error', outcome: 'failed', steps: 14 },
        { status: 'error', outcome: 'failed', steps: 2 },
      ]),
    ).toBe('0 of 2 hunts found a threat. The newest lead hunt stopped with an error after 14 steps.');
    expect(
      leadHuntSentence({ hunts: [{ status: 'error', outcome: 'failed', started_at: null, steps: 14 }] }),
    ).toBe('The newest lead hunt stopped with an error after 14 steps.');
  });

  it('keeps "could not run" for a hunt with no step', () => {
    expect(stoppedHuntWords({ status: 'error', steps: 0 })).toBeNull();
    expect(stoppedHuntWords({ status: 'complete', steps: 9 })).toBeNull();
    expect(leadHuntSentence({ hunts: [{ status: 'error', outcome: 'failed', started_at: null, steps: 0 }] })).toBe(
      'The newest lead hunt could not run.',
    );
    expect(leadHuntLabel({ status: 'error', steps: 0, elapsed_sec: 360, threat_findings: 0 })).toBe(
      'Lead hunt · 0 steps · 6 min',
    );
  });
});

// Dogfood 2026-11-17, b05: the lead card on the host page read "found a
// threat" beside the pill "Closed. No threat confirmed.". The card and the
// lead page read one word map for one outcome code.
describe('one outcome sentence for a lead', () => {
  it('reads the verdict outcome in the card and on the page', () => {
    const lead = { hunt_id: 'h1', hunt_status: 'complete', hunt_outcome: 'no_threat_confirmed', hunt_threat_count: 0 };
    expect(leadHuntResult(lead)).toEqual({ key: 'no_threat', words: 'confirmed no threat' });
    expect(
      leadHuntSentence({ hunts: [{ status: 'complete', outcome: 'no_threat_confirmed', started_at: null }] }),
    ).toBe('The newest lead hunt confirmed no threat.');
    // The negative control: a confirmed threat stays a threat in both.
    expect(leadHuntResult({ ...lead, hunt_outcome: 'threats_confirmed', hunt_threat_count: 1 })).toEqual({
      key: 'threat',
      words: 'confirmed a threat',
    });
    expect(LEAD_OUTCOME_WORDS.threats_confirmed).toBe('confirmed a threat');
  });
});

// R3-I5 and R3 STE 20: the Hunt again confirm named no time and said nothing
// of the close that follows the new hunt.
describe('huntAgainWords', () => {
  const now = Date.parse('2026-10-19T12:00:00Z');
  it('states when the hunt on record ran and how long it took', () => {
    expect(
      huntAgainWords({ started_at: '2026-09-29T12:00:00Z', elapsed_sec: 1060 }, now),
    ).toEqual({ head: 'This lead has a hunt from 20 days ago.', run: 'That hunt ran 18 min.' });
  });

  it('states no time the record does not hold', () => {
    expect(huntAgainWords(null, now)).toEqual({ head: 'This lead has a hunt.', run: null });
    expect(huntAgainWords({ started_at: null, elapsed_sec: 0 }, now)).toEqual({
      head: 'This lead has a hunt.',
      run: null,
    });
    expect(HUNT_AGAIN_CLOSE).toBe(
      'soc-ai closes the lead when the new hunt finds no threat, or when every threat finding ' +
        'of the hunt that names a machine, an address, a user or a domain has a verdict.',
    );
  });

  // Walk of the range 2026-11-23, F3: the settle rule closes no lead that an
  // analyst reopened, and the confirm said that soc-ai closes it.
  it('states that a lead an analyst reopened waits on the analyst after the hunt', () => {
    expect(huntAgainClose({ analyst_decides: true })).toBe(HUNT_AGAIN_WAITS);
    expect(HUNT_AGAIN_WAITS).toBe(
      'After the new hunt, the lead waits on your decision. soc-ai does not close a lead that an ' +
        'analyst reopened.',
    );
    // Negative control: any other lead, and an older server, keep the close.
    expect(huntAgainClose({ analyst_decides: false })).toBe(HUNT_AGAIN_CLOSE);
    expect(huntAgainClose({})).toBe(HUNT_AGAIN_CLOSE);
  });
});

describe('moreEntityWords (R3 STE 7)', () => {
  it('puts "more" before the noun', () => {
    expect(moreEntityWords([['host', 'a']])).toBe('1 more host');
    expect(moreEntityWords([['host', 'a'], ['host', 'b']])).toBe('2 more hosts');
    expect(moreEntityWords([['user', 'u']])).toBe('1 more account');
    expect(moreEntityWords([['host', 'a'], ['host', 'b'], ['user', 'u']])).toBe(
      '3 more: 2 hosts and 1 account',
    );
  });
});

// F5 (production review 2026-11-12). The lead page gave the decision in
// pieces: a pill, a helper line about a hunt that had already run, two
// banners and a weight behind a toggle. One line now states what the hunt
// concluded and what the lead waits on.
describe('leadHuntSentence', () => {
  const NOW = Date.parse('2026-11-12T12:00:00Z');
  const hunt = (over: Record<string, unknown>) => ({
    status: 'complete',
    outcome: 'clean',
    started_at: '2026-10-04T12:00:00Z',
    ...over,
  });

  it('states when the newest hunt ran and what it found', () => {
    expect(leadHuntSentence({ hunts: [hunt({})] }, NOW)).toBe(
      'The newest lead hunt ran 39 days ago and found no threat.',
    );
    expect(leadHuntSentence({ hunts: [hunt({ outcome: 'threats' })] }, NOW)).toBe(
      'The newest lead hunt ran 39 days ago and found a threat.',
    );
    expect(leadHuntSentence({ hunts: [hunt({ outcome: 'threats_confirmed' })] }, NOW)).toBe(
      'The newest lead hunt ran 39 days ago and confirmed a threat.',
    );
    expect(leadHuntSentence({ hunts: [hunt({ outcome: 'gap' })] }, NOW)).toBe(
      'The newest lead hunt ran 39 days ago. It found no threat and reported a visibility gap.',
    );
  });

  it('states that no hunt ran', () => {
    expect(leadHuntSentence({ hunts: [] }, NOW)).toBe('No hunt ran on this lead.');
  });

  it('keeps an earlier threat beside a newer clean hunt', () => {
    expect(leadHuntSentence({ hunts: [hunt({})], hunt_threat_count: 1 }, NOW)).toBe(
      'The newest lead hunt ran 39 days ago and found no threat. An earlier hunt found a threat.',
    );
  });

  // Negative controls: a hunt with no result claims none.
  it('claims no result for a hunt that runs or that could not run', () => {
    expect(leadHuntSentence({ hunts: [hunt({ status: 'running', outcome: '' })] }, NOW)).toBe(
      'A hunt runs on this lead now.',
    );
    expect(leadHuntSentence({ hunts: [hunt({ status: 'investigating', outcome: 'threats' })] }, NOW)).toBe(
      'The newest lead hunt investigates its findings now.',
    );
    expect(leadHuntSentence({ hunts: [hunt({ status: 'error', outcome: 'failed' })] }, NOW)).toBe(
      'The newest lead hunt could not run.',
    );
    expect(leadHuntSentence({ hunts: [hunt({ outcome: 'no_answer' })] }, NOW)).toBe(
      'The newest lead hunt ran 39 days ago and gave no answer.',
    );
  });

  it('reads the lead record when the server names no hunt list', () => {
    expect(
      leadHuntSentence({ hunt_id: 'H', hunt_status: 'complete', hunt_outcome: 'clean' }, NOW),
    ).toBe('The newest lead hunt found no threat.');
    expect(leadHuntSentence({ hunt_id: null }, NOW)).toBe('No hunt ran on this lead.');
  });
});

// Round 3, H5: the lead page made Read hunt the primary of a lead whose hunt
// gave no answer, and the hunt page made Hunt again the primary. One function
// decides the primary of a lead from its state.
describe('leadPrimary', () => {
  it('asks for Hunt again when the newest hunt answered nothing', () => {
    for (const huntOutcome of ['no_answer', 'no_threat_gap', 'could_not_run']) {
      expect(leadPrimary({ state: 'hunted', huntOutcome })).toBe('hunt-again');
    }
  });

  it('NEGATIVE CONTROL: a hunt that answered makes Read hunt the primary', () => {
    for (const huntOutcome of ['threat_found', 'no_threat', 'suspicious', 'threats_confirmed', null]) {
      expect(leadPrimary({ state: 'hunted', huntOutcome })).toBe('read-hunt');
    }
  });

  it('puts the verdict question first, then a new lead, and nothing on a closed lead', () => {
    expect(leadPrimary({ state: 'hunted', verdictToDecide: true, huntOutcome: 'no_answer' })).toBe('close');
    expect(leadPrimary({ state: 'new' })).toBe('hunt');
    expect(leadPrimary({ state: 'new', queued: true })).toBeNull();
    expect(leadPrimary({ state: 'new', held: true })).toBeNull();
    // A campaign holds the lead: the analyst decides on the campaign, so the
    // primary opens it (D-21). With no decision to make, Read hunt stays.
    expect(leadPrimary({ state: 'hunted', held: true, campaignWaits: true, huntOutcome: 'no_answer' })).toBe('campaign');
    expect(leadPrimary({ state: 'hunted', held: true, huntOutcome: 'no_answer' })).toBe('read-hunt');
    for (const state of ['in_progress', 'dismissed', 'promoted', 'fleet_condition']) {
      expect(leadPrimary({ state })).toBeNull();
    }
  });

  it('names the acts of a hunted lead in the order of its buttons', () => {
    expect(leadWaitSentence({ state: 'hunted', primary: 'hunt-again' })).toBe(
      'The lead waits on your decision: hunt again or dismiss it.',
    );
    expect(leadWaitSentence({ state: 'hunted', primary: 'read-hunt' })).toBe(
      'The lead waits on your decision. Read the hunt, then dismiss the lead or hunt again.',
    );
  });
});

describe('leadWaitSentence', () => {
  it('names who holds the next move in each state', () => {
    expect(leadWaitSentence({ state: 'new' })).toBe(
      'The lead waits on your decision: hunt it or dismiss it.',
    );
    expect(leadWaitSentence({ state: 'new', queued: true })).toBe(
      'The lead waits on auto-hunt. Its hunt starts within a minute.',
    );
    // The demo starts no hunt, so it promises none.
    expect(leadWaitSentence({ state: 'new', queued: true, demo: true })).toBe(
      'The lead waits on auto-hunt. The demo starts no hunt.',
    );
    expect(leadWaitSentence({ state: 'in_progress' })).toBe('The lead waits on the hunt.');
    expect(leadWaitSentence({ state: 'hunted' })).toBe(
      'The lead waits on your decision: dismiss it or hunt again.',
    );
    expect(leadWaitSentence({ state: 'hunted', verdictToDecide: true })).toBe(
      'The lead waits on your decision: close it on the investigation or keep it open.',
    );
    expect(leadWaitSentence({ state: 'fleet_condition' })).toBe(
      'The lead is a fleet condition. It waits on no decision.',
    );
  });

  it('says a closed lead waits on nothing, and who closed it', () => {
    expect(leadWaitSentence({ state: 'dismissed' })).toBe(
      'An analyst dismissed the lead. It waits on nothing.',
    );
    expect(leadWaitSentence({ state: 'dismissed', closedBySocAi: true })).toBe(
      'soc-ai closed the lead. It waits on nothing.',
    );
    expect(leadWaitSentence({ state: 'promoted' })).toBe(
      'An investigation closed the lead. It waits on nothing.',
    );
    expect(leadWaitSentence({ state: 'promoted', closedBySocAi: true })).toBe(
      'soc-ai closed the lead. It waits on nothing.',
    );
  });

  // Round 3 part 2 (W4): the words follow the state of the campaign at read time.
  it('says that the campaign of a closed lead opened again, and the lead stays closed', () => {
    expect(leadWaitSentence({ state: 'dismissed', dismissedReason: 'campaign_closed', campaignReopened: true })).toBe(
      'soc-ai closed the lead: an analyst closed the campaign. The campaign opened again and waits on a decision. The lead stays closed.',
    );
    // NEGATIVE CONTROL: a campaign that stays closed keeps the words of before.
    expect(leadWaitSentence({ state: 'dismissed', dismissedReason: 'campaign_closed' })).toBe(
      'soc-ai closed the lead: an analyst closed the campaign. It waits on nothing.',
    );
  });
});

describe('leadStateSentence', () => {
  it('is the three sentences in order: seen, hunt, wait', () => {
    const NOW = Date.parse('2026-11-12T12:00:00Z');
    expect(
      leadStateSentence(
        {
          entities: [['host', '192.0.2.33']],
          kinds: ['above_baseline'],
          observations: [
            { kind: 'above_baseline', born_at: '2026-10-06T03:00:00Z', observed_at: '2026-10-06T03:00:00Z', evidence: null },
          ],
          hunts: [{ status: 'complete', outcome: 'clean', started_at: '2026-10-04T12:00:00Z' }],
        },
        { state: 'hunted', machineName: 'adguard2' },
        NOW,
      ),
    ).toBe(
      'soc-ai saw 1 rate spike on adguard2 at 192.0.2.33 in 1 hour. ' +
        'The newest lead hunt ran 39 days ago and found no threat. ' +
        'The lead waits on your decision: dismiss it or hunt again.',
    );
  });
});

// hunt-f2: the list route sends the verdict that an open lead waits on, and
// the detail route sends the findings and the decisions. One rule reads both.
describe('verdictToDecide on a list row', () => {
  const ask = {
    investigation_id: 'inv-f2',
    finding_ordinal: 1,
    promoted_by: 'avery',
    status: 'complete',
    verdict: 'true_positive',
    confidence: 0.75,
  };
  it('reads the verdict of the list route when the row has no findings', () => {
    expect(verdictToDecide({ status: 'hunting', verdict_to_decide: ask })).toBe(ask);
    expect(verdictAskSentence(ask)).toBe(
      "An investigation holds this lead's evidence. Verdict: true positive 0.75. Close the lead on this investigation?",
    );
  });
  it('NEGATIVE CONTROL: the findings of the detail route win, and a closed lead asks nothing', () => {
    expect(verdictToDecide({ status: 'hunting', promoted_findings: [], verdict_to_decide: ask })).toBeNull();
    expect(verdictToDecide({ status: 'promoted', verdict_to_decide: ask })).toBeNull();
    expect(verdictToDecide({ status: 'hunting', verdict_to_decide: null })).toBeNull();
  });
});

// Seams Y2: one helper states the receipt line of a lead decision, so the
// Leads tab, the lead page and Needs you use one sentence form.
describe('the receipt lines of a lead decision', () => {
  const AT = '2026-12-06T13:14:00Z';
  it('state who, what, and when in UTC', () => {
    expect(leadDismissedWords(23, 'benign_repeat', 'casey', AT)).toBe(
      'casey dismissed lead 23 at 2026-12-06 13:14 UTC. Reason: A benign repeat.',
    );
    expect(leadClosedWords(23, 'casey', AT)).toBe(
      'casey closed lead 23 on the verdict of its investigation at 2026-12-06 13:14 UTC.',
    );
    expect(leadReopenedWords(23, 'casey', AT)).toBe('casey reopened lead 23 at 2026-12-06 13:14 UTC.');
  });

  it('state a close by the hunt of the lead with its result, and no stored code', () => {
    expect(leadDismissedWords(23, 'hunt_clean', 'soc-ai', AT)).toBe(
      'soc-ai closed lead 23 at 2026-12-06 13:14 UTC. Its hunt found no threat.',
    );
  });

  it('NEGATIVE CONTROL: a record with no user, no time or no reason states none', () => {
    expect(leadDismissedWords(23, null, null, null)).toBe('You dismissed lead 23.');
    expect(leadDismissedWords(23, 'other', 'An analyst', AT)).toBe(
      'An analyst dismissed lead 23 at 2026-12-06 13:14 UTC. Reason: Other.',
    );
    expect(leadReopenedWords(23, undefined, undefined)).toBe('You reopened lead 23.');
  });
});
