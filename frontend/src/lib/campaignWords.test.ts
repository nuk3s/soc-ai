import { describe, expect, it } from 'vitest';
import type { CampaignBeyondMachine, CampaignEvidence, CampaignLink } from './api';
import {
  campaignAlertsWords,
  detailWithoutStage,
  JOIN_LABEL,
  LINK_LABEL,
  LINK_ORDER,
  STAGE_LABEL,
  STAGE_ORDER,
  STATUS_LABEL,
  TIER_LABEL,
  acknowledgedSentence,
  alertsOfRules,
  authorizationSentence,
  beyondReasonWords,
  coverageSentence,
  detectionSentence,
  eventsFactRows,
  factText,
  falsePositiveSentence,
  artifactWords,
  linkPieces,
  linkSentence,
  moreWords,
  namedSentence,
  otherAlertsSentence,
  partyName,
  provedWords,
  recordsSentence,
  sessionTail,
  stageLabel,
  timelineNote,
} from './campaignWords';
import { UNKNOWN } from '../components/Kpi';
import { EVENTS } from '../test/campaign';

const EVIDENCE: CampaignEvidence = {
  memberRunId: 'run-a1',
  machineKey: 'agent:actor-a',
  machineName: 'actor-a',
  artifact: 'CVE-2026-0001',
  communityId: '1:abc=',
  documentIds: ['doc-1'],
};

const member = (link: CampaignLink, evidence: Partial<CampaignEvidence> = {}) => ({
  link,
  evidence: { ...EVIDENCE, ...evidence },
});

describe('the label maps', () => {
  it('names each value of the vocabulary', () => {
    expect(STAGE_ORDER.map((s) => STAGE_LABEL[s])).toEqual([
      'Reconnaissance',
      'Attempt',
      'Access',
      'Action on the target',
      'Movement beyond the target',
    ]);
    expect(LINK_ORDER.map((l) => LINK_LABEL[l])).toEqual([
      'First confirmed attack',
      'Same connection',
      'Same attacking machine',
      'Same rule, CVE or request',
      'Same records',
      'The target then acted',
      'Named by the finding',
      'Included by an analyst',
    ]);
    expect(JOIN_LABEL).toEqual({ agent: 'agent report', dhcp: 'DHCP lease', network: 'network record' });
    expect(TIER_LABEL.scheduled_hunt).toBe('Scheduled hunt');
    expect(TIER_LABEL.lead_hunt).toBe('Lead hunt');
    expect(STATUS_LABEL.open).toBe('Open');
    expect(STATUS_LABEL.ended).toBe('Ended');
    expect(STATUS_LABEL.withdrawn).toBe('Withdrawn');
  });

  // NEGATIVE CONTROL: a value off the map reads as its own word.
  it('reads a new value as its own word', () => {
    expect(stageLabel('exfiltration' as never)).toBe('exfiltration');
  });
});

describe('linkSentence', () => {
  it('states the seed', () => {
    expect(linkSentence(member('seed'))).toBe(
      'This investigation is the first confirmed attack. It started the campaign.',
    );
  });

  it('states the shared connection, with its id in the hover', () => {
    expect(linkSentence(member('session'))).toBe(
      'This investigation shares a connection with another investigation of the campaign.',
    );
    // W5: the id of the connection and the id of the other investigation
    // are in the hover and behind the link, never in the words.
    const p = linkPieces(member('session'));
    expect(p.title).toBe('Connection 1:abc=');
    expect(p.other).toEqual({ runId: 'run-a1', words: 'another investigation of the campaign' });
  });

  it('names the other investigation by its label when the label is known', () => {
    const labels = { 'run-a1': 'ET EXPLOIT Example Upload Request' };
    expect(linkSentence(member('session'), {}, labels)).toBe(
      'This investigation shares a connection with the investigation "ET EXPLOIT Example Upload Request".',
    );
    expect(linkSentence(member('actor'), {}, labels)).toContain(
      'of the investigation "ET EXPLOIT Example Upload Request".',
    );
    // An investigation that is not in the list reads in words. Its id is
    // behind the link (W5).
    expect(linkSentence(member('session'), {}, { other: 'x' })).toContain(
      'with another investigation of the campaign.',
    );
    expect(linkSentence(member('session'), {}, { other: 'x' })).not.toContain('run-a1');
  });

  it('states the same attacking machine and its nearest investigation', () => {
    expect(linkSentence(member('actor'))).toBe(
      'The attacking machine actor-a is the source of this investigation and of another investigation of the campaign.',
    );
  });

  it('states the shared artifact', () => {
    expect(linkSentence(member('artifact'))).toBe(
      'This investigation shares CVE-2026-0001 with another investigation of the campaign.',
    );
    // W5: the prefix of the engine reads as words.
    expect(artifactWords('rule: ET EXPLOIT Example Request')).toBe('the rule ET EXPLOIT Example Request');
    expect(artifactWords('cve: CVE-2026-0001')).toBe('the vulnerability CVE-2026-0001');
    expect(artifactWords('http: POST /index.php')).toBe('the web request POST /index.php');
    // NEGATIVE CONTROL: no evidence states that the fact is unknown.
    expect(artifactWords(null)).toBe(UNKNOWN);
  });

  it('states the same records', () => {
    expect(linkSentence(member('documents'))).toBe(
      'Each record that this investigation cites is between machines of the campaign.',
    );
  });

  it('states that the target then acted', () => {
    expect(linkSentence(member('target_source', { machineName: 'web-1' }))).toBe(
      'web-1 is a target of the campaign. Then web-1 acted as the source of this investigation.',
    );
  });

  it('states the machines that a finding names', () => {
    const m = member('named_pair', { machineName: 'actor-a', memberRunId: 'r1' });
    expect(linkSentence(m, {}, { r1: 'File read on web-1' })).toBe(
      'The finding names actor-a and the target, and it cites no single record. The investigation "File read on web-1" proves an attack of actor-a on that target.',
    );
  });

  it('states an investigation that an analyst joined', () => {
    const m = member('included', { memberRunId: 'r1' });
    expect(linkSentence(m, {}, { r1: 'File read on web-1' })).toBe(
      'An analyst included this investigation in the campaign of the investigation "File read on web-1".',
    );
  });

  it('reads the machine name when the evidence names no machine', () => {
    const m = member('actor', { machineName: null, machineKey: 'agent:actor-b' });
    expect(linkSentence(m, { 'agent:actor-b': 'actor-b' })).toBe(
      'The attacking machine actor-b is the source of this investigation and of another investigation of the campaign.',
    );
    // NEGATIVE CONTROL: with no machine name, the key stands.
    expect(linkSentence(m)).toBe(
      'The attacking machine agent:actor-b is the source of this investigation and of another investigation of the campaign.',
    );
  });
});

describe('coverageSentence', () => {
  it('states the agent', () => {
    expect(coverageSentence({ hasAgent: true })).toBe('This machine has an agent.');
  });

  it('states what soc-ai cannot read without an agent', () => {
    expect(coverageSentence({ hasAgent: false })).toBe(
      'This machine has no agent. soc-ai cannot read processes or files on it.',
    );
  });
});

describe('detectionSentence', () => {
  it('states the tier and the time to the verdict', () => {
    expect(detectionSentence({ tier: 'alert', seconds: 199 })).toBe(
      'Alert saw it first. The verdict came 3m 19s after the event.',
    );
    expect(detectionSentence({ tier: 'lead_hunt', seconds: 7200 })).toBe(
      'Lead hunt saw it first. The verdict came 2h 00m after the event.',
    );
  });

  // NEGATIVE CONTROL: no span on record states no span.
  it('states the tier alone with no span', () => {
    expect(detectionSentence({ tier: 'analytic', seconds: null })).toBe('Analytic saw it first.');
  });
});

describe('the section sentences', () => {
  it('states an active authorization and another state', () => {
    const a = { id: 1, label: 'Red team test', state: 'active', expiresAt: '2026-11-20T09:00:00Z', memberRuns: 4 };
    expect(authorizationSentence(a, 6)).toBe(
      'The authorization Red team test covers 4 of the 6 investigations. It expires 2026-11-20 09:00 UTC.',
    );
    expect(authorizationSentence({ ...a, memberRuns: 1 }, 1)).toBe(
      'The authorization Red team test covers 1 of the 1 investigation. It expires 2026-11-20 09:00 UTC.',
    );
    expect(authorizationSentence({ ...a, state: 'expired' }, 6)).toBe(
      'The authorization Red team test expired 2026-11-20 09:00 UTC. 4 investigations keep its mark.',
    );
  });

  // Usability study 2026-11-22, C1: the page said "It expires 2026-12-01" in
  // the decision bar and "The authorization ... is expired." five lines lower.
  it('names an expired record as the earlier one, with its end and the investigations that keep the mark', () => {
    const a = { id: 1, label: 'Red team test', state: 'expired', expiresAt: '2026-11-20T09:00:00Z', memberRuns: 24 };
    expect(authorizationSentence(a, 54, { label: 'Red team test', state: 'active' })).toBe(
      'An earlier authorization has the same name, Red team test. It expired 2026-11-20 09:00 UTC. 24 investigations keep its mark.',
    );
    expect(authorizationSentence({ ...a, memberRuns: 1 }, 54, { label: 'Autumn test', state: 'active' })).toBe(
      'The earlier authorization Red team test expired 2026-11-20 09:00 UTC. 1 investigation keeps its mark.',
    );
    // No sentence of an expired record reads as a record in force.
    for (const own of [{ label: 'Red team test', state: 'active' as const }, null]) {
      expect(authorizationSentence(a, 54, own)).not.toMatch(/It expires|is expired|covers/);
    }
    // NEGATIVE CONTROL: with no authorization in force on the campaign, the
    // record is not "earlier". A revoked record keeps no mark.
    expect(authorizationSentence(a, 54, null)).toBe(
      'The authorization Red team test expired 2026-11-20 09:00 UTC. 24 investigations keep its mark.',
    );
    expect(authorizationSentence(a, 54, { label: 'Red team test', state: 'expired' })).toBe(
      'The authorization Red team test expired 2026-11-20 09:00 UTC. 24 investigations keep its mark.',
    );
    expect(authorizationSentence({ ...a, state: 'revoked' }, 54, { label: 'Red team test', state: 'active' })).toBe(
      'The authorization Red team test is revoked.',
    );
  });

  // Production 2026-11-19: the campaign record and a stored record with a
  // rule list had one name. The page read "53 investigations inside" until
  // 12-01 beside "covers 24 of the 54 investigations" until 11-20.
  it('names a stored record as the earlier one when the campaign holds its own authorization', () => {
    const a = { id: 1, label: 'Red team test', state: 'active', expiresAt: '2026-11-20T09:00:00Z', memberRuns: 4 };
    expect(authorizationSentence(a, 6, { label: 'Red team test', state: 'active' })).toBe(
      'An earlier authorization has the same name, Red team test. It lists rules and covers 4 of the 6 investigations. It expires 2026-11-20 09:00 UTC.',
    );
    expect(authorizationSentence(a, 6, { label: 'Autumn test', state: 'active' })).toBe(
      'The earlier authorization Red team test lists rules and covers 4 of the 6 investigations. It expires 2026-11-20 09:00 UTC.',
    );
    // NEGATIVE CONTROL: with no authorization on the campaign, and with one
    // that is no longer in force, the line reads as before.
    const plain = 'The authorization Red team test covers 4 of the 6 investigations. It expires 2026-11-20 09:00 UTC.';
    expect(authorizationSentence(a, 6, null)).toBe(plain);
    expect(authorizationSentence(a, 6, { label: 'Red team test', state: 'revoked' })).toBe(plain);
    expect(authorizationSentence(a, 6, { label: 'Red team test', state: 'expired' })).toBe(plain);
  });

  it('states a session after the two names', () => {
    const s = { port: 22, documents: 14, firstAt: '2026-10-23T03:10:00Z', lastAt: '2026-10-23T03:40:00Z' };
    expect(sessionTail(s)).toBe(' port 22: 14 events, 2026-10-23 03:10 to 03:40 UTC.');
    // NEGATIVE CONTROL: no port states no port.
    expect(sessionTail({ ...s, port: null, documents: 1 })).toBe(
      ': 1 event, 2026-10-23 03:10 to 03:40 UTC.',
    );
  });

  it('states a named host', () => {
    expect(namedSentence({ value: 'cdn.example.test', documents: 3, documentIds: [] })).toBe(
      'cdn.example.test: named in 3 events of the campaign. No stored event shows a target in a connection to it.',
    );
  });

  it('states the alerts from a target that soc-ai judged false positive', () => {
    expect(falsePositiveSentence(1041)).toBe(
      'soc-ai judged 1,041 alerts from a target as false positive. They are no part of the campaign.',
    );
    expect(falsePositiveSentence(1)).toBe(
      'soc-ai judged 1 alert from a target as false positive. It is no part of the campaign.',
    );
    expect(falsePositiveSentence(0)).toBe('');
  });

  it('names a machine and the rest of a list', () => {
    expect(partyName({ machineKey: 'agent:x', name: 'web-1', address: '192.0.2.10' })).toBe('web-1');
    expect(partyName({ machineKey: 'agent:x', name: null, address: '192.0.2.10' })).toBe('192.0.2.10');
    expect(partyName({ machineKey: 'agent:x', name: ' ', addresses: [] })).toBe('agent:x');
    expect(moreWords(4)).toBe('and 4 more');
    expect(moreWords(0)).toBe('');
  });
});

describe('the event words', () => {
  it('states the alerts of an arrow, the other alerts and the records', () => {
    expect(alertsOfRules(1072, 3)).toBe('1,072 alerts of 3 rules');
    expect(alertsOfRules(1, 1)).toBe('1 alert of 1 rule');
    expect(otherAlertsSentence(12)).toBe('soc-ai did not confirm 12 other alerts between these machines.');
    expect(otherAlertsSentence(1)).toBe('soc-ai did not confirm 1 other alert between these machines.');
    // NEGATIVE CONTROL: no other alert states nothing.
    expect(otherAlertsSentence(0)).toBe('');
    expect(recordsSentence(1840)).toBe('1,840 grid records between the two machines.');
    expect(provedWords('action')).toBe('soc-ai proved: Action on the target');
  });

  it('states the facts of the grid and of the stored events, one labeled line each', () => {
    const rows = (e: Parameters<typeof eventsFactRows>[0]) => eventsFactRows(e).map((r) => [r.label, factText(r)]);
    expect(rows(EVENTS)).toEqual([
      ['Confirmed alerts', '47 alerts of 3 rules'],
      ['Not confirmed', '12 alerts of 2 other rules'],
      ['Grid records', '1,840 records between the machines'],
    ]);
    expect(rows({ ...EVENTS, alerts: 1, rules: 1, findings: 2, records: 1, pairs: [] })).toEqual([
      ['Confirmed alerts', '1 alert of 1 rule'],
      ['Grid records', '1 record between the machines'],
    ]);
    expect(rows({ ...EVENTS, source: 'stored', alerts: 1200, records: null })).toEqual([
      ['Alert events', '1,200 alert events that the investigations hold'],
    ]);
    expect(rows({ ...EVENTS, source: 'stored', alerts: 1, findings: 0 })).toEqual([
      ['Alert events', '1 alert event that the investigations hold'],
    ]);
    // The counts and the times are data: the page sets them in mono.
    const confirmed = eventsFactRows(EVENTS)[0];
    expect(confirmed.parts.filter((p) => p.data).map((p) => p.text)).toEqual(['47', '3']);
    // NEGATIVE CONTROL: no events, or a source of none, states no facts.
    expect(eventsFactRows(undefined)).toEqual([]);
    expect(eventsFactRows({ ...EVENTS, source: 'none' })).toEqual([]);
  });

  it('states the line above the timeline for each source', () => {
    expect(timelineNote('grid')).toBe(
      'The marks count the alerts of the grid. Times are in UTC. Drag across the chart to zoom in.',
    );
    expect(timelineNote('stored')).toBe(
      'soc-ai could not read the grid. The marks count the alerts that its investigations hold. ' +
        'Times are in UTC. Drag across the chart to zoom in.',
    );
    expect(timelineNote('none')).toBe('');
    expect(timelineNote(undefined)).toBe('');
  });
});

describe('the reason line of an investigation beyond the authorization', () => {
  const machine = (over: Partial<CampaignBeyondMachine>): CampaignBeyondMachine => ({
    place: 'report',
    found: 'mainsrv',
    key: 'agent:m9',
    name: 'mainsrv',
    address: '10.20.30.5',
    carriers: 1,
    ...over,
  });

  it('names the word of the report, the machine and its address', () => {
    expect(beyondReasonWords('machine', machine({}))).toBe(
      'The report names mainsrv. mainsrv is 10.20.30.5. The authorization does not list this machine.',
    );
    expect(beyondReasonWords('machine', machine({ found: 'srv', name: 'mainsrv' }))).toBe(
      'The report names srv. srv is a name of mainsrv at 10.20.30.5. The authorization does not list this machine.',
    );
    expect(beyondReasonWords('machine', machine({ found: '10.20.30.5' }))).toBe(
      'The report names 10.20.30.5. 10.20.30.5 is mainsrv. The authorization does not list this machine.',
    );
    expect(beyondReasonWords('machine', machine({ place: 'finding', found: '10.20.30.5', name: null }))).toBe(
      'The finding names 10.20.30.5. The authorization does not list this machine.',
    );
  });

  it('states a word that no machine carries, and a name that more than one machine has', () => {
    const none = { key: null, name: null, carriers: 0 };
    expect(beyondReasonWords('machine', machine({ ...none, found: '203.0.113.77', address: '203.0.113.77' }))).toBe(
      'The report names 203.0.113.77. No machine of the Hosts data has this address. The authorization does not list this address.',
    );
    expect(beyondReasonWords('machine', machine({ ...none, place: 'finding', address: null }))).toBe(
      'The finding names mainsrv. soc-ai knows no machine for this name. The authorization does not list this name.',
    );
    expect(beyondReasonWords('machine', machine({ key: null, name: null, address: null, carriers: 2 }))).toBe(
      'The report names mainsrv. 2 machines have this name. The authorization lists none of them.',
    );
    expect(beyondReasonWords('machine', machine({ address: null }))).toBe(
      'The report names mainsrv. Another machine has this name. The authorization does not list this machine.',
    );
  });

  it('names the end of the investigation for a source, a target and an address that moved', () => {
    const end = machine({ place: 'source', found: '10.40.50.7', address: '10.40.50.7', name: 'laptop-2' });
    expect(beyondReasonWords('source', end)).toBe(
      'The source is laptop-2 at 10.40.50.7. The authorization does not list this machine as an actor.',
    );
    expect(beyondReasonWords('target', { ...end, place: 'target', name: null })).toBe(
      'The target is 10.40.50.7. The authorization does not list this machine as a target.',
    );
    expect(beyondReasonWords('machine', end)).toBe(
      'The source address 10.40.50.7 now belongs to laptop-2. The authorization does not list this machine.',
    );
    expect(beyondReasonWords('machine', { ...end, place: 'target', key: null, name: null, carriers: 0 })).toBe(
      'No machine of the Hosts data has the target address 10.40.50.7 now. The authorization lists the machine that had this address.',
    );
  });

  it('keeps the label of the reason with no machine', () => {
    // NEGATIVE CONTROL: no machine, no claim about one.
    expect(beyondReasonWords('machine')).toBe('The investigation names a machine that the authorization does not list.');
    expect(beyondReasonWords('expired', null)).toBe('The event is after the expiry of the authorization.');
    expect(beyondReasonWords('target', machine({ found: ' ' }))).toBe('The target is not a listed machine.');
  });
});

describe('the words of the review of 2026-12-05 (objects-6, objects-16)', () => {
  it('states why a campaign ended, so "Ended" reads as one fact', async () => {
    const { activityEnd, activityWords } = await import('./campaignWords');
    expect(
      activityWords({ status: 'ended', lastEvent: '2026-09-02T13:19:00Z', endsAt: '2026-09-11T04:46:00Z' }),
    ).toBe('Ended 2026-09-11 04:46 UTC, after 8 days with no new event.');
    expect(activityEnd({ status: 'ended', lastEvent: '2026-09-02T13:19:00Z', endsAt: '2026-09-11T04:46:00Z' })).toEqual({
      label: 'Ended',
      at: '2026-09-11T04:46:00Z',
      tail: 'after 8 days with no new event',
    });
    // NEGATIVE CONTROL: an end less than one day after the last event names no days.
    expect(
      activityWords({ status: 'ended', lastEvent: '2026-09-11T04:00:00Z', endsAt: '2026-09-11T04:46:00Z' }),
    ).toBe('Ended 2026-09-11 04:46 UTC.');
    expect(activityEnd({ status: 'ended', lastEvent: '2026-09-11T04:00:00Z', endsAt: '2026-09-11T04:46:00Z' })?.tail).toBe('');
    // An open campaign states when it ends. A merged campaign and a server
    // with no end time state no end.
    expect(activityEnd({ status: 'open', lastEvent: '2026-09-11T04:00:00Z', endsAt: '2026-09-20T04:46:00Z' })).toEqual({
      label: 'Ends',
      at: '2026-09-20T04:46:00Z',
      tail: 'if no new event comes',
    });
    expect(activityEnd({ status: 'merged', lastEvent: '2026-09-11T04:00:00Z', endsAt: '2026-09-20T04:46:00Z' })).toBeNull();
    expect(activityEnd({ status: 'open', lastEvent: '2026-09-11T04:00:00Z', endsAt: null })).toBeNull();
  });

  // objects-f10: the period ended at 13:19, and no line of the page showed
  // that time.
  it('names a last activity that is later than the grid read and the investigations', async () => {
    const { lateActivityRow } = await import('./campaignWords');
    const lateActivityWords = (x: Parameters<typeof lateActivityRow>[0]) => {
      const row = lateActivityRow(x);
      return row ? `${row.label}: ${factText(row)}` : '';
    };
    const c = {
      lastEvent: '2026-09-02T00:40:46Z',
      lastActivity: '2026-09-02T13:19:48Z',
      events: { lastAlertAt: '2026-09-02T00:43:46Z' },
    };
    expect(lateActivityWords(c)).toBe(
      'Last alert: 2026-09-02 13:19 UTC. The alert count of this page does not include this alert.',
    );
    // NEGATIVE CONTROL: a last activity that the grid read holds, a server
    // with no last activity, and a page with no events name nothing.
    expect(lateActivityWords({ ...c, lastActivity: '2026-09-02T00:43:46Z' })).toBe('');
    expect(lateActivityWords({ ...c, lastActivity: null })).toBe('');
    expect(lateActivityWords({ ...c, events: null })).toBe('');
  });

  // objects-f14: the timeline edge counted every mark as a decision.
  it('counts only the decisions at an edge of the timeline and names the other marks', async () => {
    const { offAxisWords } = await import('./campaignWords');
    expect(offAxisWords(12, 'after', { hunts: 1 })).toBe('12 decisions and 1 hunt after the activity.');
    expect(offAxisWords(0, 'before', { comments: 2 })).toBe('2 comments before the activity.');
    // NEGATIVE CONTROL: with no other mark, the words name the decisions only.
    expect(offAxisWords(3, 'after')).toBe('3 decisions after the activity.');
    // The edge states no time: the decision in force states it (objects-w5).
    expect(offAxisWords(3, 'after')).not.toMatch(/UTC|Newest/);
  });

  it('explains a close count that is lower than the header count', async () => {
    const { scopeGapSentence } = await import('./campaignWords');
    expect(scopeGapSentence(891, 903)).toBe(
      'The header counts 903 alerts. The close takes no alert that is acknowledged or on a case.',
    );
    // NEGATIVE CONTROL: equal or unknown counts need no sentence.
    expect(scopeGapSentence(903, 903)).toBe('');
    expect(scopeGapSentence(null, 903)).toBe('');
    expect(scopeGapSentence(891, null)).toBe('');
  });

  it('states the coverage of a machine in two words', async () => {
    const { coverageWord } = await import('./campaignWords');
    expect(coverageWord({ hasAgent: true })).toBe('Agent');
    expect(coverageWord({ hasAgent: false })).toBe('No agent');
  });
});

// Seam X5: a campaign row on Needs you stated its stage three times: the
// stage chip, the stage meter and the server sentence "Stage reached: ...".
describe('detailWithoutStage', () => {
  it('takes the stage sentence off the detail when the chip shows that stage', () => {
    expect(detailWithoutStage('Stage reached: Reconnaissance. 12 alert events.', 'reconnaissance')).toBe('12 alert events.');
    expect(detailWithoutStage('Stage reached: Action on the target. 1,118 alert events.', 'action')).toBe(
      '1,118 alert events.',
    );
    expect(detailWithoutStage('Stage reached: Access.', 'access')).toBe('');
  });

  it('NEGATIVE CONTROL: another stage, no stage chip, no sentence and a later sentence keep their words', () => {
    // The chip shows Attempt, and the sentence names Access: both facts stay.
    expect(detailWithoutStage('Stage reached: Access. 3 alert events.', 'attempt')).toBe('Stage reached: Access. 3 alert events.');
    // No stage, so no chip: the sentence is the only place of the fact.
    expect(detailWithoutStage('No stage is proven. 3 alert events.', null)).toBe('No stage is proven. 3 alert events.');
    expect(detailWithoutStage('Stage reached: Access. 3 alert events.', undefined)).toBe('Stage reached: Access. 3 alert events.');
    // The sentence leads the detail, or it stays.
    expect(detailWithoutStage('3 alert events. Stage reached: Access.', 'access')).toBe('3 alert events. Stage reached: Access.');
    // A longer stage name that starts with the same words is no match.
    expect(detailWithoutStage('Stage reached: Accessible.', 'access')).toBe('Stage reached: Accessible.');
  });
});

// Walk 3, objects-x4: one campaign read 0, 903 and 949 alerts on four
// surfaces. The list row and the host page now state one phrase.
describe('campaignAlertsWords', () => {
  it('states the alerts between the parties and the rest apart', () => {
    expect(campaignAlertsWords(903, 903)).toBe('903 alerts');
    expect(campaignAlertsWords(903, 0)).toBe('903 alerts, all outside the parties');
    expect(campaignAlertsWords(903, 40)).toBe('40 alerts between the parties, 863 outside');
    // NEGATIVE CONTROLS: an earlier server, and no alert at all.
    expect(campaignAlertsWords(903, null)).toBe('903 alerts');
    expect(campaignAlertsWords(0, 0)).toBe('0 alerts');
  });
});

describe('the sentence of an acknowledge', () => {
  it('gives the person the alerts of the press only', () => {
    expect(acknowledgedSentence({ alerts: 6, already: 4, failed: 1, by: 'admin' })).toBe(
      'admin acknowledged 2 alerts in Security Onion. Another press acknowledged 4 alerts. soc-ai could not acknowledge 1 alert.',
    );
    // NEGATIVE CONTROL: a change with no such part.
    expect(acknowledgedSentence({ alerts: 6, failed: 0, by: 'admin' })).toBe('admin acknowledged 6 alerts in Security Onion.');
  });
});
