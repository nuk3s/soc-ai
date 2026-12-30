// @vitest-environment node
//
// The owner, 2026-11-14: "Never use the word" for the whole set of machines
// that the console names "the network". And: "'runs' in general make no
// sense ... when presenting artifacts, events, and sequences to the analysts
// we need to think in what they are looking for, not the mechanics of the
// system." The console says "investigation" for an investigation.
//
// This test reads every console source file outside the tests and walks its
// string literals, its template text and its JSX text with the TypeScript
// parser, as noEllipsis.test.ts does. A comment is not a string, so a comment
// may keep the old word. An identifier is not a string either.
//
// The bracket keeps the retired word itself out of the console source.
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { statusDetail } from './lib/labels';
import { failureCause, type FailureKind } from './lib/runFailure';

const SOURCES = import.meta.glob<string>(
  ['./**/*.ts', './**/*.tsx', '!./**/*.test.ts', '!./**/*.test.tsx', '!./test/**'],
  { query: '?raw', import: 'default', eager: true },
);

/** The retired word for the whole network, as a word: an identifier such as
 *  `est[a]te_outlier` or `models/est[a]te/` is not a hit. */
const RETIRED = /(?<![\w/-])est[a]tes?(?![\w])/i;

/** "run" or "runs" as a noun: after an article, a determiner or a word that
 *  dates or qualifies it, or after a count at the start of a template part
 *  (`${n} runs`). The verb ("Re-run investigation", "the server still runs
 *  it", "Run now") has none of these in front of it. */
const DETERMINER_RUN =
  /\b(a|an|the|this|that|these|each|every|one|no|some|another|earlier|newer|later|newest|last|new|live|recorded|superseded|failed|deep|finished)\s+runs?\b/i;
const COUNT_RUN = /^ +runs?\b/;
/** "9 of 9 runs completed": the Quality section of Settings said it of the
 *  investigations of an evaluation (final review R27). */
const RUNS_COMPLETED = /\bruns completed\b/i;
const runNoun = (text: string) =>
  DETERMINER_RUN.test(text) || COUNT_RUN.test(text) || RUNS_COMPLETED.test(text);
const retired = (text: string) => RETIRED.test(text);

/** The old names of the alert groups between the same two machines, and the
 *  old label of the person who started an investigation (CI-15, CI-03). */
const OLD_NAMES =
  /\bSame flow\b|\bthe flow of this alert\b|\bshares? this flow\b|\bSame two hosts\b|\bSame community ID within 1 hour\b|\bRun by\b|\brecords of the flow\b/;
const oldName = (text: string) => OLD_NAMES.test(text);

/** The old sentence of the Dismiss confirm (NY-28) and the old bell title of
 *  Auto-Investigate (SS-13). The old hint of an escalate in Needs you (NY-09)
 *  and the old question of an action card (WK-19). The bracket keeps the old
 *  bell title out of this file: tests/test_p162_needs_you_api_bell_words.py
 *  reads every file of the console for it. */
const OLD_PHRASES =
  /\bThe investigation then leaves Needs you\b|\bAuto-Investigate r[u]ns failed\b|\bOpens a Security Onion case for the alert\b|\bDismiss this recommended action\b/;
const oldPhrase = (text: string) => OLD_PHRASES.test(text);

/** The old words of the hunt page: the comparison of two hunts (HHC-16), the
 *  state of a finding card (CI-03), the cause of a stopped hunt (HHC-34),
 *  the hint that named a control the investigation does not have (HHC-08) and
 *  the window of one hour with the number 1 (HHC-52). */
const OLD_HUNT_PHRASES =
  /\bCompared with the last run\b|\bnot reported this run\b|\bNew this run\b|\bInvestigation running\b|\bThe investigation runs\.|\bInvestigation (?:failed|cancelled), re-run\b|\bthe trace below\b|\bPress Acknowledge or Escalate to case on the investigation page\b|\bthe last 1 hour\b/i;
const oldHuntPhrase = (text: string) => OLD_HUNT_PHRASES.test(text);

/** The old words of the analytics (HHC-16, SS-14, T-17, T-53, T-54): one pass
 *  of an analytic is a sweep, one search of a schedule is a hunt, the limit is
 *  the daily hit limit, the history is the status changes, and a lead and a
 *  citation hold events. "Last swept" on the Hosts page is the host sweep. Three
 *  more old words are still in files outside the analytics: "last run", "waits
 *  for you" and "the agent". components/analyticsWords.test.ts holds those
 *  three in the analytics files. */
const OLD_ANALYTIC_PHRASES =
  /\b[Nn]ewest run\b|\blast swept\b|\b(?:[Pp]rofile|[Dd]etector|[Ss]hadow) runs?\b|\b[Bb]oth runs\b|\b[Hh]unt rows?\b|\blimit of the file\b|\b[Dd]aily limit\b|\bVersions\b|\blead with no documents\b|\bcites this document\b/;
const oldAnalyticPhrase = (text: string) => OLD_ANALYTIC_PHRASES.test(text);

/** The old words of a campaign: the time of an alert count (NY-12), the shared
 *  connection (CI-15), the case dialog (CI-48), the end rule in hours
 *  (needs-you:obs-13), the claim of a connection for an included investigation
 *  (CI-22) and the old confirm of Include (CI-08). The link label "Same
 *  connection" stays. */
const OLD_CAMPAIGN_PHRASES =
  /\bat the grid read of\b|\bThe grid read is from\b|\bSame session as\b|\bon a session of the campaign\b|\bas Security Onion holds it\b|\b207 hours\b|\bSame connection as th(?:e|is) campaign\b|\bIts verdict and the stage of the campaign stay the same\b/;
const oldCampaignPhrase = (text: string) => OLD_CAMPAIGN_PHRASES.test(text);

/** The old bottom line of a campaign (WK-32). lib/campaignWords.ts holds it one
 *  time, to read the line of an older server. */
const oldBottomLine = (text: string) => /\bNo activity beyond the target\b/.test(text);

/** The old words of a card in the chat (HHC-48): the footer and the progress
 *  line name the proposed change, and the analyst presses a button of the
 *  card. The title of an acknowledge card names the alerts (HHC-26), and the
 *  audit refusal has the shared sentence (HHC-51). */
const OLD_CHAT_PHRASES =
  /\bcard drafts?\b|\bDrafting a card\b|\bPress the card under this answer\b|\bAcknowledge the alerts by id\b|\bdid not take the intent record\b|\bRead the card before you press it\b/i;
const oldChatPhrase = (text: string) => OLD_CHAT_PHRASES.test(text);

/** The old words of the rules on Needs you: the reason chip that named two of
 *  its four causes (NY-02) and the old line of a rule that a press leaves out
 *  (NY-29). soc_ai/webui/bulk_handlers/rule.py still sends the second one. */
const OLD_RULE_PHRASES = /\bHigh or critical\b|\bOpen the rule to decide on them\b/;
const oldRulePhrase = (text: string) => OLD_RULE_PHRASES.test(text);

/** The old words of Settings: the name of the console in the label of the
 *  alerts query (SS-10), the header sentence that gave each value a badge
 *  (SS-32), the old section name (SS-28), the old panel name (SS-27), the old
 *  words of a sweep (SS-13) and of the Oracle, and the old buttons (SS-19,
 *  SS-41). */
const OLD_SETTINGS_PHRASES =
  /\bWeb-UI\b|\bThe badge of each value names its origin\b|\bScheduled maintenance\b|\bPre-egress redaction preview\b|\bAuto-Investigate runs?\b|\bcloud second opinion\b|\bTest (?:ES|LLM)\b|^\s*\+ add\s*$/;
const oldSettingsPhrase = (text: string) => OLD_SETTINGS_PHRASES.test(text);

/** The old words of the health pill and its panel (SS-16, SS-18): the title,
 *  the names of the two grid rows, the pill of a failed read and the line that
 *  named the setting of PCAP. */
const OLD_HEALTH_PHRASES =
  /\bUpstream health\b|\bGrid: (?:Security Onion API|Elasticsearch)\b|\bsoc-ai API unreachable\b|\bThe setting pcap_enabled is false\b/;
const oldHealthPhrase = (text: string) => OLD_HEALTH_PHRASES.test(text);

/** The old end of the sentence of the sweeps on Needs you (NY-22). It gave the
 *  part and not the whole. A campaign may still say "the verdict of these
 *  investigations". */
const OLD_SWEEP_PHRASES = /\bof these investigations in the last 24 hours\b/;
const oldSweepPhrase = (text: string) => OLD_SWEEP_PHRASES.test(text);

/** The old words of the host page and of the Hosts list: the alert counts
 *  (HHC-33), the hyphen before a noun (WK-34) and the whole text of the Agent
 *  cell (HHC-42). */
const OLD_HOST_PHRASES =
  /\bdetections? naming this host\b|\btrue-positive (?:alerts?|verdict)\b|^\s*same name\s*$/i;
const oldHostPhrase = (text: string) => OLD_HOST_PHRASES.test(text);

/** The old words of the investigation page: the sentence on the end of an
 *  investigation (CI-50) and the entity scope of an internal flow (CI-51).
 *  "lateral movement" alone stays, because the edges of the graph and the
 *  hunt templates use it. The timeline names the host record (CI-16). The
 *  card with no automatic action names the alert group (AL-15), a finding cites
 *  events (T-17), and the chip of a verdict reads "No tool call". The notes of a
 *  pending acknowledge name the automatic acknowledge (T-11). */
const OLD_ANSWER_PHRASES =
  /\bNotifications tells you\b|\bThe graph shows lateral movement\b|\bHost dossier: asset context\b|\bAcknowledge this detection to close it\b|\bEscalate this detection to open\b|\bdocuments (?:the findings|they) cite\b|\bheuristic · no tools\b|\bAuto-ack is on\b|\bauto-ack threshold\b/;
const oldAnswerPhrase = (text: string) => OLD_ANSWER_PHRASES.test(text);

/** The old names of a new investigation (CI-03), the old time label and the
 *  old label of the reason of an override (CI-25). A hunt says "Hunt again"
 *  (T-12). */
const OLD_AGAIN_PHRASES =
  /\b[Rr]e-run (?:investigation|it|the selected)\b|\b[Rr]e-running\b|\b[Dd]eep re-run\b|\b[Rr]e-investigat(?:e|ion)\b|^\s*[Rr]an at\s*$|^\s*Rationale\s*$/;
const oldAgainPhrase = (text: string) => OLD_AGAIN_PHRASES.test(text);

/** The old words of the menu, the bell and the account menu: the action that
 *  "waits for you" (CI-25), the hits with no "shadow" (SS-34) and the state of
 *  a person (SS-38). */
const OLD_SHELL_PHRASES =
  /\bwaits? for you\b|\bThe review of shadow hits is apart\b|(?<!\bshadow )\bhits? read\b|\bSet status\b/;
const oldShellPhrase = (text: string) => OLD_SHELL_PHRASES.test(text);

/** The old words of the Alerts drawer and its writes: the case button (CI-27),
 *  the name of an alert group (AL-16) and the refusal with no cause (AL-08). */
const OLD_DRAWER_PHRASES = /\bOpen cases ·|\bMark this detection\b|\bCould not acknowledge\b/;
const oldDrawerPhrase = (text: string) => OLD_DRAWER_PHRASES.test(text);

/** The old words of the Alerts page: a row named "detection" or "group" with
 *  the focus (AL-15, AL-28), the title of the escalate question (AL-04) and
 *  the claim of an empty view (AL-14). The header line says that the filter
 *  hides alerts: a group can lose a part of its alerts and stay (O6). */
const OLD_ALERTS_PHRASES =
  /\bdetections in window\b|\bthis detection fired\b|\bfocused (?:detection|group)\b|\bEscalate to Security Onion\b|\backnowledged and escalated alert groups hidden\b/i;
const oldAlertsPhrase = (text: string) => OLD_ALERTS_PHRASES.test(text);

/** The old words of the related work and of a newer investigation that did not
 *  finish: the empty fold did not name a connection (CI-15), and the hover made
 *  a statement about the verdict (CI-36). */
const OLD_RELATED_PHRASES =
  /\binvestigation, session or host\b|\bA newer investigation of this alert reached no verdict\b/;
const oldRelatedPhrase = (text: string) => OLD_RELATED_PHRASES.test(text);

/** The old words of Status: they named the mechanism of a sweep, or one pass of
 *  Auto-Investigate as a batch (WK-09). */
const OLD_STATUS_PHRASES =
  /\bThe plan did not read\b|\balert pairs\b|\bThe cap of one sweep left out\b|\bThe last batch checked\b|\bNo Auto-Investigate batch has run\b|\bThe time filter sets the window of\b/i;
const oldStatusPhrase = (text: string) => OLD_STATUS_PHRASES.test(text);

/** The old words that lane ret-hunts replaced: the legend of the hunt map
 *  (HHC-12), the empty list of a hunt type (HHC-16), the automatic acknowledge
 *  in the verdict text (T-11) and the documents of a hit (T-17). The nightly
 *  eval keeps "scheduled runs" inside a sentence. */
const OLD_HUNT_MAP_AND_HIT_PHRASES =
  /\ba threat finding names this host\b|^\s*(?:scheduled|catalog) runs\s*$|\bNo scheduled runs in this window\b|\bturns on auto-acknowledge\b|\bNo live analytic read these documents\b/i;
const oldHuntMapOrHitPhrase = (text: string) => OLD_HUNT_MAP_AND_HIT_PHRASES.test(text);

/** The old words of the page of an address, a user or a domain and of the
 *  statistic of an observation: "member" for a value (HHC-15), "Hunt again" is
 *  the name of the button (T-55), and the page names each count (HHC-11). */
const OLD_ENTITY_PHRASES =
  /\bholds? this member\b|\bgained this member\b|\bRun the hunt again\b|\bsoc-ai records? of the window written\b|\bno soc-ai record in the window\b|\btrue positive investigations? that names?\b|\bNo investigation or hunt finding of the\b/i;
const oldEntityPhrase = (text: string) => OLD_ENTITY_PHRASES.test(text);

/** The old words for a decided row of Needs you (NY-05): a colleague
 *  can have decided a row on another page. */
const OLD_DECIDED_PHRASE = /\bdecided on this page\b/i;
const oldDecidedPhrase = (text: string) => OLD_DECIDED_PHRASE.test(text);

/** Old words that no other group holds: the name of a tool in a step (CI-16),
 *  the agent as the actor of a step (T-19), the lead whose hunt stopped
 *  (HHC-18), the credit of an investigation for the verdict of a person
 *  (HHC-09), the sweep as a batch (AL-11), the refused audit write (T-27), the
 *  time of a list read (SS-35), the receipt of an escalate (CI-25), and an
 *  alert group (T-01). The tour of the bell named its badge (D-30). */
const OLD_OTHER_PHRASES =
  /\bRule-tuning (?:suggestion|options)\b|\bIndicator prevalence\b|\bIP reputation\b|\bThe agent (?:correlates|tried again|searches)\b|^\s*Hunt failed\s*$|\bAn investigation of a hunt finding confirmed a threat\b|\bAuto-Investigate batch\b|\bThe audit trail did not take the record\b|^\s*Read at\b|\bcreated case\b|\bdetection groups\b|\bbell badge\b|\bbadge of the bell\b/i;
const oldOtherPhrase = (text: string) => OLD_OTHER_PHRASES.test(text);

/** The old words of the second wave of dogfood fixes (2026-12-27): the button
 *  of the replays (CI-46), the tour of the page Notifications with a button
 *  that only the bell has, the name of the menu group (E-21), the
 *  button that opens a campaign again, and the names of the outage (E-23). The
 *  document drawer keeps "No document id was given.". */
const OLD_WAVE_2_PHRASES =
  /\bShow backtest replays\b|\bA separate button marks\b|\b(?:Show|Hide) the Operator pages\b|\bReopen the decision\b|\bThe grid is not reachable\b|\bThe Security Onion API is\b|\bBulk presses of the last\b|\bother alert groups in total\b|\bMatched documents\b|\bNo document id\./;
const oldWave2Phrase = (text: string) => OLD_WAVE_2_PHRASES.test(text);

/** The files where every "run" is an investigation. A backtest and an
 *  evaluation may keep "run" for one execution of that job, so the files that
 *  name those jobs are not on this list. A hunt and a sweep do not keep "run"
 *  as a noun in the analytics files: components/analyticsWords.test.ts holds
 *  those files. */
const INVESTIGATION_FILES = [
  './screens/Investigation.tsx',
  './screens/Investigations.tsx',
  './screens/NeedsYou.tsx',
  './components/status/OperatorPanels.tsx',
  './components/AlertOutcomes.tsx',
  './screens/Alerts.tsx',
  './screens/OracleShadowTally.tsx',
  './components/AuthorizedActivityDialog.tsx',
  './components/WaitingActions.tsx',
  './components/DocumentDrawer.tsx',
  './components/Badges.tsx',
  './components/QualityLastRun.tsx',
  './lib/runFailure.ts',
  './lib/citations.ts',
  './lib/flowSteps.ts',
  './lib/huntBrief.ts',
  './lib/labels.ts',
  './lib/demo.tsx',
];

/** The text of each string, template part and JSX text in `source` that
 *  matches `pattern`, with its line number. */
export function literalsMatching(
  fileName: string,
  source: string,
  matches: (text: string) => boolean,
): string[] {
  const kind = fileName.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, kind);
  const out: string[] = [];
  const visit = (node: ts.Node) => {
    let text: string | null = null;
    if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      text = node.text;
    } else if (ts.isJsxText(node)) {
      text = node.getText(file);
    }
    if (text !== null && matches(text)) {
      const line = file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
      out.push(`${fileName}:${line}: ${text.replace(/\s+/g, ' ').trim().slice(0, 120)}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return out;
}

describe('the retired words', () => {
  it('reads the console source', () => {
    // A glob that matched nothing would pass every check below.
    expect(Object.keys(SOURCES).length).toBeGreaterThan(100);
    for (const path of INVESTIGATION_FILES) expect(Object.keys(SOURCES)).toContain(path);
    expect(Object.keys(SOURCES).some((p) => p.includes('.test.'))).toBe(false);
  });

  it('finds the retired word for the network in no string the console renders', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, retired),
    );
    expect(found).toEqual([]);
  });

  it('finds "run" as a noun for an investigation in no string of an investigation surface', () => {
    const found = INVESTIGATION_FILES.flatMap((path) =>
      literalsMatching(path, SOURCES[path], runNoun),
    );
    expect(found).toEqual([]);
  });

  it('finds "runs completed" in no string the console renders', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, (text) => RUNS_COMPLETED.test(text)),
    );
    expect(found).toEqual([]);
  });

  it('finds an old name of the same two machines, or "Run by", in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldName),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of a confirm, of a hint or of the bell in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the hunt page in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldHuntPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the analytics in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldAnalyticPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of a campaign in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldCampaignPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of a chat card in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldChatPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the rules in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldRulePhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of Settings in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldSettingsPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the health panel in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldHealthPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds the old sentence of the sweeps in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldSweepPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the host page in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldHostPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the investigation page in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldAnswerPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old name of a new investigation in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldAgainPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the menu and the bell in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldShellPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the Alerts drawer in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldDrawerPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the Alerts page in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldAlertsPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the related work in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldRelatedPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of Status in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldStatusPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the hunt map, a hunt type or a hit in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldHuntMapOrHitPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the address page and of an observation in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldEntityPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds the old count of the decided rows in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldDecidedPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds another old phrase in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldOtherPhrase),
    );
    expect(found).toEqual([]);
  });

  it('finds an old phrase of the second wave in no string', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldWave2Phrase),
    );
    expect(found).toEqual([]);
  });

  it('finds the old bottom line of a campaign only where the console reads an older server', () => {
    const found = Object.entries(SOURCES).flatMap(([path, source]) =>
      literalsMatching(path, source, oldBottomLine).map(() => path),
    );
    expect(found).toEqual(['./lib/campaignWords.ts']);
  });

  it('names the subject of a status sentence', () => {
    const statuses = ['complete', 'running', 'queued', 'error', 'cancelled', 'interrupted', 'gone'];
    for (const status of statuses) {
      expect(statusDetail(status)).toMatch(/\binvestigation\b/);
      expect(statusDetail(status, 'hunt')).toMatch(/\bhunt\b/);
      expect(statusDetail(status)).not.toMatch(/\bruns?\b|\{subject\}/);
    }
    const kinds: FailureKind[] = ['gateway', 'token_limit', 'time_limit', 'stopped', 'grid', 'other'];
    for (const kind of kinds) expect(failureCause(kind)).not.toMatch(/\bruns?\b/);
  });

  // Negative controls: the checks catch each form, and pass an identifier, a
  // comment and the verb.
  it('catches the retired word in every place a literal can hold it', () => {
    const word = ['est', 'ate'].join('');
    const src = [
      `const a = 'A change to the ${word} causes it.';`,
      `const b = "${word[0].toUpperCase()}${word.slice(1)}-rare below this many hosts";`,
      `const c = \`\${n} hosts of the ${word}s\`;`,
      `const d = <span title="the ${word} model">the ${word}</span>;`,
      `const e = '${word}_outlier';`,
      `const f = 'models/${word}/';`,
      `const g = 'model-${word}-outlier';`,
      `// the ${word} in a comment`,
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, retired)).toHaveLength(5);
  });

  it('catches "run" as a noun and passes the verb', () => {
    const src = [
      "const a = 'Demo. Some runs are recordings.';",
      "const b = 'A newer run replaced this run.';",
      'const c = <span>recorded run</span>;',
      "const d = `The median of the last ${n} runs is 3 minutes.`;",
      "const e = 'Re-run investigation';",
      "const f = 'The server still runs this investigation.';",
      "const g = 'Bulk Investigate runs';",
      'const h = <button>Run now</button>;',
      "const k = ['run by', who];",
      "const m = 'run-class-chip';",
      "const n = '9 of 9 runs completed.';",
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, runNoun)).toHaveLength(5);
  });

  it('catches each old name of the same two machines, and "Run by"', () => {
    const src = [
      "const a = 'A true positive shares this flow.';",
      'const b = `${n} other detections share this flow.`;',
      "const c = 'Same two hosts within 1 hour';",
      "const d = 'Same community ID within 1 hour';",
      'const e = <th>Run by</th>;',
      "const f = 'Same connection within 1 hour';",
      "const g = 'Started by';",
      "const h = 'Same flow chip';",
      "const i = 'It names the detections on the flow of this alert.';",
      '// A true positive shares this flow.',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldName)).toHaveLength(7);
  });

  it('catches each old phrase of a confirm, of a hint and of the bell', () => {
    const src = [
      "const a = 'You can undo it. The investigation then leaves Needs you.';",
      // \u0075 is the letter "u", so the probe holds the old title and this file does not.
      'const b = `${n} Auto-Investigate r\u0075ns failed with the same error.`;',
      "const c = 'The investigation leaves Needs you.';",
      "const d = 'Opens a Security Onion case for the alert of this rule.';",
      "const e = 'Dismiss this recommended action. You can undo it.';",
      "const f = 'Opens one Security Onion case for the alerts of this rule.';",
      '// The investigation then leaves Needs you.',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldPhrase)).toHaveLength(4);
  });

  it('catches each old phrase of the hunt page', () => {
    const src = [
      "const a = 'Compared with the last run';",
      'const b = `${n} not reported this run`;',
      'const c = <span>New this run</span>;',
      "const d = 'Investigation running';",
      "const e = 'The investigation runs.';",
      "const f = 'Investigation failed, re-run.';",
      "const g = 'Investigation cancelled, re-run.';",
      "const h = 'Read the trace below.';",
      "const k = 'Press Acknowledge or Escalate to case on the investigation page.';",
      "const l = '1 hunt in the last 1 hour';",
      "const i = 'Compared with the last hunt';",
      "const j = 'Investigation in progress';",
      '// Investigation failed, re-run.',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldHuntPhrase)).toHaveLength(10);
  });

  it('catches each old phrase of the analytics', () => {
    const src = [
      "const a = 'entities the newest run could score';",
      'const b = <span>last swept {ago(at)}</span>;',
      "const c = '3 profile runs';",
      "const d = 'One detector run';",
      "const e = 'The shadow run found nothing.';",
      "const f = 'Both runs hold the finding.';",
      "const g = 'A schedule writes a hunt row.';",
      "const h = 'The limit of the file is 10.';",
      "const i = 'New daily limit';",
      'const j = <h3>Versions</h3>;',
      "const k = 'a reopened lead and a lead with no documents';",
      "const l = 'The verdict cites this document.';",
      "const m = 'Its daily hit limit is 3.';",
      "const n = 'last sweep 2m ago';",
      "const o = detail.versions;",
      '// the newest run in a comment',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldAnalyticPhrase)).toHaveLength(12);
  });

  it('catches each old phrase of a campaign', () => {
    const src = [
      'const a = `${n} alerts at the grid read of ${at}`;',
      "const b = 'The grid read is from 10:00.';",
      'const c = <span>Same session as</span>;',
      "const d = 'The investigation is on a session of the campaign.';",
      "const e = 'The case as Security Onion holds it';",
      "const f = 'No event in the last 207 hours.';",
      "const g = 'The investigation is on a connection of the campaign.';",
      "const h = 'No event in the last 8.6 days.';",
      "const i = 'Same connection as the campaign';",
      "const j = 'Same connection as this campaign. The verdict differs.';",
      "const k = 'Its verdict and the stage of the campaign stay the same.';",
      "const l = 'Same connection';",
      "const m = 'Listed in the campaign';",
      '// at the grid read of',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldCampaignPhrase)).toHaveLength(9);
    const line = "const k = 'Attempt. No activity beyond the target.';";
    expect(literalsMatching('probe.tsx', line, oldBottomLine)).toHaveLength(1);
  });

  it('catches each old phrase of a chat card', () => {
    const src = [
      "const a = 'card draft';",
      "const b = 'Tools used: 2 card drafts';",
      "const c = 'Drafting a card';",
      "const d = 'Press the card under this answer.';",
      "const e = 'Tools used: 1 proposed change';",
      "const f = 'Acknowledge the alerts by id';",
      "const g = 'The audit trail did not take the intent record.';",
      "const h = 'Acknowledge 1 alert';",
      "const i = 'Read the card before you press it.';",
      "const j = 'Read the card before you press its button.';",
      '// a card draft in a comment',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldChatPhrase)).toHaveLength(7);
  });

  it('catches each old phrase of the rules', () => {
    const src = [
      "const a = 'High or critical';",
      "const b = '2 rules hold a true positive. Open the rule to decide on them.';",
      "const c = 'High, critical, malware or exploit';",
      '// High or critical',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldRulePhrase)).toHaveLength(2);
  });

  it('catches each old phrase of Settings', () => {
    const src = [
      "const a = 'Web-UI alerts query (OQL)';",
      'const b = <p>The badge of each value names its origin.</p>;',
      "const c = 'Alerts query of the console (OQL)';",
      "const d = 'Each row names the origin of its value.';",
      "const e = 'Scheduled maintenance';",
      'const f = <h3>Pre-egress redaction preview</h3>;',
      "const g = 'The size of one Auto-Investigate run.';",
      "const h = 'The Oracle is the cloud second opinion.';",
      "const i = 'Test ES';",
      "const j = 'Test LLM';",
      'const k = <button>+ add</button>;',
      "const l = 'Feed files and backups';",
      "const m = 'Test Elasticsearch';",
      'const n = <button>Add</button>;',
      '// The Web-UI in a comment',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldSettingsPhrase)).toHaveLength(9);
  });

  it('catches each old phrase of the health panel', () => {
    const src = [
      'const a = <h3>Upstream health</h3>;',
      "const b = 'Grid: Security Onion API';",
      "const c = 'Grid: Elasticsearch';",
      "const d = 'soc-ai API unreachable';",
      "const e = 'The setting pcap_enabled is false.';",
      "const f = 'Dependencies';",
      "const g = 'soc-ai does not answer';",
      '// Upstream health in a comment',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldHealthPhrase)).toHaveLength(5);
  });

  it('catches each old phrase of the host page', () => {
    const src = [
      "const a = '1 detection naming this host';",
      'const b = `${n} detections naming this host`;',
      "const c = '2 true-positive alerts';",
      'const d = <span>same name</span>;',
      "const e = '2 alerts that name this host';",
      "const f = 'An earlier authorization has the same name.';",
      "const g = 'No investigation reached a true-positive verdict.';",
      '// detections naming this host',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldHostPhrase)).toHaveLength(5);
  });

  it('catches each old phrase of the investigation page', () => {
    const src = [
      "const a = 'You can close this page. Notifications tells you when the investigation ends.';",
      'const b = <p>The graph shows lateral movement.</p>;',
      "const c = 'lateral movement';",
      "const d = 'Host dossier: asset context for 1 host';",
      "const e = 'Acknowledge this detection to close it.';",
      "const f = 'Escalate this detection to open a Security Onion case.';",
      "const g = 'The documents the findings cite.';",
      "const h = 'soc-ai read the documents they cite.';",
      "const i = 'heuristic · no tools';",
      "const j = 'The events the findings cite.';",
      "const k = 'Auto-ack is on. The confidence is too low.';",
      "const l = 'The confidence is below the auto-ack threshold.';",
      "const m = 'The automatic acknowledge is on.';",
      '// Notifications tells you',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldAnswerPhrase)).toHaveLength(10);
  });

  it('catches each old name of a new investigation', () => {
    const src = [
      "const a = 'Re-run investigation';",
      "const b = 'Re-run it to try again.';",
      'const c = <b>Deep re-run</b>;',
      'const d = <b>Re-investigate</b>;',
      "const e = 'Rationale';",
      "const f = 'Re-run the selected objectives as fresh hunts.';",
      '// Re-run investigation',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldAgainPhrase)).toHaveLength(6);
  });

  it('catches each old phrase of the menu and the bell', () => {
    const src = [
      "const a = '1 recommended action waits for you';",
      "const b = 'The review of shadow hits is apart. It is not in the sum.';",
      "const c = 'Mark 1 hit read';",
      'const d = `Mark ${n} hits read`;',
      'const e = <span>Set status</span>;',
      "const f = 'Mark 1 shadow hit read';",
      'const g = `Mark ${n} shadow hits read`;',
      "const h = 'Set your status';",
      '// Set status',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldShellPhrase)).toHaveLength(5);
  });

  it('catches each old phrase of the Alerts drawer', () => {
    const src = [
      "const a = 'Open cases · last 24 hours';",
      "const b = 'Mark this detection as in review';",
      'const c = `Could not acknowledge ${name}`;',
      "const d = 'Open one case for each pair of machines · last 24 hours';",
      "const e = 'Mark this alert group as in review.';",
      "const f = 'soc-ai did not acknowledge the event.';",
      '// Open cases · last 24 hours',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldDrawerPhrase)).toHaveLength(3);
  });

  it('catches each old phrase of the Alerts page', () => {
    const src = [
      "const a = '12 detections in window';",
      "const b = 'The times that this detection fired';",
      "const c = 'Open the focused detection';",
      "const d = 'Acknowledge the focused group';",
      'const e = <h2>Escalate to Security Onion</h2>;',
      "const f = 'Acknowledged and escalated alert groups hidden';",
      "const g = 'Open the highlighted alert group';",
      "const h = 'Escalate to cases';",
      '// the focused detection',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldAlertsPhrase)).toHaveLength(6);
  });

  it('catches each old phrase of the related work', () => {
    const src = [
      "const a = 'soc-ai found no related investigation, session or host.';",
      "const b = 'A newer investigation of this alert reached no verdict.';",
      "const c = 'A newer investigation of this alert did not finish.';",
      '// investigation, session or host',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldRelatedPhrase)).toHaveLength(2);
  });

  it('catches each old phrase of Status', () => {
    const src = [
      "const a = 'The plan did not read 3 alerts.';",
      "const b = 'It left out 2 alert pairs.';",
      "const c = 'The cap of one sweep left out 4 alerts.';",
      "const d = 'The last batch checked 6 alerts.';",
      "const e = 'No Auto-Investigate batch has run.';",
      "const f = 'The time filter sets the window of the list.';",
      "const g = 'The last sweep checked 6 alerts.';",
      '// The last batch checked 6 alerts.',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldStatusPhrase)).toHaveLength(6);
  });

  it('catches each old phrase of the hunt map, a hunt type and a hit', () => {
    const src = [
      "const a = 'a threat finding names this host';",
      "const b = 'scheduled runs';",
      "const c = 'catalog runs';",
      "const d = 'No scheduled runs in this window';",
      "const e = 'When the operator turns on auto-acknowledge, soc-ai acts.';",
      "const f = ' No live analytic read these documents.';",
      "const g = 'hunts from a schedule';",
      "const h = 'This result is older than two scheduled runs.';",
      '// catalog runs',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldHuntMapOrHitPhrase)).toHaveLength(6);
  });

  it('catches each old phrase of the address page and of an observation', () => {
    const src = [
      "const a = '0 of 107 profiled hosts hold this member.';",
      "const b = '3 hosts gained this member.';",
      "const c = 'Run the hunt again.';",
      "const d = 'The first soc-ai record of the window written 3d ago';",
      "const e = 'no soc-ai record in the window';",
      'const f = `${n} true positive investigation that names this user waits on you.`;',
      "const g = 'No investigation or hunt finding of the last 7 days names it.';",
      "const h = '2 of 107 profiled hosts hold this user.';",
      "const i = 'Hunt again.';",
      '// hold this member',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldEntityPhrase)).toHaveLength(7);
  });

  it('catches each of the other old phrases', () => {
    const src = [
      "const a = 'Rule-tuning suggestion';",
      "const b = 'Indicator prevalence';",
      "const c = 'IP reputation';",
      "const d = 'The agent tried again.';",
      "const e = 'Hunt failed';",
      "const f = 'An investigation of a hunt finding confirmed a threat.';",
      "const g = 'The Auto-Investigate batch is in progress.';",
      "const h = 'The audit trail did not take the record.';",
      'const i = `Read at ${time}`;',
      "const j = 'Security Onion created case 12.';",
      "const k = 'the detection groups they fall into';",
      "const m = 'The badge of the bell counts the decisions.';",
      "const n = 'The last automatic hunt failed.';",
      "const o = 'Prevalence check';",
      "const p = 'The agent on the machine reports this name.';",
      '// The agent tried again.',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldOtherPhrase)).toHaveLength(12);
  });

  it('catches the old count of the decided rows', () => {
    const src = [
      'const a = `${n} decided on this page`;',
      "const b = 'Other investigations · 0 wait · 1 decided';",
      '// decided on this page',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldDecidedPhrase)).toHaveLength(1);
  });

  it('catches the old sentence of the sweeps', () => {
    const src = [
      'const a = `Sweeps of Alerts added ${n} of these investigations in the last 24 hours.`;',
      "const b = 'They take the verdict of these investigations.';",
      "const c = 'In the last 24 hours, sweeps of Alerts added 24 of the 27 investigations that wait.';",
      '// of these investigations in the last 24 hours',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldSweepPhrase)).toHaveLength(1);
  });

  it('catches each old phrase of the second wave', () => {
    const src = [
      "const a = 'Press Show backtest replays to add them.';",
      "const b = 'A separate button marks the unread shadow hits read.';",
      'const c = <button>Reopen the decision</button>;',
      "const d = 'No document id. ';",
      "const e = 'Press Show replays to add them.';",
      "const f = 'No document id was given.';",
      '// Show backtest replays',
    ].join('\n');
    expect(literalsMatching('probe.tsx', src, oldWave2Phrase)).toHaveLength(4);
  });
});
