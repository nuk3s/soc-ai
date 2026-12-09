// The mechanical half of the writing standard for the tour text. The other
// half (one topic per sentence, active voice, the product terms) needs a
// reader: the owner reviews content.ts, and the avoid-ai-writing skill runs
// over it in detect mode before a commit.
import { describe, expect, it } from 'vitest';
import {
  ALERTS_TOUR,
  ALL_TOURS,
  INVESTIGATION_TOUR,
  NEEDS_YOU_TOUR,
  PAGE_TOURS,
  STATUS_TOUR,
  WELCOME_TOUR,
  pageTourFor,
  tourById,
} from './content';
import type { Tour } from './types';

const BANNED: RegExp[] = [
  /\bsimply\b/i,
  /\bjust\b/i,
  /\beas(y|ily)\b/i,
  /\bpowerful\b/i,
  /\bseamless(ly)?\b/i,
  /\bsilently\b/i,
  /\bquietly\b/i,
  /\bhonest(ly)?\b/i,
  /\brather than\b/i,
  /\binstead of\b/i,
  /\bnot merely\b/i,
  /\bnot only\b/i,
  /\bkinds?\b/i,
  /\bwelcome aboard\b/i,
  /\blet's\b/i,
  /\byou're\b/i,
  /\byou've\b/i,
  /\byou'll\b/i,
  /\ball set\b/i,
  /\bawesome\b/i,
  /\bleverage\b/i,
  /\butilize\b/i,
  /\bunlock\b/i,
  /\bseamless\b/i,
  /\bjourney\b/i,
  /\beffortless(ly)?\b/i,
  /\brobust\b/i,
  /\bConfig page\b/,
  /\bOperate page\b/,
];

// The first word of an imperative sentence: such a sentence is an
// instruction, and STE caps it at 20 words.
const IMPERATIVE = new Set([
  'press', 'open', 'click', 'select', 'use', 'read', 'pick', 'type', 'choose', 'set', 'turn',
  'drag', 'filter', 'sort', 'expand', 'hover', 'follow', 'save', 'check', 'ask', 'start', 'run',
  'show', 'find', 'add', 'mark', 'dismiss', 'review', 'go', 'jump', 'see', 'keep', 'enter',
  'change', 'move', 'apply', 'cancel', 'decide', 'hunt', 'acknowledge', 'escalate', 'write',
]);

function sentences(body: string): string[] {
  // A sentence ends at a period, then a space or the end. Abbreviations are
  // not part of the tour vocabulary.
  return body
    .split(/(?<=\.)\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function words(s: string): number {
  return s.split(/\s+/).filter(Boolean).length;
}

function textProblems(text: string): string[] {
  const out: string[] = [];
  if (/[—–]/.test(text)) out.push('em or en dash');
  if (/[!]/.test(text)) out.push('exclamation mark');
  if (/[()]/.test(text)) out.push('parenthesis');
  if (/;/.test(text)) out.push('semicolon');
  if (/\s-\s/.test(text)) out.push('spaced hyphen used as a dash');
  if (/\bnot\b[^.]*\bbut\b/i.test(text)) out.push('"not X but Y"');
  for (const re of BANNED) if (re.test(text)) out.push(`banned word ${re}`);
  return out;
}

function tourProblems(tour: Tour): string[] {
  const out: string[] = [];
  const anchors = new Set<string>();
  for (const [i, step] of tour.steps.entries()) {
    const at = `step ${i + 1} (${step.anchor})`;
    if (!/^[a-z0-9][a-z0-9-]*$/.test(step.anchor)) out.push(`${at}: anchor is not lowercase with hyphens`);
    if (anchors.has(step.anchor)) out.push(`${at}: anchor used twice`);
    anchors.add(step.anchor);
    const t = step.title;
    if (!t.trim()) out.push(`${at}: empty title`);
    if (words(t) > 5) out.push(`${at}: title longer than 5 words`);
    if (/[.?:]$/.test(t)) out.push(`${at}: title ends in punctuation`);
    if (!/^[A-Z⌘0-9]/.test(t)) out.push(`${at}: title does not start with a capital`);
    for (const p of textProblems(t)) out.push(`${at}: title: ${p}`);
    const ss = sentences(step.body);
    if (ss.length < 1 || ss.length > 3) out.push(`${at}: body has ${ss.length} sentences, 1 to 3 allowed`);
    for (const s of ss) {
      if (!s.endsWith('.')) out.push(`${at}: sentence does not end with a period: "${s}"`);
      const first = s.split(/\s+/, 1)[0].toLowerCase();
      const cap = IMPERATIVE.has(first) ? 20 : 25;
      if (words(s) > cap) out.push(`${at}: ${words(s)} words, cap ${cap}: "${s}"`);
    }
    for (const p of textProblems(step.body)) out.push(`${at}: body: ${p}`);
  }
  return out;
}

describe('tour content', () => {
  it('defines a wave by the gap that the Event timeline uses', () => {
    // "A wave is a run of documents" gave "run" a second meaning, and "no
    // long gap" did not state the 30-minute rule of the section intro.
    const bodies = ALL_TOURS.flatMap((t) => t.steps.map((s) => s.body));
    const step = ALL_TOURS.flatMap((t) => t.steps).find((s) => s.anchor === 'hunt-event-timeline');
    expect(step?.body.startsWith('The Event timeline lists')).toBe(true);
    expect(step?.body).toContain(
      'A new wave starts after a gap of more than 30 minutes between two documents.',
    );
    for (const body of bodies) {
      expect(body).not.toMatch(/\brun of documents\b/);
      // The section title is "Event timeline", so the step names it that way.
      expect(body).not.toMatch(/\b[Tt]he event timeline\b/);
    }
  });

  // The outcome chart now leads the Alerts page, and Setup health leads the
  // operator panels of Status. Both came from the Dashboard, and its tour
  // explained both. Each tour names its new panel, and each version moved, so
  // a returning operator sees the tour again (design refresh review, R28 and
  // R30).
  it('names the panels that the Dashboard handed to Alerts and Status', () => {
    const body = (t: Tour, anchor: string) => t.steps.find((s) => s.anchor === anchor)?.body ?? '';
    expect(body(ALERTS_TOUR, 'alerts-outcomes')).toContain('sets the filter of the list');
    expect(body(STATUS_TOUR, 'status-setup-health')).toContain(
      'Re-check runs the checks now and ignores the 10 minute cache.',
    );
    expect(ALERTS_TOUR.version).toBeGreaterThanOrEqual(2);
    expect(STATUS_TOUR.version).toBeGreaterThanOrEqual(2);
    // The chart leads the Alerts page, so its step follows the header.
    expect(ALERTS_TOUR.steps.map((s) => s.anchor).slice(0, 2)).toEqual(['alerts-header', 'alerts-outcomes']);
    // NEGATIVE CONTROL. The steps that pin owner rules stay: Acknowledge
    // writes with no confirm, and the window of Bulk Investigate.
    expect(body(ALERTS_TOUR, 'alerts-select')).toContain('Acknowledge writes to Security Onion with no confirm.');
    expect(body(ALERTS_TOUR, 'alerts-header')).toContain('The page time filter does not change this window.');
  });

  // Review of the design refresh, R36 and X8. The page, the breadcrumb and the
  // row control name the page "Investigation". The first step of its tour
  // named it "Investigation report".
  it('names the investigation page Investigation, as the page does', () => {
    const header = INVESTIGATION_TOUR.steps.find((s) => s.anchor === 'investigation-header');
    expect(header?.title).toBe('Investigation');
    for (const s of INVESTIGATION_TOUR.steps) {
      expect(`${s.title} ${s.body}`).not.toMatch(/\breport\b/i);
    }
    // NEGATIVE CONTROL. The step keeps the facts of the header.
    expect(header?.body).toContain('The header shows the name and the id of the investigation, its status and its duration.');
  });

  it('gives every tour a unique id and a positive version', () => {
    const ids = ALL_TOURS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const t of ALL_TOURS) {
      expect(t.id).toMatch(/^[a-z][a-z0-9-]{0,47}$/);
      expect(Number.isInteger(t.version) && t.version >= 1).toBe(true);
      expect(tourById(t.id)).toBe(t);
    }
  });

  it('keeps the welcome tour to six steps over the shell', () => {
    expect(WELCOME_TOUR.steps.length).toBeGreaterThan(0);
    expect(WELCOME_TOUR.steps.length).toBeLessThanOrEqual(6);
    expect(WELCOME_TOUR.routes).toEqual([]);
    expect(tourProblems(WELCOME_TOUR)).toEqual([]);
  });

  it.each(PAGE_TOURS.map((t) => [t.id, t] as const))('tour %s: 3 to 7 steps in STE', (_id, tour) => {
    expect(tour.steps.length).toBeGreaterThanOrEqual(3);
    expect(tour.steps.length).toBeLessThanOrEqual(7);
    expect(tour.routes.length).toBeGreaterThan(0);
    expect(tourProblems(tour)).toEqual([]);
  });

  it('maps every in-shell route to its page tour', () => {
    const cases: [string, string][] = [
      ['/needs-you', 'needs-you'],
      ['/campaigns/7', 'campaign'],
      ['/alerts', 'alerts'],
      ['/investigations', 'investigations'],
      ['/investigation/01J0000000000000000000000', 'investigation'],
      ['/hunts', 'hunts'],
      ['/hunts/01J0000000000000000000000', 'hunt'],
      ['/leads/17', 'lead'],
      ['/hosts', 'hosts'],
      ['/hosts/192.0.2.10', 'host'],
      ['/entity/alice', 'entity'],
      ['/config', 'settings'],
      ['/operate', 'status'],
      ['/backtest', 'backtest'],
      ['/runbooks', 'runbooks'],
      ['/notifications', 'notifications'],
    ];
    for (const [path, id] of cases) expect(pageTourFor(path)?.id, path).toBe(id);
    expect(pageTourFor('/no-such-page')).toBeUndefined();
  });

  // Each tab of the Hunt Console has its own tour (design refresh review,
  // R13 and R41).
  it('maps each tab of the Hunt Console to the tour of that tab', () => {
    expect(pageTourFor('/hunts', '')?.id).toBe('hunts');
    expect(pageTourFor('/hunts', '?tab=leads')?.id).toBe('hunts');
    expect(pageTourFor('/hunts', '?tab=hunts&kind=chat')?.id).toBe('hunts-tab-hunts');
    expect(pageTourFor('/hunts', '?tab=analytics&hits=unread')?.id).toBe('hunts-tab-analytics');
    // NEGATIVE CONTROL. A tab parameter on a page with one tour keeps that
    // tour, and a tour of a tab never answers for another page.
    expect(pageTourFor('/alerts', '?tab=hunts')?.id).toBe('alerts');
    expect(pageTourFor('/hunts/01J0000000000000000000000', '?tab=hunts')?.id).toBe('hunt');
  });

  it('catches the faults it names', () => {
    const bad: Tour = {
      id: 'bad',
      version: 1,
      name: 'Bad',
      routes: ['/bad'],
      steps: [
        { anchor: 'Bad_Anchor', title: 'a title.', body: 'Simply press it — now!' },
        {
          anchor: 'two',
          title: 'Two',
          body: 'Press the button and then press the other button and then read every one of the many rows in the list.',
        },
      ],
    };
    const problems = tourProblems(bad).join('\n');
    for (const want of ['lowercase', 'punctuation', 'capital', 'em or en dash', 'exclamation', 'banned word', 'cap 20']) {
      expect(problems).toContain(want);
    }
  });
});

// Walk 3 (2026-12-06, shell-x9): step 1 of the Needs you tour named two
// counts, and the header of the page holds one count.
describe('the Needs you tour', () => {
  it('names the one count of the header in step 1', () => {
    const body = NEEDS_YOU_TOUR.steps[0].body;
    expect(body).not.toMatch(/two counts/);
    expect(body).toContain('The header states the count.');
  });
});
