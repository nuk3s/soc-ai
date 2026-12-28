// The glossary text follows the prose standard of the repository (CLAUDE.md,
// ASD-STE100). A reader checks the rest: one topic for each sentence and the
// active voice.
import { describe, expect, it } from 'vitest';
import { GLOSSARY } from './glossary';

const BANNED: RegExp[] = [
  /\bsimply\b/i,
  /\bjust\b/i,
  /\bsilently\b/i,
  /\bquietly\b/i,
  /\bhonest(ly)?\b/i,
  /\brather than\b/i,
  /\binstead of\b/i,
  /\bnot merely\b/i,
  /\bkinds?\b/i,
  /\bestate\b/i,
  /\.\.\./,
  /[–—]/,
  /[()]/,
];

const sentences = (text: string) => text.split(/(?<=\.)\s+/).filter(Boolean);
const words = (s: string) => s.split(/\s+/).filter(Boolean).length;

describe('the glossary', () => {
  // The terms that review 1 F3, review 2 E5 and the task name. The term
  // keeps the word that the console shows.
  const REQUIRED = [
    'Lead',
    'Hunt',
    'Shadow hit',
    'Standing decision',
    'Departure',
    'Oracle',
    'Checked evidence',
    'Weak evidence',
    'Campaign',
    'Finding',
    'Dossier',
    'Baseline',
    'Sweep',
    'Housekeeping',
    'Hold',
    'Left to you',
    'Locked action',
    'Follow-up queries',
    'Pivots',
    'Served by',
    'Started by',
    'Action on the target',
    'Beyond the authorization',
    'Shadow',
    'Live',
    'Analytic',
    'Observation',
    'Verdict',
    'Alert',
    'Grid',
    'Store',
    'Profile',
    'Party',
    'Stage',
    'Link',
    'Attack class',
    'Investigation',
    'The model',
    // Panel of 1.6.2, U4: the words that the testers did not find.
    'Acknowledge',
    'Archive',
    'Blind',
    'Case',
    'Confidence',
    'Dismiss',
    'Escalate',
    'Fleet condition',
    'Impact',
    'Impact unknown',
    'Same two machines',
    'Untriaged',
    'Waits',
    'Wave',
    'Weak guess',
  ];

  it.each(REQUIRED)('defines %s', (term) => {
    expect(GLOSSARY.map((e) => e.term)).toContain(term);
  });

  it('names both effects of Dismiss, and the acknowledge of Escalate', () => {
    const of = (term: string) => GLOSSARY.find((e) => e.term === term)?.definition ?? '';
    expect(of('Dismiss')).toMatch(/declines its waiting actions/);
    expect(of('Dismiss')).toMatch(/notification/);
    expect(of('Escalate')).toMatch(/acknowledged/);
  });

  // Needs you says "sweeps of Alerts added N of the M investigations", and the
  // entry named the analytic sweep only (final review, words 1).
  it('names the two sweeps', () => {
    const sweep = GLOSSARY.find((e) => e.term === 'Sweep')?.definition ?? '';
    expect(sweep).toMatch(/analytic sweep reads the grid/);
    expect(sweep).toMatch(/A sweep of Alerts investigates alert groups/);
  });

  it('lists the terms once each, in the order of the alphabet', () => {
    const terms = GLOSSARY.map((e) => e.term);
    expect(new Set(terms).size).toBe(terms.length);
    expect(terms).toEqual([...terms].sort((a, b) => a.localeCompare(b)));
  });

  it.each(GLOSSARY.map((e) => [e.term, e.definition] as const))(
    '%s: at most two sentences of 25 words, each with a period, in the prose rules',
    (_term, definition) => {
      const ss = sentences(definition);
      expect(ss.length).toBeGreaterThanOrEqual(1);
      expect(ss.length).toBeLessThanOrEqual(2);
      for (const s of ss) {
        expect(s.endsWith('.')).toBe(true);
        expect(words(s)).toBeLessThanOrEqual(25);
      }
      for (const re of BANNED) expect(definition).not.toMatch(re);
    },
  );
});
