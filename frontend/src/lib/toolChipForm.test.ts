// Seam X6: one hunt page read "Host record of 10.1.10.11" and another
// "Host record: 10.1.10.11". The call form and the colon form of a tool
// citation now read in one form, the noun, a colon and the argument, in each
// reader that prints a tool chip: the citation chip of a hunt finding
// (citationWords), the evidence chip of a promoted finding (findingCitation)
// and the check of a Needs you row (citedToolWords).
import { describe, expect, it } from 'vitest';
import { findingCitation } from './citations';
import { citationWords, toolLabel } from './toolLabels';
import { citedToolWords } from '../screens/NeedsYou';

const FORMS = ['t_host_dossier(10.1.10.11)', 't_host_dossier:10.1.10.11', 't_host_dossier: 10.1.10.11', 't_host_dossier 10.1.10.11'];

describe('a tool chip with one argument', () => {
  it('reads one form in every reader', () => {
    for (const raw of FORMS) {
      expect(citationWords(raw)).toBe('Host record: 10.1.10.11');
      expect(findingCitation(raw)).toMatchObject({ kind: 'text', label: 'Host record: 10.1.10.11' });
    }
    // The Needs you check names the tool and its result in two cells, with
    // the same noun.
    const check = citedToolWords({ text: 'tool t_host_dossier:10.1.10.11', target: 't_host_dossier' });
    expect(check).toEqual({ words: 'Host record', result: '10.1.10.11' });
    expect(toolLabel('t_host_dossier')).toBe('Host record');
  });

  it('NEGATIVE CONTROL: a document id stays a document, and no reader writes "of"', () => {
    expect(citationWords('tel-doc-000001')).toBeNull();
    expect(findingCitation('tel-doc-000001')).toEqual({ kind: 'document', id: 'tel-doc-000001' });
    for (const raw of FORMS) expect(citationWords(raw)).not.toMatch(/ of /);
    // A tool with no argument reads its noun alone.
    expect(citationWords('t_first_seen')).toBe('First sighting');
  });

  // Round 3 H3: the Campaign 3 hunt showed the argument first and the tool
  // in parentheses, raw.
  it('reads the tool in parentheses after its argument', () => {
    expect(citationWords('window 2026-10-23T21:12Z to 2026-11-22T21:12Z (t_query_events_oql)')).toMatch(
      /^Event search: window 2026-10-23 21:12 UTC to 2026-11-22 21:12 UTC$/,
    );
    // NEGATIVE CONTROL: an id with no space and a parenthesis stays an id.
    expect(citationWords('doc(t_query_events_oql)')).toBeNull();
  });
});
