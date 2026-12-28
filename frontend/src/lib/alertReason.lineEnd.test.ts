// A list of citations that ends at a line end (leftover L-06). The list had
// to end with a full stop or at the end of the text, so a list before a new
// line stayed in the reason of the row.
import { describe, expect, it } from 'vitest';
import { plainReason } from './alertReason';

describe('a list of citations at a line end', () => {
  it.each([
    ['The host sent the file.\nCitations: alert.severity, t_enrich_ip\nThe server took it.'],
    ['The host sent the file.\r\nCitations: alert.severity and t_enrich_ip \r\nThe server took it.'],
  ])('goes: %j', (text) => {
    const line = plainReason(text);
    expect(line).not.toMatch(/citation|severity|enrich/i);
    expect(line.replace(/\s+/g, ' ')).toBe('The host sent the file. The server took it.');
  });

  it('goes before an empty line', () => {
    expect(plainReason('The host sent the file. Citations: alert.severity\n\nThe server took it.').replace(/\s+/g, ' ')).toBe(
      'The host sent the file. The server took it.',
    );
  });

  it('NEGATIVE CONTROL: a sentence that wraps after a field keeps its words', () => {
    expect(plainReason('It has gaps; citations: alert.severity\nis low.')).toContain('citations:');
    expect(plainReason('The report has no citations: alert.severity\nThe alert is old.')).toContain('no citations:');
  });
});
