// Review 2026-12-05, B5: the parent headers of Settings were caps beside the
// sentence-case titles. They now show in sentence case. The label stays the
// key of the layout.
import { describe, expect, it } from 'vitest';
import { PARENT_ORDER, parentTitle } from './configLayout';

describe('parentTitle', () => {
  it('shows each parent header in sentence case', () => {
    expect(PARENT_ORDER.map(parentTitle)).toEqual([
      'Models & reasoning',
      'Triage & workflow',
      'Retrieval & memory',
      'Privacy & egress',
      'Data & enrichment',
      'System',
    ]);
  });

  it('NEGATIVE CONTROL: keeps an acronym in capitals', () => {
    expect(parentTitle('SIEM & Search')).toBe('SIEM & search');
  });
});
