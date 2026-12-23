// Review 2, B1: the headline leans on citations that did not resolve. The
// page stated "2 citations did not resolve." under Cited evidence only. It
// now states "N valid, M not resolved." there, and a note under the headline.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { citationCountWords, headlineUnresolvedNote, Investigation } from './Investigation';

const RATIONALE = 'The rule marks a trojan download of severity Major (event_raw.signature_severity).';

const fixture = (citations: Inv['citations']): Inv =>
  ({
    id: 'INV-1',
    groupId: 'doc-1',
    name: 'ET MALWARE download',
    kind: 'alert',
    host: '10.20.10.24',
    ip: '162.243.103.246',
    verdict: 'true_positive',
    conf: 0.75,
    rationale: RATIONALE,
    summary: [{ t: 'text', v: RATIONALE }],
    citations,
    status: 'complete',
    elapsedLabel: '7m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as unknown as Inv;

const mount = (citations: Inv['citations']) =>
  render(
    <MemoryRouter>
      <Investigation inv={fixture(citations)} layout="page" />
    </MemoryRouter>,
  );

describe('citations that did not resolve', () => {
  it('states the valid and the unresolved counts under Cited evidence', () => {
    mount([
      { text: 'alert.rule_name', kind: 'path', target: 'alert.rule_name', resolved: true },
      { text: 'alert.src_ip', kind: 'path', target: 'alert.src_ip', resolved: true },
      { text: 'event_raw.signature_severity', kind: 'path', target: 'event_raw.signature_severity', resolved: false },
    ]);
    expect(screen.getByTestId('citation-counts')).toHaveTextContent('2 valid, 1 not resolved.');
  });

  it('puts a note under the headline that names the unresolved field of the headline', () => {
    mount([
      { text: 'alert.rule_name', kind: 'path', target: 'alert.rule_name', resolved: true },
      { text: 'event_raw.signature_severity', kind: 'path', target: 'event_raw.signature_severity', resolved: false },
    ]);
    const note = screen.getByTestId('headline-unresolved');
    expect(note.textContent).toContain('This verdict rests in part on 1 citation that did not resolve.');
    expect(note.textContent).toMatch(/The headline names a field among them: .+\./);
  });

  it('NEGATIVE CONTROL: no note and no count when each citation resolved', () => {
    mount([{ text: 'alert.rule_name', kind: 'path', target: 'alert.rule_name', resolved: true }]);
    expect(screen.queryByTestId('headline-unresolved')).toBeNull();
    expect(screen.queryByTestId('citation-counts')).toBeNull();
  });
});

describe('the words', () => {
  it('counts in the form of the timeline step', () => {
    expect(citationCountWords(15, 2)).toBe('15 valid, 2 not resolved.');
  });
  it('names no field when the headline names none of them', () => {
    expect(headlineUnresolvedNote(2, [])).toBe('This verdict rests in part on 2 citations that did not resolve.');
    expect(headlineUnresolvedNote(2, ['Rule class', 'Rule severity'])).toBe(
      'This verdict rests in part on 2 citations that did not resolve. The headline names fields among them: Rule class and Rule severity.',
    );
  });
});
