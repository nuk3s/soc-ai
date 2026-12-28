// Review 2, B1: the headline leans on citations that did not resolve. The
// page stated "2 citations did not resolve." under Cited evidence only. It
// now lists them in a group there, and states a note under the headline.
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

import { headlineUnresolvedNote, Investigation } from './Investigation';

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
  it('names the unresolved citations under Cited evidence', () => {
    mount([
      { text: 'alert.rule_name', kind: 'path', target: 'alert.rule_name', resolved: true },
      { text: 'alert.src_ip', kind: 'path', target: 'alert.src_ip', resolved: true },
      { text: 'event_raw.signature_severity', kind: 'path', target: 'event_raw.signature_severity', resolved: false },
    ]);
    const group = screen.getByTestId('unresolved-citations');
    expect(group.textContent).toContain('Not found in the evidence:');
    expect(group.querySelectorAll('[data-resolved="false"]')).toHaveLength(1);
  });

  it('puts a note under the headline that names the unresolved field of the headline', () => {
    mount([
      { text: 'alert.rule_name', kind: 'path', target: 'alert.rule_name', resolved: true },
      { text: 'event_raw.signature_severity', kind: 'path', target: 'event_raw.signature_severity', resolved: false },
    ]);
    const note = screen.getByTestId('headline-unresolved');
    expect(note.textContent).toContain('This verdict rests in part on 1 citation that is not in the evidence of this investigation.');
    expect(note.textContent).toMatch(/The headline names a field among them: .+\./);
    // Panel 1.6.2, M7: small grey text under a bold claim hid the limit.
    expect(note.className).toContain('text-body');
    expect(note.className).not.toMatch(/text-meta|text-dim/);
    expect(note.querySelector('svg.text-warn')).not.toBeNull();
  });

  it('NEGATIVE CONTROL: no note and no group when each citation resolved', () => {
    mount([{ text: 'alert.rule_name', kind: 'path', target: 'alert.rule_name', resolved: true }]);
    expect(screen.queryByTestId('headline-unresolved')).toBeNull();
    expect(screen.queryByTestId('unresolved-citations')).toBeNull();
  });
});

describe('the words', () => {
  it('names no field when the headline names none of them', () => {
    expect(headlineUnresolvedNote(2, [], 3)).toBe('This verdict rests in part on 2 citations that are not in the evidence of this investigation.');
    expect(headlineUnresolvedNote(2, ['Rule class', 'Rule severity'], 3)).toBe(
      'This verdict rests in part on 2 citations that are not in the evidence of this investigation. The headline names fields among them: Rule class and Rule severity.',
    );
  });
});
