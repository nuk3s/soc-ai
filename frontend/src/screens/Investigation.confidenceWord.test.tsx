// The confidence word and the rule severity (dogfood 2026-10-06, W1 and C2).
// 0.62 rendered like 0.90, and the rule severity sat in the confidence row at
// equal weight. The word comes from confidenceWord, with the thresholds in
// the tooltip. The severity moves to a row of its own, labelled.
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

import { CONFIDENCE_TIP, Investigation, RULE_SEVERITY_TIP } from './Investigation';

const inv = (conf: number, over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Rule',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '198.51.100.2',
    srcIp: '192.0.2.1',
    dstIp: '198.51.100.2',
    verdict: 'true_positive',
    conf,
    sev: 'high',
    rationale: 'Bad.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const mount = (conf: number, over: Partial<Inv> = {}) =>
  render(
    <MemoryRouter>
      <Investigation inv={inv(conf, over)} layout="page" />
    </MemoryRouter>,
  );

describe('the confidence word', () => {
  it.each([
    [0.9, 'High confidence'],
    [0.75, 'Medium confidence'],
    [0.62, 'Low confidence'],
  ])('reads %s as "%s"', (conf, word) => {
    mount(conf);
    expect(screen.getByTestId('confidence-word').textContent).toBe(word);
  });

  // Panel 1.6.2, M7: the page read "High confidence" over a verdict whose
  // citations were in part not in the evidence. The number stays, and the
  // lower words stay, because they are a warning too.
  const cited = (resolved: boolean | null): Partial<Inv> => ({
    citations: [
      { text: 'alert.rule_name', kind: 'path', target: 'alert.rule_name', resolved: true },
      { text: 'alert.src_ip', kind: 'path', target: 'alert.src_ip', resolved },
    ],
  });

  it('does not say High when a citation is not in the evidence', () => {
    mount(0.85, cited(false));
    expect(screen.getByTestId('investigation-aside').textContent).toContain('0.85');
    expect(screen.queryByTestId('confidence-word')).toBeNull();
    expect(screen.getByTestId('investigation-aside').textContent).not.toContain('High');
  });

  it.each([
    [0.75, false, 'Medium confidence'],
    [0.62, false, 'Low confidence'],
    [0.85, true, 'High confidence'],
    [0.85, null, 'High confidence'],
  ])('NEGATIVE CONTROL: %s with a citation that reads %s says "%s"', (conf, resolved, word) => {
    mount(conf, cited(resolved));
    expect(screen.getByTestId('confidence-word').textContent).toBe(word);
  });

  it('names the thresholds in the tooltip', () => {
    mount(0.62);
    expect(screen.getByTestId('confidence-word').closest('[title]')?.getAttribute('title')).toBe(
      CONFIDENCE_TIP,
    );
    expect(CONFIDENCE_TIP).toContain('0.80');
    expect(CONFIDENCE_TIP).toContain('0.70');
  });

  it('labels the severity as the alert severity, apart from the confidence', () => {
    mount(0.9);
    const sev = screen.getByTestId('rule-severity');
    expect(sev.getAttribute('title')).toBe(RULE_SEVERITY_TIP);
    // Sentence case: caps are for a column head and a brief label only.
    expect(sev.textContent).toContain('Alert severity');
    // Round 3 part 2, P4: the tooltip names the second field, the severity
    // of the rule metadata, so "High" beside "Informational" reads as two fields.
    expect(sev.getAttribute('title')).toContain('rule metadata severity');
    // Negative control: the severity is not in the row that holds the confidence.
    const confRow = screen.getByTestId('confidence-word').closest('[title]')?.parentElement;
    expect(confRow?.contains(sev)).toBe(false);
    expect(screen.getByTestId('verdict-context').contains(sev)).toBe(true);
  });
});
