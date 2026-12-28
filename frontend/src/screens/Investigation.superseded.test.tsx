// A run a newer run replaced (dogfood 2026-10-06, investigation S1).
// "Request more info" started a new run that reached true positive 0.65 on
// the same alert, and the older page kept its needs more info verdict and its
// live buttons. The page now names the newer run and its verdict, links it,
// and turns its actions off. The control: the newest run keeps its buttons.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { Investigation, supersededSentence } from './Investigation';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-OLD',
    groupId: 'ev-1',
    name: 'SSH scan',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '—',
    verdict: 'needs_more_info',
    conf: 0.5,
    rationale: 'The model needs the auth log.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [{ id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'r' }],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const mount = (i: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="page" />
    </MemoryRouter>,
  );

describe('a run a newer run replaced', () => {
  it('names the newer verdict, links it and turns the actions off', () => {
    mount(
      inv({
        supersededBy: 'INV-NEW',
        supersededRun: { id: 'INV-NEW', status: 'complete', verdict: 'true_positive', conf: 0.65 },
      }),
    );
    const banner = screen.getByTestId('superseded-banner');
    expect(banner.textContent).toContain('A newer investigation on this alert reached true positive (0.65).');
    // The link to the newer investigation is the one primary of the record
    // (triage-x6).
    const open = screen.getByRole('link', { name: 'Open the newer investigation' });
    expect(open.getAttribute('href')).toBe('/investigation/INV-NEW');
    expect(open.getAttribute('data-variant')).toBe('primary');
    // The record offers no write and no Dismiss. The card states the reason,
    // and the block has no head line: its heading says that the page is a
    // record (CI-29).
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Dismiss/ })).toBeNull();
    expect(screen.getByTestId('action-locked')).toBeInTheDocument();
    expect(screen.queryByTestId('actions-head')).toBeNull();
    expect(screen.getByRole('heading', { name: 'This page is a record' })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('Nothing waits on you.');
    // The record lists no question, so no open questions call shows: no
    // Investigate again, no chat link and no "Start a new
    // investigation" (review 2026-12-06, triage-x6).
    expect(screen.queryByRole('button', { name: /Investigate again with these questions/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Resolve in chat/ })).toBeNull();
    expect(screen.queryByTestId('open-questions')).toBeNull();
    expect(document.body.textContent).not.toContain('Start a new investigation');
  });

  it('keeps the recorded questions of a record, with no button', () => {
    mount(
      inv({
        openQuestions: ['Did the host run the dropped file?'],
        supersededBy: 'INV-NEW',
        supersededRun: { id: 'INV-NEW', status: 'complete', verdict: 'true_positive', conf: 0.65 },
      }),
    );
    expect(screen.getByTestId('open-questions').textContent).toContain('Did the host run the dropped file?');
    expect(screen.queryByRole('button', { name: /Investigate again with these questions/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Resolve in chat/ })).toBeNull();
  });

  it('control: the newest run has no banner and keeps its buttons', () => {
    mount(inv());
    expect(screen.queryByTestId('superseded-banner')).toBeNull();
    expect(screen.getByRole('button', { name: /Escalate to case/ })).not.toBeDisabled();
    for (const b of screen.getAllByRole('button', { name: 'Investigate again' })) expect(b).not.toBeDisabled();
  });

  it('says a newer run is in progress while it runs', () => {
    expect(supersededSentence({ id: 'x', status: 'running' })).toBe(
      'A newer investigation on this alert is in progress.',
    );
    expect(supersededSentence(null)).toBe('A newer investigation on this alert replaced this one.');
  });
});

// shell-x10 (review 2026-12-06): the two columns of the page had two gaps,
// 24 px and 16 px. One gap, 24 px.
describe('the gap between the panels of the page', () => {
  it('is 24 px in the column and in the rail', () => {
    mount(inv());
    expect(screen.getByTestId('investigation-column').className).toContain('gap-6');
    expect(screen.getByTestId('investigation-rail').className).toContain('gap-6');
    expect(screen.getByTestId('investigation-rail').className).not.toContain('gap-4');
  });
});
