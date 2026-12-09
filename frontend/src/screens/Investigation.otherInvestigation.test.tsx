// Review of the design refresh, Y4. One Investigation serves each
// investigation that it gets. The reset on a change of the investigation
// left out three read-only panels: the document of a cited field, the text of
// the model before an override, and a drafted detection. A panel of A stayed
// open on B. A cited document of A showed over the report of B, the prior
// text of B opened with no press, and the drafted rule of A showed on B with
// its Copy and its Download. Each one is a panel of the investigation that
// opened it. A poll of the same investigation keeps them open.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import type { AboutInfo, Investigation as Inv, SigmaDraft } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn(),
  getActionScope: vi.fn().mockResolvedValue(null),
  getEvent: vi.fn(() => new Promise(() => {})),
  draftInvestigationDetection: vi.fn(),
}));

import { draftInvestigationDetection, getAbout } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { Investigation } from './Investigation';

const about: AboutInfo = {
  version: '1.0.0',
  repo_url: 'https://example.test/soc-ai',
  license: 'MIT',
  update_check_enabled: false,
  general_chat_enabled: true,
  sigma_authoring_enabled: true,
};

const report = (id: string, over: Partial<Inv> = {}): Inv =>
  ({
    id,
    groupId: `ev-${id}`,
    name: `Rule of ${id}`,
    kind: 'suricata',
    host: '10.20.30.5',
    ip: '10.40.50.7',
    verdict: 'true_positive',
    conf: 0.9,
    rationale: `The verdict of ${id}.`,
    summary: [{ t: 'text', v: `The summary of ${id}.` }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const wrap = (i: Inv) => (
  <ToastProvider>
    <MemoryRouter>
      <ShellProvider>
        <Investigation inv={i} layout="drawer" />
      </ShellProvider>
    </MemoryRouter>
  </ToastProvider>
);

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAbout).mockResolvedValue(about);
});

// A report that cites one field of one document.
const citing = (id: string) =>
  report(id, {
    citations: [
      { text: 'source.ip', kind: 'path', target: 'source.ip', resolved: true, documentId: `doc-of-${id}`, value: '10.20.30.5' },
    ],
  });

// A report with an analyst verdict. The text of the model folds under a label.
const overridden = (id: string) =>
  report(id, {
    rationale: `Verdict set by alice on ${id}.`,
    summary: [{ t: 'text', v: `The model text of ${id}.` }],
    resolution: {
      original_verdict: 'false_positive',
      resolved_via: 'manual',
      resolved_by: 'alice',
      resolved_at: '2026-10-06T11:09:00+00:00',
    },
  });

// A confirmed finding investigation. It can draft a detection.
const finding = (id: string) =>
  report(id, {
    kind: 'hunt',
    huntId: `hunt-of-${id}`,
    huntObjective: `The objective of ${id}`,
  });
const draftOf = (id: string): SigmaDraft => ({
  title: `The drafted rule of ${id}`,
  sigma_yaml: `title: drafted rule of ${id}\n`,
  oql: 'event.dataset:zeek.conn',
  rationale: 'r',
  validator_note: null,
  schema_ok: true,
  dry_run: null,
});

const priorToggle = () => within(screen.getByTestId('pre-override-summary')).getByRole('button');
const draftButton = () => screen.findByRole('button', { name: /draft detection/i });

describe('a read-only panel after a change of the investigation', () => {
  it('closes the cited document of A on B', () => {
    const view = render(wrap(citing('INV-1')));
    fireEvent.click(screen.getByTestId('cited-path'));
    expect(screen.getByTestId('document-id')).toHaveTextContent('doc-of-INV-1');
    view.rerender(wrap(citing('INV-2')));
    expect(screen.queryByTestId('document-id')).toBeNull();
  });

  it('opens B with the text of the model folded', () => {
    const view = render(wrap(overridden('INV-1')));
    fireEvent.click(priorToggle());
    expect(screen.getByText('The model text of INV-1.')).toBeInTheDocument();
    view.rerender(wrap(overridden('INV-2')));
    expect(priorToggle()).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('The model text of INV-2.')).toBeNull();
  });

  it('shows no drafted rule of A on B', async () => {
    vi.mocked(draftInvestigationDetection).mockImplementation((id: string) => Promise.resolve(draftOf(id)));
    const view = render(wrap(finding('INV-1')));
    fireEvent.click(await draftButton());
    expect(await screen.findByText('The drafted rule of INV-1')).toBeInTheDocument();
    view.rerender(wrap(finding('INV-2')));
    expect(screen.queryByText('The drafted rule of INV-1')).toBeNull();
    expect(screen.queryByRole('button', { name: /copy rule|download \.yml/i })).toBeNull();
    fireEvent.click(await draftButton());
    expect(await screen.findByText('The drafted rule of INV-2')).toBeInTheDocument();
    expect(vi.mocked(draftInvestigationDetection).mock.calls).toEqual([['INV-1'], ['INV-2']]);
  });

  it('shows no late draft of A on B', async () => {
    let land: (d: SigmaDraft) => void = () => {};
    vi.mocked(draftInvestigationDetection).mockImplementation(() => new Promise((resolve) => { land = resolve; }));
    const view = render(wrap(finding('INV-1')));
    fireEvent.click(await draftButton());
    view.rerender(wrap(finding('INV-2')));
    await act(async () => land(draftOf('INV-1')));
    expect(screen.queryByText('The drafted rule of INV-1')).toBeNull();
    expect(await draftButton()).toBeEnabled();
  });
});

describe('a read-only panel after a poll of the same investigation', () => {
  it('NEGATIVE CONTROL: keeps the cited document open', () => {
    const view = render(wrap(citing('INV-1')));
    fireEvent.click(screen.getByTestId('cited-path'));
    view.rerender(wrap({ ...citing('INV-1'), elapsedLabel: '2m' }));
    expect(screen.getByTestId('document-id')).toHaveTextContent('doc-of-INV-1');
  });

  it('NEGATIVE CONTROL: keeps the text of the model open', () => {
    const view = render(wrap(overridden('INV-1')));
    fireEvent.click(priorToggle());
    view.rerender(wrap({ ...overridden('INV-1'), elapsedLabel: '2m' }));
    expect(priorToggle()).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('The model text of INV-1.')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: keeps the drafted rule', async () => {
    vi.mocked(draftInvestigationDetection).mockImplementation((id: string) => Promise.resolve(draftOf(id)));
    const view = render(wrap(finding('INV-1')));
    fireEvent.click(await draftButton());
    await screen.findByText('The drafted rule of INV-1');
    view.rerender(wrap({ ...finding('INV-1'), elapsedLabel: '2m' }));
    await waitFor(() => expect(screen.getByText('The drafted rule of INV-1')).toBeInTheDocument());
    expect(draftInvestigationDetection).toHaveBeenCalledTimes(1);
  });
});
