// The names on the investigation page (visual dogfood of 1.6.2): the new
// investigation (CI-03), the block with no recorded question (CI-05), the
// reason of an override (CI-25) and the starter (HHC-17).
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  requestMoreInfo: vi.fn(),
}));

import { requestMoreInfo } from '../lib/api';
import { renderOpen as render } from '../test/openFolds';
import { Investigation, newRunConfirmText } from './Investigation';

const META = {
  model: 'test-model',
  pivots: 0,
  toolCalls: 2,
  ranBy: 'avery',
  ranAt: '2026-12-01T10:00:00Z',
  eventAt: '2026-12-01T09:00:00Z',
};

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Script tag in a URI',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '192.0.2.1',
    verdict: 'needs_more_info',
    conf: 0.55,
    rationale: 'The response of the server is not known.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    openQuestions: [],
    meta: META,
    ...over,
  }) as unknown as Inv;

const mount = (i: Inv, layout: 'page' | 'drawer' = 'page') =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout={layout} />
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(requestMoreInfo).mockReset();
});

describe('CI-05: an open verdict with no recorded question', () => {
  it('shows the sentence and no heading, and no control names questions', () => {
    const { container } = mount(inv());
    const block = screen.getByTestId('open-questions');
    expect(within(block).queryByText('Open questions')).toBeNull();
    expect(block).toHaveTextContent('The model needs more evidence to settle this verdict.');
    expect(block).toHaveTextContent('Start a new investigation. You can also resolve the verdict in chat.');
    const button = within(block).getByRole('button', { name: 'Investigate again' });
    expect(button).toHaveAttribute('title', 'This button starts a new investigation of the alert.');
    expect(container.textContent).not.toContain('with these questions');
    expect(screen.getByTestId('flow-strip').textContent).toContain('Investigate again');
  });

  it('names the button of the page in the confirm and in the error', async () => {
    vi.mocked(requestMoreInfo).mockRejectedValue(new Error('offline'));
    mount(inv());
    fireEvent.click(within(screen.getByTestId('open-questions')).getByRole('button', { name: 'Investigate again' }));
    await waitFor(() =>
      expect(screen.getByTestId('open-questions').textContent).toContain('The API gave no answer to "Investigate again".'),
    );
    const stakes = { analyst: { verdict: 'true_positive', by: 'avery', otherRun: false }, replay: false, live: null };
    const said = (hasQuestions: boolean) =>
      newRunConfirmText('request_info', stakes, 'alert', hasQuestions)!.join(' ');
    expect(said(false)).toContain('"Investigate again" starts a new investigation.');
    expect(said(true)).toContain('"Investigate again with these questions" starts a new investigation.');
  });

  it('NEGATIVE CONTROL: a recorded question keeps the heading and the long name', () => {
    mount(inv({ openQuestions: ['Did the server answer?'] }));
    const block = screen.getByTestId('open-questions');
    expect(within(block).getByText('Open questions')).toBeInTheDocument();
    expect(within(block).getByRole('button', { name: 'Investigate again with these questions' })).toHaveAttribute(
      'title',
      'This button starts a new investigation. The new investigation targets the open questions above.',
    );
    expect(screen.getByTestId('flow-strip').textContent).toContain('Investigate again with these questions');
  });
});

describe('CI-03: one name for a new investigation', () => {
  it('names the button of the toolbar, and a verdict with no tool call has its own name in the menu', () => {
    mount(inv({ verdict: 'false_positive', conf: 0.9, meta: { ...META, toolCalls: 0 } } as Partial<Inv>));
    const bar = screen.getByTestId('verdict-toolbar');
    expect(within(bar).getByRole('button', { name: 'Investigate again' })).toBeInTheDocument();
    fireEvent.click(within(bar).getByRole('button', { name: /More/ }));
    expect(screen.getByText('Investigate again with the read tools')).toBeInTheDocument();
  });

  it('tells the analyst of a failed investigation to press that button', () => {
    mount(inv({ status: 'error', verdict: 'untriaged', failure: { kind: 'gateway', cause: 'x' } } as Partial<Inv>));
    const card = screen.getByTestId('failed-run-card');
    expect(card).toHaveTextContent('Investigate again when the gateway answers again.');
    expect(within(card).getByRole('button', { name: 'Investigate again' })).toBeInTheDocument();
  });

  it('states an open investigation as "in progress" in the block and in the strip', () => {
    mount(inv({ status: 'investigating', verdict: 'untriaged' } as Partial<Inv>));
    expect(screen.getByTestId('running-block')).toHaveTextContent('Investigation in progress');
    expect(screen.getByTestId('flow-strip')).toHaveTextContent('in progress');
    expect(screen.getByTestId('flow-strip')).not.toHaveTextContent('running');
  });
});

describe('CI-03: the strip on the page of a hunt finding', () => {
  const finding = { huntId: 'H-1', ordinal: 0, title: 'Beacon' } as unknown as Inv['promotedFinding'];

  it('names the button of the page', () => {
    mount(inv({ kind: 'hunt', huntId: 'H-1', huntObjective: 'Find the beacon.', promotedFinding: finding }));
    expect(screen.getByTestId('flow-strip')).toHaveTextContent('Investigate again');
    expect(screen.getByTestId('flow-strip')).not.toHaveTextContent('Open an investigation');
  });

  it('NEGATIVE CONTROL: points at the hunt when the page has no button', () => {
    mount(inv({ kind: 'hunt', huntId: 'H-1', huntObjective: null, promotedFinding: finding }));
    expect(screen.queryByRole('button', { name: 'Investigate again' })).toBeNull();
    expect(screen.getByTestId('flow-strip')).toHaveTextContent('Open an investigation');
  });
});

describe('HHC-17 and CI-03: who started the investigation, and when', () => {
  it.each([
    ['system:hunt', 'soc-ai'],
    ['auto-triage:scheduler', 'the automatic sweep'],
    ['auto-triage:oracle-retry', 'the Oracle retry'],
    ['auto-triage:avery', 'a sweep of avery'],
    ['avery', 'avery'],
  ])('%s reads "%s" under the title and in the panel', (ranBy, words) => {
    const { container } = mount(inv({ meta: { ...META, ranBy } } as Partial<Inv>));
    expect(screen.getByTestId('investigation-meta')).toHaveTextContent(`· started by ${words}`);
    const cell = (name: string) => screen.getByText(name, { selector: 'div' }).nextElementSibling;
    expect(cell('started by')?.textContent).toBe(words);
    expect(cell('started at')?.textContent).toContain('2026-12-01 10:00');
    if (ranBy.includes(':')) expect(container.textContent).not.toContain(ranBy);
  });
});

describe('CI-25: the reason of an override', () => {
  it('names the field "Reason", as the campaign forms do', () => {
    mount(inv());
    fireEvent.click(screen.getByRole('button', { name: 'Override verdict' }));
    const dialog = screen.getByTestId('override-dialog');
    expect(within(dialog).getByLabelText(/^Reason/)).toBeInTheDocument();
    expect(dialog.textContent).not.toContain('Rationale');
  });
});
