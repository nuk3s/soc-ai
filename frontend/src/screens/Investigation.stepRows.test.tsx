// Review 1, F1: an open tool step shows the rows that the tool returned to
// the model. The step showed the query only, although the store keeps the
// rows. The table pages, a long value wraps whole, a row opens all of its
// fields and its document, and a link opens the query in Security Onion.
import { fireEvent, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, TimelineStep } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  readEvent: vi.fn().mockResolvedValue(null),
}));

import { leadColumns, STEP_ROWS_PAGE, stepRowsBounds } from '../components/StepRows';
import { renderOpen as render } from '../test/openFolds';
import { Investigation } from './Investigation';

const LONG = `/api/${'a'.repeat(300)}`;

const zeekStep = (n: number, extra: Partial<TimelineStep> = {}): TimelineStep => ({
  id: 'e5',
  group: 'Tool calls',
  title: `Zeek logs: ${n} results`,
  time: '',
  detail: 'query: {"community_id": "1:abc="}',
  tool: 't_query_zeek_logs',
  rows: Array.from({ length: n }, (_, i) => ({
    id: i === 0 ? 'doc-0' : null,
    fields: {
      ts: `2026-12-21T08:47:${String(i).padStart(2, '0')}Z`,
      'source.ip': '10.20.0.50',
      'destination.ip': '10.20.0.20',
      'http.uri': i === 0 ? LONG : `/p/${i}`,
      'http.method': 'POST',
    },
  })),
  rowsSeen: n,
  huntUrl: 'https://so.example.test/#/hunt?q=network.community_id%3A%221%3Aabc%3D%22',
  ...extra,
});

const fixture = (step: TimelineStep): Inv =>
  ({
    id: 'INV-1',
    groupId: 'doc-1',
    name: 'Webshell command',
    kind: 'alert',
    host: '10.20.0.20',
    ip: '10.20.0.50',
    verdict: 'true_positive',
    conf: 0.8,
    rationale: 'A request ran a command.',
    summary: [{ t: 'text', v: 'A request ran a command.' }],
    citations: [{ text: 'doc-0', kind: 'id', target: 'doc-0' }],
    status: 'complete',
    elapsedLabel: '7m',
    actions: [],
    timeline: [step],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as unknown as Inv;

const openStep = () => {
  render(
    <MemoryRouter>
      <Investigation inv={fixture(zeekStep(13))} layout="page" />
    </MemoryRouter>,
  );
  fireEvent.click(document.getElementById('tl-e5') as HTMLElement);
  return screen.getByTestId('step-rows');
};

describe('the rows of a tool step', () => {
  it('shows no rows while the step is closed', () => {
    render(
      <MemoryRouter>
        <Investigation inv={fixture(zeekStep(3))} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('step-rows')).toBeNull();
  });

  it('shows a paged table of the rows with each value whole', () => {
    const box = openStep();
    expect(within(box).getAllByTestId('step-row')).toHaveLength(STEP_ROWS_PAGE);
    expect(within(box).getByTestId('step-rows-page')).toHaveTextContent('Rows 1 to 10 of 13');
    // The long value is whole. No cut and no "...".
    expect(within(box).getByText(LONG)).toBeInTheDocument();
    expect(box.textContent).not.toContain('...');
    expect(box.textContent).not.toContain('…');
    fireEvent.click(within(box).getByRole('button', { name: 'Next' }));
    expect(within(box).getAllByTestId('step-row')).toHaveLength(3);
    expect(within(box).getByTestId('step-rows-page')).toHaveTextContent('Rows 11 to 13 of 13');
  });

  it('keeps a short value on one line and wraps a long one', () => {
    const box = openStep();
    expect(within(box).getAllByText('10.20.0.50')[0].className).toContain('whitespace-nowrap');
    expect(within(box).getByText(LONG).className).toContain('[overflow-wrap:anywhere]');
  });

  it('is outside the button of the step', () => {
    const box = openStep();
    expect(box.closest('button')).toBeNull();
  });

  it('opens all fields of a row and its document', () => {
    const box = openStep();
    fireEvent.click(within(box).getByRole('button', { name: 'Show the 5 fields of row 1' }));
    const fields = within(box).getByTestId('step-row-fields');
    expect(within(fields).getByText('http.method')).toBeInTheDocument();
    // The report cites doc-0, so the row says so.
    expect(within(box).getAllByTestId('step-row')[0]).toHaveAttribute('data-cited', 'true');
    fireEvent.click(within(fields).getByTestId('step-row-open'));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('links to the same query in Security Onion in a new tab', () => {
    const box = openStep();
    const link = within(box).getByTestId('step-hunt-link');
    expect(link).toHaveAttribute('href', 'https://so.example.test/#/hunt?q=network.community_id%3A%221%3Aabc%3D%22');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
  });

  it('NEGATIVE CONTROL: a step with no rows and no link has no panel', () => {
    render(
      <MemoryRouter>
        <Investigation inv={fixture({ ...zeekStep(0), rows: null, huntUrl: null })} layout="page" />
      </MemoryRouter>,
    );
    fireEvent.click(document.getElementById('tl-e5') as HTMLElement);
    expect(screen.queryByTestId('timeline-step-rows')).toBeNull();
  });
});

describe('stepRowsBounds', () => {
  it('states the cut of the tool and the cut of the page', () => {
    expect(stepRowsBounds({ rows: Array(50).fill({ fields: {} }), rowsSeen: 60, rowsFound: 340, rowsBound: 50 })).toEqual([
      'The tool found 340 records. The model saw 60 of them.',
      'This page shows the first 50 of the 60 rows that the model saw.',
    ]);
  });
  it('says "at least" when the grid stopped its count (F3 of the 1.6.2 panel)', () => {
    const step = { rows: Array(16).fill({ fields: {} }), rowsSeen: 16, rowsFound: 10000, rowsFoundAtLeast: true };
    expect(stepRowsBounds(step)).toEqual(['The tool found at least 10,000 records. The model saw 16 of them.']);
    expect(stepRowsBounds({ ...step, rowsFoundAtLeast: false })).toEqual([
      'The tool found 10,000 records. The model saw 16 of them.',
    ]);
  });
  it('NEGATIVE CONTROL: states nothing when the page shows each row the tool found', () => {
    expect(stepRowsBounds({ rows: Array(3).fill({ fields: {} }), rowsSeen: 3, rowsFound: 3, rowsBound: null })).toEqual([]);
  });
});

describe('leadColumns', () => {
  it('leads with the time and the addresses, then fills from the first row', () => {
    expect(leadColumns([{ fields: { z: '1', 'source.ip': 'a', ts: 't' } }])).toEqual(['ts', 'source.ip', 'z']);
  });
});
