// Range walk 2026-12-12: a citation of a hunt finding that is a query text,
// "event.dataset:zeek.conn groupby destination.ip", rendered as a document
// chip. A press asked the grid for a document with that text as its id,
// waited 12 s and failed. A document id holds no space and no field syntax.
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEvent: vi.fn(),
}));

import { getEvent } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { DocumentChip, isDocumentId } from './DocumentDrawer';

beforeEach(() => {
  vi.mocked(getEvent).mockReset().mockResolvedValue({
    id: 'M_8TAKIBWox7hM24FGTD',
    dataset: 'zeek.conn',
    timestamp: '2026-11-21T21:45:09Z',
    source: { event: { dataset: 'zeek.conn' } },
  });
});

/** The chip row of a hunt finding: mono, at the micro size. */
function mountInRow(id: string) {
  return render(
    <ShellProvider>
      <div data-testid="chip-row" className="flex flex-wrap gap-1.5 font-mono text-micro">
        <DocumentChip id={id} at="2026-11-22T21:21:55Z" />
      </div>
    </ShellProvider>,
  );
}

describe('a citation that is no document id', () => {
  it('tells an id from a query text', () => {
    expect(isDocumentId('M_8TAKIBWox7hM24FGTD')).toBe(true);
    expect(isDocumentId('tel-doc-000001')).toBe(true);
    expect(isDocumentId('demo-ev-curl-004')).toBe(true);
    expect(isDocumentId('event.dataset:zeek.conn groupby destination.ip')).toBe(false);
    expect(isDocumentId('event.dataset:zeek.conn total 25')).toBe(false);
    expect(isDocumentId('notice.message Only observed 0 TCP ACKs')).toBe(false);
    expect(isDocumentId('source.ip:192.0.2.50')).toBe(false);
    expect(isDocumentId('')).toBe(false);
  });

  it('renders a query text as plain text that opens nothing', () => {
    mountInRow('event.dataset:zeek.conn groupby destination.ip');
    expect(screen.queryByRole('button')).toBeNull();
    const text = screen.getByTestId('citation-text');
    expect(text.textContent).toBe('event.dataset:zeek.conn groupby destination.ip');
    expect(text.className).not.toContain('bg-surface-3');
    expect(getEvent).not.toHaveBeenCalled();
  });

  // Range walk 2026-12-12, round 4: two query texts of one finding sat on one
  // line with a gap of 6 px and no mark, and read as one string. Each query
  // text now takes a line of its own, in a chip row and in running text.
  it('puts each query text on a line of its own', () => {
    render(
      <ShellProvider>
        <div className="flex flex-wrap gap-1.5 font-mono text-micro">
          <DocumentChip id="10.0.0.5" />
          <DocumentChip id="event.dataset:zeek.conn groupby destination.ip" />
          <DocumentChip id="event.dataset:zeek.dns total 25" />
          <DocumentChip id="M_8TAKIBWox7hM24FGTD" />
        </div>
      </ShellProvider>,
    );
    const texts = screen.getAllByTestId('citation-text');
    expect(texts.map((t) => t.textContent)).toEqual([
      'event.dataset:zeek.conn groupby destination.ip',
      'event.dataset:zeek.dns total 25',
    ]);
    for (const text of texts) {
      // block: a line of its own in running text. w-full: a line of its own
      // in a flex row that wraps.
      expect(text.className.split(' ')).toEqual(expect.arrayContaining(['block', 'w-full']));
    }
    // The document chip keeps its place in the row.
    expect(screen.getByRole('button', { name: 'M_8TAKIBWox7hM24FGTD' }).className).not.toContain('w-full');
  });

  it('NEGATIVE CONTROL: a document id stays a chip that opens the drawer', async () => {
    mountInRow('M_8TAKIBWox7hM24FGTD');
    fireEvent.click(screen.getByRole('button', { name: 'M_8TAKIBWox7hM24FGTD' }));
    expect(await screen.findByRole('dialog', { name: 'Document' })).toBeTruthy();
    expect(screen.queryByTestId('citation-text')).toBeNull();
  });
});
