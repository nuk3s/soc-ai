// Range walk 2026-12-12: the drawer renders in place, inside the chip row,
// and the row of a hunt finding is mono. The title "Document", the labels and
// "Copy JSON" took IBM Plex Mono on a hunt page and IBM Plex Sans on a lead
// page. The drawer now sets the type of the body, so the row of the opener
// cannot change it.
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEvent: vi.fn(),
}));

import { getEvent } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { DocumentChip } from './DocumentDrawer';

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

describe('the drawer of a chip in a mono row', () => {
  it('renders in the type of the body: sans, at the body size', async () => {
    mountInRow('M_8TAKIBWox7hM24FGTD');
    fireEvent.click(screen.getByRole('button', { name: 'M_8TAKIBWox7hM24FGTD' }));
    const dialog = await screen.findByRole('dialog', { name: 'Document' });
    expect(dialog.className).toContain('font-sans');
    expect(dialog.className).toContain('text-body');
  });
});
