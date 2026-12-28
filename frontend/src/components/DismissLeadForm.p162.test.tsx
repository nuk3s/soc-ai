// The note and the buttons of the dismiss form (visual dogfood of 1.6.2, WK-21 and HHC-52).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
  dismissLead: vi.fn(),
}));

import { dismissLead, getLeadCounts, getLeads, getNeedsYou, type Lead } from '../lib/api';
import { HUNTED } from '../test/leadRow';
import { onRow } from '../test/rowNames';
import { LeadsStrip } from './LeadsStrip';

const mount = async (lead: Lead) => {
  vi.mocked(getLeads).mockResolvedValue([lead]);
  render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
  return screen.findByTestId(`lead-${lead.id}`);
};

beforeEach(() => {
  vi.mocked(getLeads).mockReset();
  vi.mocked(dismissLead).mockReset().mockResolvedValue({} as never);
  vi.mocked(getLeadCounts).mockReset().mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou)
    .mockReset()
    .mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0, lead_auto_hunt: false });
});

describe('the dismiss form (WK-21, HHC-52)', () => {
  it('holds a labelled text area and sends the note', async () => {
    const row = await mount(HUNTED);
    fireEvent.click(within(row).getByRole('button', { name: onRow('Dismiss') }));
    const note = within(row).getByLabelText('Note');
    expect(note.tagName).toBe('TEXTAREA');
    expect(note).toHaveAttribute('placeholder', 'Optional');
    fireEvent.change(within(row).getByLabelText('Reason'), { target: { value: 'known_change' } });
    fireEvent.change(note, { target: { value: 'First line.\nSecond line.\n' } });
    fireEvent.click(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
    await waitFor(() => expect(dismissLead).toHaveBeenCalledWith(12, 'known_change', 'First line.\nSecond line.'));
  });

  it('keeps Confirm dismiss and Cancel in one group', async () => {
    const row = await mount(HUNTED);
    fireEvent.click(within(row).getByRole('button', { name: onRow('Dismiss') }));
    const confirm = within(row).getByRole('button', { name: onRow('Confirm dismiss') });
    const cancel = within(row).getByRole('button', { name: onRow('Cancel') });
    expect(confirm.parentElement).toBe(cancel.parentElement);
    expect(confirm.parentElement).not.toContainElement(within(row).getByLabelText('Note'));
  });
});
