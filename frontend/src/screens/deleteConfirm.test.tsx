// Panel of 1.6.2, F6: the confirm of a delete named neither the verdict, nor
// the person who set it, nor the case. The confirm of a list row was two icons
// with no sentence.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation, InvestigationRow } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(),
  listInvestigations: vi.fn(),
  listSavedViews: vi.fn().mockResolvedValue([]),
}));
vi.mock('../lib/deleteScope', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/deleteScope')>()),
  getDeleteScope: vi.fn(),
}));
vi.mock('../lib/investigationCounts', () => ({ countWaitingInWindow: vi.fn().mockResolvedValue(0) }));
vi.mock('./Investigation', () => ({
  Investigation: ({
    menuItems = [],
    menuReplace,
  }: {
    menuItems?: { key: string; label: string; onSelect: () => void }[];
    menuReplace?: React.ReactNode;
  }) => (
    <div data-testid="investigation-report">
      {menuReplace ??
        menuItems.map((m) => (
          <button key={m.key} type="button" onClick={m.onSelect}>
            {m.label}
          </button>
        ))}
    </div>
  ),
}));

import { getInvestigation, listInvestigations } from '../lib/api';
import { DELETE_NOTE, deleteScopeWords, getDeleteScope } from '../lib/deleteScope';
import { ToastProvider } from '../lib/toast';
import { InvestigationPage } from './InvestigationPage';
import { Investigations } from './Investigations';

const FACTS = 'The verdict is true positive, set by admin. The case case-1 stays in Security Onion.';

const row = (id: string, over: Partial<InvestigationRow> = {}): InvestigationRow => ({
  id,
  name: 'ET POLICY Rule A',
  kind: 'suricata',
  verdict: 'true_positive',
  conf: 0.8,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '2h',
  ts: new Date(Date.now() - 2 * 3_600_000).toISOString(),
  alertId: 'ev-1',
  isPrimary: true,
  fallback: false,
  ranBy: 'scheduler',
  ...over,
});

beforeEach(() => {
  vi.mocked(getDeleteScope).mockReset().mockResolvedValue({ verdict: 'true_positive', setBy: 'admin', cases: ['case-1'] });
  vi.mocked(getInvestigation).mockResolvedValue({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET POLICY Rule A',
    kind: 'suricata',
    verdict: 'true_positive',
    status: 'complete',
    actions: [],
  } as unknown as Investigation);
  vi.mocked(listInvestigations).mockResolvedValue({
    rows: [row('INV-1'), row('INV-0', { isPrimary: false })],
    total: 2,
    running: 0,
    truePositives: 1,
    totalAll: 2,
    active: false,
    limit: 50,
    offset: 0,
  });
});

const mount = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <Routes>
          <Route path="/investigation/:id" element={<InvestigationPage />} />
          <Route path="/investigations" element={<Investigations />} />
        </Routes>
      </ToastProvider>
    </MemoryRouter>,
  );

describe('the words of the delete scope', () => {
  it('names soc-ai for a verdict that no person set, and each case', () => {
    expect(deleteScopeWords({ verdict: 'false_positive', setBy: null, cases: [] })).toBe(
      'The verdict is false positive, set by soc-ai.',
    );
    expect(deleteScopeWords({ verdict: null, setBy: null, cases: ['a', 'b', 'c'] })).toBe(
      'The investigation has no verdict. The cases a, b and c stay in Security Onion.',
    );
  });
});

describe('the confirm of a delete', () => {
  it('names the verdict, the person and the case on the investigation page', async () => {
    mount('/investigation/INV-1');
    fireEvent.click(await screen.findByRole('button', { name: 'Delete investigation' }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Confirm delete' })).toHaveAccessibleDescription(
        `${FACTS} ${DELETE_NOTE}`,
      ),
    );
    expect(getDeleteScope).toHaveBeenCalledWith('INV-1');
  });

  it('names them on a row of the list and on an earlier investigation', async () => {
    mount('/investigations');
    await screen.findByTestId('inv-name-INV-1');
    // The list reads no scope before a press.
    expect(getDeleteScope).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTitle('Delete investigation'));
    await waitFor(() =>
      expect(screen.getByTitle('Confirm delete')).toHaveAccessibleDescription(`${FACTS} ${DELETE_NOTE}`),
    );
    fireEvent.click(screen.getByTitle('Cancel'));
    expect(screen.queryByTestId('delete-confirm-note')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /1 earlier/ }));
    fireEvent.click(await screen.findByTitle('Delete this investigation'));
    await waitFor(() => expect(getDeleteScope).toHaveBeenLastCalledWith('INV-0'));
    expect(screen.getAllByTestId('delete-confirm-note')).toHaveLength(1);
    await waitFor(() =>
      expect(screen.getByTitle('Confirm delete')).toHaveAccessibleDescription(`${FACTS} ${DELETE_NOTE}`),
    );
  });

  it('says that the read failed, and keeps the confirm', async () => {
    vi.mocked(getDeleteScope).mockRejectedValue(new Error('no answer'));
    mount('/investigation/INV-1');
    fireEvent.click(await screen.findByRole('button', { name: 'Delete investigation' }));
    expect(
      await screen.findByText('soc-ai could not read the verdict and the case of the investigation.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Confirm delete' })).toBeEnabled();
  });
});
