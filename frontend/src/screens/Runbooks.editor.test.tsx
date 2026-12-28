// Dogfood 2026-10-19 on the Runbooks screen.
//
// R5-D16: the "linked rule" chip looked like a link and did nothing.
// R5-D23: the editor labels named no control, so a screen reader read four
// unnamed fields. R5-D24: the delete confirm ignored Escape and did not say
// what a delete does. R5-I11: Create closed the editor on the new runbook.
// R5-41: the linked-rules hint read "This is the strongest match signal."
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const RUNBOOK = vi.hoisted(() => ({
  id: 7,
  title: 'Triage an ET SCAN Nmap alert',
  content: 'Steps to triage.',
  tags: ['scan'],
  linked_rules: ['ET SCAN Nmap'],
  draft: false,
  created_by: 'analyst',
  created_at: '2026-07-01T00:00:00+00:00',
  updated_at: '2026-07-20T00:00:00+00:00',
  embedded: null,
  stale: null,
}));

const createRunbookMock = vi.hoisted(() => vi.fn());
const deleteRunbookMock = vi.hoisted(() => vi.fn());
const getRunbooksMock = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getRunbooks: getRunbooksMock,
  createRunbook: createRunbookMock,
  deleteRunbook: deleteRunbookMock,
}));

import { Runbooks } from './Runbooks';

const mount = async () => {
  render(
    <MemoryRouter>
      <Runbooks />
    </MemoryRouter>,
  );
  await screen.findByText('Triage an ET SCAN Nmap alert');
};

beforeEach(() => {
  getRunbooksMock.mockReset();
  getRunbooksMock.mockResolvedValue([RUNBOOK]);
  createRunbookMock.mockReset();
  deleteRunbookMock.mockReset();
  deleteRunbookMock.mockResolvedValue({ deleted: true });
});

describe('the editor', () => {
  it('ties every label to its control', async () => {
    await mount();
    fireEvent.click(screen.getAllByRole('button', { name: /New runbook/ })[0]);
    expect((await screen.findByLabelText('Title')).tagName).toBe('INPUT');
    expect(screen.getByLabelText('Markdown content').tagName).toBe('TEXTAREA');
    expect(screen.getByLabelText('Tags').tagName).toBe('INPUT');
    expect(screen.getByLabelText('Linked rules').tagName).toBe('INPUT');
  });

  it('says what a linked rule does in the words of the model', async () => {
    await mount();
    fireEvent.click(screen.getAllByRole('button', { name: /New runbook/ })[0]);
    expect(
      await screen.findByPlaceholderText('Rule names or UUIDs. A linked rule ranks the runbook first.'),
    ).toBeTruthy();
    expect(screen.getByPlaceholderText(/^The procedure the model cites\./)).toBeTruthy();
  });

  it('keeps a new runbook open after Create', async () => {
    const created = { ...RUNBOOK, id: 9, title: 'Triage a DNS tunnel', content: 'Look at the TXT records.', tags: [], linked_rules: [] };
    createRunbookMock.mockResolvedValue(created);
    await mount();
    fireEvent.click(screen.getAllByRole('button', { name: /New runbook/ })[0]);
    fireEvent.change(await screen.findByLabelText('Title'), {
      target: { value: 'Triage a DNS tunnel' },
    });
    fireEvent.change(screen.getByLabelText('Markdown content'), {
      target: { value: 'Look at the TXT records.' },
    });
    getRunbooksMock.mockResolvedValue([RUNBOOK, created]);
    fireEvent.click(screen.getByRole('button', { name: 'Create runbook' }));

    await waitFor(() => expect(createRunbookMock).toHaveBeenCalledTimes(1));
    // The editor stays on the new runbook, which now saves as an edit.
    expect(await screen.findByRole('button', { name: 'Save changes' })).toBeTruthy();
    expect((screen.getByLabelText('Title') as HTMLInputElement).value).toBe('Triage a DNS tunnel');
    // The list reload shows its own loading status, so read the note by text.
    const note = await screen.findByText('soc-ai created the runbook.');
    expect(note.getAttribute('role')).toBe('status');
  });
});

describe('the linked rule chip', () => {
  it('links to the alerts of the rule, outside the row button', async () => {
    await mount();
    const link = screen.getByRole('link', { name: /ET SCAN Nmap/ });
    expect(link.getAttribute('href')).toBe(
      `/alerts?range=30d&hide_acked=false&q=${encodeURIComponent('rule.name:"ET SCAN Nmap"')}`,
    );
    // A link inside the row button is invalid markup, and a click opened the
    // editor instead.
    expect(link.closest('button')).toBeNull();
  });

  it('reads a rule UUID as a rule UUID', async () => {
    getRunbooksMock.mockResolvedValue([
      { ...RUNBOOK, linked_rules: ['8a1b6f8e-2c4d-4e1f-9a7b-3c2d1e0f9a8b', '2001219'] },
    ]);
    await mount();
    const links = screen.getAllByRole('link');
    expect(links.map((a) => decodeURIComponent(a.getAttribute('href') ?? ''))).toEqual([
      '/alerts?range=30d&hide_acked=false&q=rule.uuid:"8a1b6f8e-2c4d-4e1f-9a7b-3c2d1e0f9a8b"',
      '/alerts?range=30d&hide_acked=false&q=rule.uuid:"2001219"',
    ]);
  });
});

describe('the delete confirm', () => {
  // Delete is in the editor of the open runbook, as a quiet danger action.
  // A red Delete stood on every row (review 2026-12-06, shell-w15).
  const openRunbook = async (mounted = false) => {
    if (!mounted) await mount();
    fireEvent.click(screen.getByRole('button', { name: `Edit: ${RUNBOOK.title}` }));
    return screen.getByRole('button', { name: 'Delete' });
  };

  it('shows Delete on the open runbook only', async () => {
    await mount();
    // Negative control: the list has no Delete while no runbook is open.
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
    const del = await openRunbook(true);
    expect(del.getAttribute('data-variant')).toBe('quiet-danger');
  });

  it('has no Delete in the editor of a new runbook', async () => {
    await mount();
    fireEvent.click(screen.getAllByRole('button', { name: /New runbook/ })[0]);
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
  });

  it('states what a delete does, and Escape cancels it', async () => {
    const del = await openRunbook();
    fireEvent.click(del);
    const confirm = await screen.findByTestId('runbook-delete-confirm-7');
    expect(confirm).toHaveTextContent(
      'Select Confirm delete to remove the runbook “Triage an ET SCAN Nmap alert”. The model then stops citing it. You cannot undo this.',
    );
    // The safe button holds the focus, so Escape and Enter both cancel.
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' }));

    act(() => {
      fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    });
    expect(screen.queryByTestId('runbook-delete-confirm-7')).toBeNull();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeTruthy();
    expect(deleteRunbookMock).not.toHaveBeenCalled();
  });

  it('still deletes on Confirm delete', async () => {
    const del = await openRunbook();
    fireEvent.click(del);
    await screen.findByTestId('runbook-delete-confirm-7');
    fireEvent.click(screen.getByRole('button', { name: 'Confirm delete' }));
    await waitFor(() => expect(deleteRunbookMock).toHaveBeenCalledWith(7));
  });
});

describe('the New runbook button', () => {
  it('shows once on a screen, in the header', async () => {
    await mount();
    expect(screen.getAllByRole('button', { name: /New runbook/ })).toHaveLength(1);
    const pane = screen.getByTestId('runbook-empty-pane');
    expect(within(pane).queryByRole('button')).toBeNull();
    expect(pane.className).not.toContain('border-dashed');
  });
});

describe('the header count', () => {
  it('states no count when the first read fails', async () => {
    getRunbooksMock.mockReset();
    getRunbooksMock.mockRejectedValue(new Error('HTTP 502'));
    render(
      <MemoryRouter>
        <Runbooks />
      </MemoryRouter>,
    );
    const header = await screen.findByTestId('runbooks-header');
    await waitFor(() => expect(getRunbooksMock).toHaveBeenCalled());
    await waitFor(() => expect(screen.getAllByText(/HTTP 502/).length).toBeGreaterThan(0));
    expect(header.textContent).not.toMatch(/0 runbooks/);
    expect(header.textContent).toContain('The triage guidance of your team.');
    // The search field states no count either (walk 3, shell-r1).
    expect(screen.getByPlaceholderText('Search the runbooks')).toBeTruthy();
    expect(screen.queryByPlaceholderText(/Search 0 runbooks/)).toBeNull();
  });

  it('offers Retry after a failed read, and Retry reads again', async () => {
    getRunbooksMock.mockReset();
    getRunbooksMock.mockRejectedValueOnce(new Error('HTTP 502')).mockResolvedValue([RUNBOOK]);
    render(
      <MemoryRouter>
        <Runbooks />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
    await screen.findByText('Triage an ET SCAN Nmap alert');
    expect(getRunbooksMock).toHaveBeenCalledTimes(2);
    expect(screen.getByPlaceholderText('Search 1 runbook')).toBeTruthy();
  });

  it('states the count after a read that succeeded', async () => {
    await mount();
    expect(screen.getByTestId('runbooks-header').textContent).toContain('1 runbook.');
  });
});

// Walk 3 (2026-12-06, shell-x7): a heading joined the sentence after it, so
// the preview read "Normal The domain controller ... Confirm Check the
// signer". The preview reads the body of the sections.
describe('the row preview', () => {
  it('drops the heading lines from the preview', async () => {
    getRunbooksMock.mockResolvedValue([
      {
        ...RUNBOOK,
        content: '## Normal\n\nThe domain controller installs updates.\n\n## Confirm\n\n1. Check the signer.',
      },
    ]);
    await mount();
    const preview = screen.getByText(/The domain controller installs updates\./);
    expect(preview.textContent).toBe('The domain controller installs updates. Check the signer.');
  });

  // NEGATIVE CONTROL: a runbook of headings only keeps its headings.
  it('keeps the headings of a runbook that holds nothing else', async () => {
    getRunbooksMock.mockResolvedValue([{ ...RUNBOOK, content: '## Normal\n\n## Confirm' }]);
    await mount();
    expect(screen.getByText('Normal Confirm')).toBeTruthy();
  });
});
// Walk 4 (2026-12-07, shell-y2): an open runbook with no change locked the
// list, hid New runbook and ignored Escape. The list locks only on a change.
describe('the list while a runbook is open', () => {
  const OTHER = { ...RUNBOOK, id: 8, title: 'Beacon monitoring', content: 'periodicity' };

  it('opens another row and closes on Escape while the editor holds no change', async () => {
    getRunbooksMock.mockResolvedValue([RUNBOOK, OTHER]);
    await mount();
    fireEvent.click(screen.getByText('Triage an ET SCAN Nmap alert'));
    await waitFor(() =>
      expect((screen.getByLabelText('Title') as HTMLInputElement).value).toBe('Triage an ET SCAN Nmap alert'),
    );
    expect(screen.getByRole('button', { name: /New runbook/ })).not.toBeDisabled();
    expect(screen.queryByTestId('runbook-list-locked')).toBeNull();
    fireEvent.click(screen.getByText('Beacon monitoring'));
    await waitFor(() =>
      expect((screen.getByLabelText('Title') as HTMLInputElement).value).toBe('Beacon monitoring'),
    );
    fireEvent.keyDown(document, { key: 'Escape' });
    await screen.findByTestId('runbook-empty-pane');
  });

  // NEGATIVE CONTROL: a change locks the list and keeps the editor on Escape.
  it('locks the list and keeps the editor after a change', async () => {
    getRunbooksMock.mockResolvedValue([RUNBOOK, OTHER]);
    await mount();
    fireEvent.click(screen.getByText('Triage an ET SCAN Nmap alert'));
    const title = (await screen.findByLabelText('Title')) as HTMLInputElement;
    fireEvent.change(title, { target: { value: 'Triage a scan' } });
    expect((await screen.findByTestId('runbook-list-locked')).textContent).toBe(
      'Save or cancel the change first.',
    );
    expect(screen.getByRole('button', { name: /New runbook/ })).toBeDisabled();
    expect(screen.getByText('Beacon monitoring').closest('button')).toBeDisabled();
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByTestId('runbook-empty-pane')).toBeNull());
    expect((screen.getByLabelText('Title') as HTMLInputElement).value).toBe('Triage a scan');
    // A change back to the opened text unlocks the list.
    fireEvent.change(title, { target: { value: 'Triage an ET SCAN Nmap alert' } });
    await waitFor(() => expect(screen.queryByTestId('runbook-list-locked')).toBeNull());
  });
});
