// Two dogfood fixes on the Runbooks list rows:
//  (4) the whole title/body area opens the runbook (it used to open only via
//      the trailing "Edit" button — the title/body was a dead <span>).
//  (5) the list preview stripped the leading `# Title` heading so the row no
//      longer repeats its own title verbatim on the line beneath it.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

const RUNBOOK = vi.hoisted(() => ({
  id: 42,
  title: 'Beaconing Triage',
  // Body opens with a `# Beaconing Triage` heading that matches the title —
  // the exact shape that produced the duplicated preview.
  content: '# Beaconing Triage\n\nCheck the JA3 hash against the known-good baseline.',
  tags: [],
  linked_rules: [],
  draft: false,
  created_by: 'analyst',
  created_at: '2026-07-14T10:00:00Z',
  updated_at: '2026-07-14T10:00:00Z',
  embedded: null,
  stale: null,
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getRunbooks: vi.fn().mockResolvedValue([RUNBOOK]),
}));

import { Runbooks as RunbooksPage } from './Runbooks';

// The page keeps its scroll place for Back (lib/pageScroll.ts), so it reads
// the router. The app mounts every page under the router.
function Runbooks() {
  return (
    <MemoryRouter>
      <RunbooksPage />
    </MemoryRouter>
  );
}

describe('Runbooks list rows', () => {
  it('opens the editor when the card title/body is clicked (not just Edit)', async () => {
    render(<Runbooks />);
    // Click the row title itself — the click must bubble to the card button and
    // open the editor with this runbook loaded.
    fireEvent.click(await screen.findByText('Beaconing Triage'));
    const titleInput = (await screen.findByPlaceholderText(
      'Example: Triage an ET SCAN Nmap alert',
    )) as HTMLInputElement;
    expect(titleInput.value).toBe('Beaconing Triage');
  });

  it('strips the leading title from the row preview so it is not duplicated', async () => {
    render(<Runbooks />);
    const preview = await screen.findByText(/Check the JA3 hash/);
    // Before the fix the preview read "Beaconing Triage Check the JA3 …".
    expect(preview.textContent).not.toMatch(/Beaconing Triage/);
  });

  // The row printed the browser's locale string with no zone. It reads the
  // shared relative time, and the title holds the absolute time with its zone.
  it('dates a runbook with the shared formatter', async () => {
    render(<Runbooks />);
    const updated = await screen.findByTestId('runbook-updated-42');
    expect(updated.textContent).toMatch(/^updated \d+(?:d|mo|y) ago$/);
    // Round 3, T3: the tooltip of a relative time states UTC and the local time.
    expect(updated.getAttribute('title')).toMatch(/^2026-07-14 \d{2}:\d{2} UTC\. Local time: 2026-07-1[34] \d{2}:\d{2} \S+$/);
  });

  // The intro named the internal tool. The operator reads what the model does.
  it('describes the runbook search without the internal tool name', async () => {
    render(<Runbooks />);
    await screen.findByText(/searches the runbooks and cites the best match/);
    expect(document.body.textContent).not.toContain('lookup_runbook');
  });
});

// shell-product-z2 (review 2026-12-06): the search field was 34 px and the
// header buttons were 28 px. The other page headers use the md size of 32 px.
describe('the Runbooks header and search', () => {
  it('sets the header buttons to the md size and the search to 32 px', async () => {
    render(<Runbooks />);
    const search = await screen.findByTestId('runbooks-search');
    expect(search.className).toContain('h-8');
    // NEGATIVE CONTROL: the vertical padding that made the field 34 px is gone.
    expect(search.className).not.toContain('py-1.5');
    for (const name of [/Import files/, /Load starter pack/, /Draft from history/, /New runbook/]) {
      const button = screen.getByRole('button', { name });
      expect(button.className).toContain('h-8');
      expect(button.className).not.toContain('h-7');
    }
  });
});
