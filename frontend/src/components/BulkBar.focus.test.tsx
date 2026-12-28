// The focus after a press of the bulk bar (visual dogfood, needs-you:obs-1).
// The press turns its button off, the browser drops the focus on the body,
// and the next Tab started at the top of the page.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPress, BulkPreview } from '../lib/bulkApi';
import { ToastProvider } from '../lib/toast';
import { BulkBar } from './BulkBar';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../lib/bulkApi', () => api);

function plan(verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan {
  return {
    verb,
    applies,
    alerts: null,
    alerts_known: true,
    writes_so: verb === 'acknowledge',
    can_undo: verb !== 'acknowledge',
    skips: [],
    options: {},
    ...extra,
  };
}

function preview(plans: BulkPlan[], extra: Partial<BulkPreview> = {}): BulkPreview {
  return {
    proposal_id: 1,
    token: 'tok-1',
    expires_at: '2026-12-15T10:15:00Z',
    count: 21,
    total: 21,
    cap: 2000,
    by_type: { investigation: 21 },
    digest: 'd',
    sample: [],
    plans,
    ...extra,
  };
}

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 7,
    state: 'done',
    verb: 'archive',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: 'old_no_action',
    note: '',
    done: 21,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 21,
    total: 21,
    alerts: 0,
    alerts_planned: null,
    can_undo: true,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}


function Page({ onDone }: { onDone?: () => void }) {
  return (
    <ToastProvider>
      <main id="main-content" tabIndex={-1} data-testid="page">
        <input aria-label="Search" />
      </main>
      <BulkBar
        scope="needs_you"
        targets={[{ type: 'investigation', id: 'inv-1' }]}
        allMatching={null}
        matchingTotal={0}
        verbs={['acknowledge', 'archive']}
        onDone={onDone}
        selection={{ count: 1, onClear: () => {} }}
      />
    </ToastProvider>
  );
}

/** Puts the focus on the body, as the browser does for a button that turns off. */
function dropFocus() {
  const gone = document.body.appendChild(document.createElement('button'));
  gone.focus();
  gone.remove();
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 1, { alerts: 1 }), plan('archive', 1)]));
});

describe('the focus after a press of the bar (needs-you:obs-1)', () => {
  async function go(verb: 'acknowledge' | 'archive', then: () => void = dropFocus) {
    let end: (p: BulkPress) => void = () => {};
    api.executeBulk.mockReturnValue(new Promise((resolve) => { end = resolve; }));
    render(<Page />);
    const button = screen.getByTestId(`bulk-${verb}`);
    await waitFor(() => expect(button).toBeEnabled());
    button.focus();
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    // The browser drops the focus of a button that turns off. jsdom keeps it.
    then();
    return end;
  }

  it('goes to the page after an Acknowledge', async () => {
    const end = await go('acknowledge');
    expect(document.body).toHaveFocus();
    end(press({ verb: 'acknowledge', alerts: 1, done: 1, can_undo: false }));
    await waitFor(() => expect(screen.getByTestId('page')).toHaveFocus());
  });

  it('leaves the bar that closes', async () => {
    // The focus went to another control of the bar during the press.
    const end = await go('acknowledge', () => screen.getByTestId('bulk-archive-reason').focus());
    end(press({ verb: 'acknowledge', alerts: 1, done: 1, can_undo: false }));
    await waitFor(() => expect(screen.getByTestId('page')).toHaveFocus());
  });

  it('NEGATIVE CONTROL: stays in a field that the analyst entered during the press', async () => {
    const field = () => screen.getByRole('textbox', { name: 'Search' });
    const end = await go('acknowledge', () => field().focus());
    end(press({ verb: 'acknowledge', alerts: 1, done: 1, can_undo: false }));
    await screen.findByText('Acknowledged 1 alert.');
    expect(field()).toHaveFocus();
  });

  it('NEGATIVE CONTROL: moves no focus when the message offers Undo', async () => {
    const end = await go('archive');
    end(press({ can_undo: true }));
    await screen.findByText('Undo');
    expect(document.body).toHaveFocus();
  });
});
