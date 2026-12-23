// The permalink's back link names the page the analyst left. The shell holds
// it in `previousPage`, with its search. A promoted finding opened from its
// hunt (Investigate button, HuntDetail.tsx) also sends the hunt path in the
// router state, and that state outlives a reload. With neither, the link goes
// to the list of investigations.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, InvestigationSubject } from '../lib/types';
import { forbiddenWords } from '../test/analystWords';
import { LINK, LINK_DIFFERS } from '../test/campaign';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(),
  deleteInvestigation: vi.fn(),
}));

// Stand-in for the report body — none of its content is under test here. Its
// one button reads the investigation again, as a verdict on the report does.
// The report holds the title of the page and the overflow menu of its brief
// (system-5), so the stand-in renders the title, the id and the menu items
// that the page hands it, and the control that replaces the menu.
vi.mock('./Investigation', async () => {
  const { useState } = await import('react');
  type Item = { key: string; label: string; onSelect: () => void };
  function Investigation({
    inv,
    onVerdictApplied,
    menuItems = [],
    menuReplace,
  }: {
    inv: Inv;
    onVerdictApplied?: () => void;
    menuItems?: Item[];
    menuReplace?: React.ReactNode;
  }) {
    const [open, setOpen] = useState(false);
    return (
      <div data-testid="investigation-report">
        <h1 data-testid="investigation-page-title">{inv.name}</h1>
        <span data-testid="investigation-report-id">{inv.id}</span>
        {menuReplace ?? (
          <button type="button" data-testid="investigation-more" onClick={() => setOpen((o) => !o)}>
            More
          </button>
        )}
        {open && !menuReplace && (
          <div role="menu">
            {menuItems.map((m) => (
              <button
                key={m.key}
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  m.onSelect();
                }}
              >
                {m.label}
              </button>
            ))}
          </div>
        )}
        <button type="button" onClick={() => onVerdictApplied?.()}>
          Read the investigation again
        </button>
      </div>
    );
  }
  return { Investigation };
});

import { ApiError, deleteInvestigation, getInvestigation } from '../lib/api';
import { emitChatActionDone } from '../lib/chatActions';
import { ToastProvider } from '../lib/toast';
import { PreviousPageTracker } from '../shell/PreviousPageTracker';
import { ShellProvider } from '../shell/ShellContext';
import { InvestigationPage } from './InvestigationPage';

const baseInv: Inv = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: 'Beaconing to rare external IP',
  kind: 'hunt',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  verdict: 'true_positive',
  conf: 0.8,
  rationale: 'promoted finding',
  summary: [],
  status: 'complete',
  elapsedLabel: '1m',
  actions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
};

/** A run whose subject is a hunt. It has no alert behind it, so the Alerts
 *  console holds nothing it read. */
const SUBJECT: InvestigationSubject = {
  type: 'hunt',
  hunt_id: '01HUNT0000000000000000000000',
  objective: 'Sweep for directory replication by a non-machine account',
  finding_ordinals: [0],
  lead_id: 10,
  document_ids: ['doc-a'],
  observation_ids: [41],
};

const at = (path: string, state?: unknown) =>
  render(
    <MemoryRouter initialEntries={[{ pathname: path, state }]}>
      <Routes>
        <Route path="/investigation/:id" element={<InvestigationPage />} />
      </Routes>
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(getInvestigation).mockResolvedValue(baseInv);
});

describe('InvestigationPage back-link', () => {
  it('returns to the hunt, labeled "Hunt", when opened from a hunt page', async () => {
    at('/investigation/INV-1', { from: '/hunts/01HUNT0000000000000000000000' });
    const link = await screen.findByRole('link', { name: 'Hunt' });
    expect(link).toHaveAttribute('href', '/hunts/01HUNT0000000000000000000000');
  });

  it('defaults to Investigations when nothing names the page before', async () => {
    at('/investigation/INV-1');
    const link = await screen.findByRole('link', { name: 'Investigations' });
    expect(link).toHaveAttribute('href', '/investigations');
  });

  // A hunt subject has no alert behind it. The list of investigations holds
  // the run, and the Alerts console holds nothing it read.
  it('defaults to Investigations on a run whose subject is a hunt', async () => {
    vi.mocked(getInvestigation).mockResolvedValue({ ...baseInv, subject: SUBJECT });
    at('/investigation/INV-1');
    const link = await screen.findByRole('link', { name: 'Investigations' });
    expect(link).toHaveAttribute('href', '/investigations');
    expect(screen.queryByRole('link', { name: /Alerts/ })).toBeNull();
  });

  it('keeps the hunt it was opened from', async () => {
    vi.mocked(getInvestigation).mockResolvedValue({ ...baseInv, subject: SUBJECT });
    at('/investigation/INV-1', { from: '/hunts/01HUNT0000000000000000000000' });
    const link = await screen.findByRole('link', { name: 'Hunt' });
    expect(link).toHaveAttribute('href', '/hunts/01HUNT0000000000000000000000');
  });
});

/** A page with one button that opens the run, inside the shell and its
 *  previous-page tracker. */
function Opener() {
  const navigate = useNavigate();
  return <button onClick={() => navigate('/investigation/INV-1')}>open the run</button>;
}

const inShell = (start: string) =>
  render(
    <MemoryRouter initialEntries={[start]}>
      <ShellProvider>
        <PreviousPageTracker />
        <Routes>
          <Route path="/investigation/:id" element={<InvestigationPage />} />
          <Route path="*" element={<Opener />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );

describe('InvestigationPage back-link reads the page the analyst left', () => {
  it('returns to Alerts with its filter', async () => {
    inShell('/alerts?range=30d');
    act(() => screen.getByText('open the run').click());
    const link = await screen.findByRole('link', { name: 'Alerts' });
    expect(link).toHaveAttribute('href', '/alerts?range=30d');
  });

  it('returns to the lead it came from', async () => {
    inShell('/leads/18');
    act(() => screen.getByText('open the run').click());
    const link = await screen.findByRole('link', { name: 'Lead 18' });
    expect(link).toHaveAttribute('href', '/leads/18');
  });

  // The page the analyst left wins over the list, the default.
  it('returns to Investigations with its window', async () => {
    inShell('/investigations?range=7d');
    act(() => screen.getByText('open the run').click());
    const link = await screen.findByRole('link', { name: 'Investigations' });
    expect(link).toHaveAttribute('href', '/investigations?range=7d');
  });
});

// Dogfood 2026-10-06, first hour C10: the title was the id, and Delete sat
// next to the status as a plain button.
describe('InvestigationPage title and Delete', () => {
  // The title of the page is the title of the brief of the report. The id
  // shows in the header only while no investigation shows (system-5).
  it('reads the rule name as the title, and states the id once', async () => {
    at('/investigation/INV-1');
    // The title reads "Investigation" until the read lands.
    await waitFor(() =>
      expect(screen.getByTestId('investigation-page-title').textContent).toBe('Beaconing to rare external IP'),
    );
    expect(screen.getAllByTestId('investigation-page-title')).toHaveLength(1);
    expect(screen.queryByTestId('investigation-page-id')).toBeNull();
    expect(screen.getByTestId('investigation-report-id').textContent).toBe('INV-1');
  });

  // Review of the design refresh, R37. Two investigation tabs read
  // "Investigation · soc-ai". The tab names the rule, as the title does.
  it('names the browser tab with the rule name', async () => {
    document.title = 'Investigation · soc-ai';
    const { unmount } = at('/investigation/INV-1');
    await waitFor(() => expect(document.title).toBe('Beaconing to rare external IP · soc-ai'));
    unmount();
    expect(document.title).toBe('Investigation · soc-ai');
  });

  // NEGATIVE CONTROL. A page that holds no investigation names no record.
  it('keeps the tab title of the shell while no investigation is read', async () => {
    document.title = 'Investigation · soc-ai';
    vi.mocked(getInvestigation).mockReturnValue(new Promise<Inv>(() => {}));
    at('/investigation/INV-1');
    await screen.findByText('Loading investigation');
    expect(document.title).toBe('Investigation · soc-ai');
  });

  it('keeps Delete in the More menu, behind a confirm', async () => {
    at('/investigation/INV-1');
    await screen.findByTestId('investigation-report');
    // Negative control: no Delete button on the header itself.
    expect(screen.queryByRole('button', { name: /Delete/ })).toBeNull();
    fireEvent.click(screen.getByTestId('investigation-more'));
    fireEvent.click(screen.getByRole('menuitem', { name: /Delete investigation/ }));
    expect(screen.getByRole('button', { name: /Confirm delete/ })).toBeTruthy();
  });
});

// The campaign is the unit of work (owner, 2026-11-14). The page of one
// investigation is support for its campaign, so the campaign strip leads it.
describe('InvestigationPage campaign strip', () => {
  it('leads the page with the stage meter, the sentence, the stage and the link', async () => {
    vi.mocked(getInvestigation).mockResolvedValue({ ...baseInv, campaign: LINK });
    at('/investigation/INV-1');
    const strip = await screen.findByTestId('investigation-campaign');
    expect(within(strip).getByRole('img')).toHaveAccessibleName('Stage reached: Action on the target, 4 of 5');
    expect(within(strip).getByTestId('investigation-campaign-sentence')).toHaveTextContent(
      'Part of the campaign actor-a against web-1.',
    );
    expect(within(strip).getByTestId('investigation-campaign-stage')).toHaveTextContent(
      'Stage reached: Action on the target',
    );
    expect(within(strip).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/7');
    // The strip comes before the report.
    const report = screen.getByTestId('investigation-report');
    expect(strip.compareDocumentPosition(report) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // The title wraps. It is never cut.
    expect(within(strip).getByTestId('investigation-campaign-sentence').className).toContain('break-words');
    expect(forbiddenWords(strip)).toEqual([]);
  });

  it('states that the verdict differs on a session of the campaign', async () => {
    vi.mocked(getInvestigation).mockResolvedValue({
      ...baseInv,
      verdict: 'false_positive',
      campaign: { ...LINK_DIFFERS, stage: null },
    });
    at('/investigation/INV-1');
    const strip = await screen.findByTestId('investigation-campaign');
    expect(within(strip).getByTestId('investigation-campaign-sentence')).toHaveTextContent(
      'Same session as the campaign actor-a against web-1. The verdict differs.',
    );
    expect(within(strip).getByTestId('investigation-campaign-stage')).toHaveTextContent('No proven stage');
    expect(strip).toHaveAttribute('data-differs', 'true');
    // The sentence comes before the report, so before each write button of
    // the report (review of the design refresh, R15).
    const report = screen.getByTestId('investigation-report');
    expect(strip.compareDocumentPosition(report) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  // NEGATIVE CONTROL. An investigation in no campaign, and a server of an
  // earlier release, show no strip.
  it('shows no strip with no campaign', async () => {
    for (const campaign of [null, undefined]) {
      vi.mocked(getInvestigation).mockResolvedValue({ ...baseInv, campaign });
      const { unmount } = at('/investigation/INV-1');
      await screen.findByTestId('investigation-report');
      expect(screen.queryByTestId('investigation-campaign')).toBeNull();
      unmount();
    }
  });
});

// Review of the design refresh, M2. The confirm of Delete is no modal, and the
// page body links other investigations: a row of the other verdicts, the
// same-flow block, the later investigation. The route keeps this page for
// each of them. The confirm of A stayed open on B, and its press deleted B.
// Before B loaded, the press deleted A under the address of B. The confirm
// and the answer of a delete belong to the investigation of the press.
describe('the Delete confirm after the page moved to another investigation', () => {
  const INV_B: Inv = { ...baseInv, id: 'INV-2', name: 'Lateral movement over SMB' };
  type Waiting = { resolve: (v: { deleted: boolean }) => void; reject: (e: unknown) => void };
  let deletes: Waiting[] = [];

  beforeEach(() => {
    vi.mocked(getInvestigation).mockClear();
    vi.mocked(getInvestigation).mockImplementation((id: string) =>
      Promise.resolve(id === INV_B.id ? INV_B : baseInv),
    );
    deletes = [];
    vi.mocked(deleteInvestigation).mockReset();
    vi.mocked(deleteInvestigation).mockImplementation(
      () => new Promise((resolve, reject) => { deletes.push({ resolve, reject }); }),
    );
  });

  const twoPages = () =>
    render(
      <MemoryRouter initialEntries={['/investigation/INV-1']}>
        <Link to="/investigation/INV-2">Open the later investigation</Link>
        <Link to="/investigation/INV-1">Open the first investigation</Link>
        <Routes>
          <Route path="/investigation/:id" element={<InvestigationPage />} />
          <Route path="/investigations" element={<div data-testid="investigations-list" />} />
        </Routes>
      </MemoryRouter>,
    );
  const title = () => screen.getByTestId('investigation-page-title');
  const shows = (name: string) => waitFor(() => expect(title()).toHaveTextContent(name));
  const confirmDelete = () => screen.queryByRole('button', { name: /Confirm delete/ });
  const openConfirm = () => {
    fireEvent.click(screen.getByTestId('investigation-more'));
    fireEvent.click(screen.getByRole('menuitem', { name: /Delete investigation/ }));
    expect(confirmDelete()).toBeInTheDocument();
  };
  const follow = (name: string) => act(async () => { fireEvent.click(screen.getByRole('link', { name })); });

  it('closes the confirm of A on B, and starts no delete for B', async () => {
    twoPages();
    await shows(baseInv.name);
    openConfirm();
    await follow('Open the later investigation');
    await shows(INV_B.name);
    expect(confirmDelete()).toBeNull();
    expect(screen.queryByRole('menuitem', { name: /Delete investigation/ })).toBeNull();
    expect(deleteInvestigation).not.toHaveBeenCalled();
  });

  it('shows no confirm while the read of B is on its way', async () => {
    vi.mocked(getInvestigation).mockImplementation((id: string) =>
      id === INV_B.id ? new Promise<Inv>(() => {}) : Promise.resolve(baseInv),
    );
    twoPages();
    await shows(baseInv.name);
    openConfirm();
    await follow('Open the later investigation');
    expect(confirmDelete()).toBeNull();
    expect(deleteInvestigation).not.toHaveBeenCalled();
  });

  it('opens no confirm after A, B, A', async () => {
    twoPages();
    await shows(baseInv.name);
    openConfirm();
    await follow('Open the later investigation');
    await shows(INV_B.name);
    await follow('Open the first investigation');
    await shows(baseInv.name);
    expect(confirmDelete()).toBeNull();
  });

  it('keeps a failed delete of A off the page of B', async () => {
    twoPages();
    await shows(baseInv.name);
    openConfirm();
    fireEvent.click(confirmDelete()!);
    expect(deleteInvestigation).toHaveBeenCalledWith('INV-1');
    await follow('Open the later investigation');
    await shows(INV_B.name);
    await act(async () => deletes[0].reject(new Error('Only an admin can delete an investigation.')));
    expect(screen.queryByText('Only an admin can delete an investigation.')).toBeNull();
  });

  it('stays on B when the delete of A answers after the move', async () => {
    twoPages();
    await shows(baseInv.name);
    openConfirm();
    fireEvent.click(confirmDelete()!);
    await follow('Open the later investigation');
    await shows(INV_B.name);
    await act(async () => deletes[0].resolve({ deleted: true }));
    expect(screen.queryByTestId('investigations-list')).toBeNull();
    expect(title()).toHaveTextContent(INV_B.name);
  });

  it('NEGATIVE CONTROL: a read of A keeps the open confirm, and its press deletes A', async () => {
    twoPages();
    await shows(baseInv.name);
    openConfirm();
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Read the investigation again' })); });
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledTimes(2));
    fireEvent.click(confirmDelete()!);
    expect(vi.mocked(deleteInvestigation).mock.calls).toEqual([['INV-1']]);
    await act(async () => deletes[0].resolve({ deleted: true }));
    expect(screen.getByTestId('investigations-list')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: the press on B deletes B, and a refusal shows on B', async () => {
    twoPages();
    await shows(baseInv.name);
    await follow('Open the later investigation');
    await shows(INV_B.name);
    openConfirm();
    fireEvent.click(confirmDelete()!);
    expect(vi.mocked(deleteInvestigation).mock.calls).toEqual([['INV-2']]);
    await act(async () => deletes[0].reject(new Error('Only an admin can delete an investigation.')));
    expect(screen.getByText('Only an admin can delete an investigation.')).toBeInTheDocument();
  });
});

// Walk 2026-11-23, Q9. The confirm showed "Confirm delete" and "Cancel" and
// no sentence. After the press the page went to the list with no result.
describe('the Delete confirm states the delete and its result (walk Q9)', () => {
  beforeEach(() => {
    vi.mocked(getInvestigation).mockReset();
    vi.mocked(getInvestigation).mockResolvedValue(baseInv);
    vi.mocked(deleteInvestigation).mockReset();
  });

  const page = () =>
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/investigation/INV-1']}>
          <Routes>
            <Route path="/investigation/:id" element={<InvestigationPage />} />
            <Route path="/investigations" element={<div data-testid="investigations-list" />} />
          </Routes>
        </MemoryRouter>
      </ToastProvider>,
    );
  const openConfirm = async () => {
    await screen.findByTestId('investigation-report');
    fireEvent.click(screen.getByTestId('investigation-more'));
    fireEvent.click(screen.getByRole('menuitem', { name: /Delete investigation/ }));
  };
  const DELETE_NOTE =
    'This deletes the investigation, its timeline and its chat from soc-ai. soc-ai has no undo for this delete.';

  it('names what the delete removes and that soc-ai has no undo', async () => {
    page();
    await openConfirm();
    expect(screen.getByTestId('delete-confirm-note')).toHaveTextContent(DELETE_NOTE);
    expect(screen.getByRole('button', { name: /Confirm delete/ })).toHaveAccessibleDescription(DELETE_NOTE);
  });

  it('states the result on the list after the delete', async () => {
    vi.mocked(deleteInvestigation).mockResolvedValue({ deleted: true });
    page();
    await openConfirm();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Confirm delete/ }));
    });
    expect(await screen.findByTestId('investigations-list')).toBeInTheDocument();
    expect(screen.getByText(`Deleted the investigation ${baseInv.name}.`)).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: Cancel closes the sentence, and a refused delete states no result', async () => {
    vi.mocked(deleteInvestigation).mockRejectedValue(new Error('Only an admin can delete an investigation.'));
    page();
    await openConfirm();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByTestId('delete-confirm-note')).toBeNull();

    fireEvent.click(screen.getByTestId('investigation-more'));
    fireEvent.click(screen.getByRole('menuitem', { name: /Delete investigation/ }));
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Confirm delete/ }));
    });
    expect(await screen.findByText('Only an admin can delete an investigation.')).toBeInTheDocument();
    expect(screen.queryByText(/Deleted the investigation/)).toBeNull();
    expect(screen.queryByTestId('investigations-list')).toBeNull();
  });
});

// Review of the design refresh, X6. The read of an address kept the last
// investigation of the page on a failure, and while the read was on its way.
// After a link to C, the page showed A under the address of C: the title and
// the id of A, and the writes of A. A 404 of C showed A with the notice of a
// failed refresh, and no "No such investigation". The page shows only the
// investigation that the read of its address returned.
describe('the page after a link to another investigation', () => {
  const INV_C: Inv = { ...baseInv, id: 'INV-3', name: 'Port scan from an internal host' };
  const pages = () =>
    render(
      <MemoryRouter initialEntries={['/investigation/INV-1']}>
        <Link to="/investigation/INV-3">Open the related investigation</Link>
        <Link to="/investigation/INV-1">Open the first investigation</Link>
        <Routes>
          <Route path="/investigation/:id" element={<InvestigationPage />} />
        </Routes>
      </MemoryRouter>,
    );
  const title = () => screen.getByTestId('investigation-page-title');
  // The id of the address while no investigation shows, and the id of the
  // investigation in its report once one shows.
  const badge = () => screen.queryByTestId('investigation-page-id') ?? screen.getByTestId('investigation-report-id');
  const follow = (name: string) => act(async () => { fireEvent.click(screen.getByRole('link', { name })); });
  const answerC = (c: () => Promise<Inv>) =>
    vi.mocked(getInvestigation).mockImplementation((id: string) => (id === INV_C.id ? c() : Promise.resolve(baseInv)));
  const showsNothingOfA = () => {
    expect(title()).not.toHaveTextContent(baseInv.name);
    expect(badge()).toHaveTextContent('INV-3');
    expect(screen.queryByTestId('investigation-report')).toBeNull();
    expect(screen.queryByTestId('investigation-more')).toBeNull();
    expect(screen.queryByText(/Refresh failed/)).toBeNull();
  };

  beforeEach(() => {
    vi.mocked(getInvestigation).mockReset();
    vi.mocked(deleteInvestigation).mockReset();
  });

  it('states that C does not exist, and shows nothing of A', async () => {
    answerC(() => Promise.reject(new ApiError('Not found', 404, 'not_found')));
    pages();
    await waitFor(() => expect(title()).toHaveTextContent(baseInv.name));
    await follow('Open the related investigation');
    expect(await screen.findByText(/Nothing here has the id/)).toBeInTheDocument();
    expect(title()).toHaveTextContent('No such investigation');
    showsNothingOfA();
  });

  it('states that the read of C failed, with a Retry, and shows nothing of A', async () => {
    let reads = 0;
    answerC(() => (++reads === 1 ? Promise.reject(new ApiError('The grid is down.', 503)) : Promise.resolve(INV_C)));
    pages();
    await waitFor(() => expect(title()).toHaveTextContent(baseInv.name));
    await follow('Open the related investigation');
    expect(await screen.findByText('Could not load this investigation')).toBeInTheDocument();
    showsNothingOfA();
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Retry' })); });
    await waitFor(() => expect(title()).toHaveTextContent(INV_C.name));
    expect(screen.getByTestId('investigation-report')).toBeInTheDocument();
  });

  it('shows the read of C on its way, and nothing of A', async () => {
    answerC(() => new Promise<Inv>(() => {}));
    pages();
    await waitFor(() => expect(title()).toHaveTextContent(baseInv.name));
    await follow('Open the related investigation');
    expect(screen.getByText('Loading investigation')).toBeInTheDocument();
    // The skeleton of the page holds the place of the brief, and its title
    // is no heading: the page states no title until the read lands (review
    // 2026-12-06, shell-w2). The back row keeps the id of the address.
    expect(screen.getByTestId('object-skeleton')).toBeInTheDocument();
    expect(screen.queryByTestId('investigation-page-title')).toBeNull();
    expect(screen.queryByRole('heading', { level: 1 })).toBeNull();
    expect(screen.queryByText(baseInv.name)).toBeNull();
    expect(badge()).toHaveTextContent('INV-3');
    expect(screen.queryByTestId('investigation-report')).toBeNull();
    expect(screen.queryByTestId('investigation-more')).toBeNull();
  });

  it('NEGATIVE CONTROL: a failed read of A keeps A and states that the refresh failed', async () => {
    let reads = 0;
    vi.mocked(getInvestigation).mockImplementation(() =>
      ++reads === 1 ? Promise.resolve(baseInv) : Promise.reject(new ApiError('The grid is down.', 503)),
    );
    pages();
    await waitFor(() => expect(title()).toHaveTextContent(baseInv.name));
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Read the investigation again' })); });
    expect(await screen.findByText(/Refresh failed/)).toBeInTheDocument();
    expect(title()).toHaveTextContent(baseInv.name);
    expect(screen.getByTestId('investigation-report')).toBeInTheDocument();
    expect(screen.getByTestId('investigation-more')).toBeInTheDocument();
    expect(screen.queryByText('Could not load this investigation')).toBeNull();
  });

  it('NEGATIVE CONTROL: a link back to A after the 404 of C shows A', async () => {
    answerC(() => Promise.reject(new ApiError('Not found', 404, 'not_found')));
    pages();
    await waitFor(() => expect(title()).toHaveTextContent(baseInv.name));
    await follow('Open the related investigation');
    await screen.findByText(/Nothing here has the id/);
    await follow('Open the first investigation');
    await waitFor(() => expect(title()).toHaveTextContent(baseInv.name));
    expect(badge()).toHaveTextContent('INV-1');
    expect(screen.getByTestId('investigation-report')).toBeInTheDocument();
    expect(screen.queryByText('No such investigation')).toBeNull();
  });
});

// Review of the design refresh, X7. The route reads an alert es-id as the
// newest investigation of the alert. The id of that investigation never
// matched the address, so the page never showed More and Delete there.
describe('the page under the address of an alert', () => {
  beforeEach(() => {
    vi.mocked(getInvestigation).mockReset().mockResolvedValue(baseInv);
    vi.mocked(deleteInvestigation).mockReset().mockResolvedValue({ deleted: true });
  });

  it('offers Delete, and deletes the investigation that the read returned', async () => {
    render(
      <MemoryRouter initialEntries={['/investigation/es-alert-77']}>
        <Routes>
          <Route path="/investigation/:id" element={<InvestigationPage />} />
          <Route path="/investigations" element={<div data-testid="investigations-list" />} />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByTestId('investigation-report');
    expect(getInvestigation).toHaveBeenCalledWith('es-alert-77');
    expect(screen.getByTestId('investigation-report-id')).toHaveTextContent('INV-1');
    fireEvent.click(screen.getByTestId('investigation-more'));
    fireEvent.click(screen.getByRole('menuitem', { name: /Delete investigation/ }));
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: /Confirm delete/ })); });
    expect(vi.mocked(deleteInvestigation).mock.calls).toEqual([['INV-1']]);
    expect(await screen.findByTestId('investigations-list')).toBeInTheDocument();
  });
});

// triage-r5 (review 2026-12-06). After a write the slot of the campaign strip
// keeps its presence at the write, so the brief does not move (review N6).
// Nothing released that freeze: a campaign that the write linked stayed
// hidden while the page showed the investigation, even after a move away and
// back. A move to another investigation releases it.
describe('the campaign strip after a write', () => {
  const INV_B: Inv = { ...baseInv, id: 'INV-2', name: 'Other investigation' };
  const pages = () =>
    render(
      <MemoryRouter initialEntries={['/investigation/INV-1']}>
        <Link to="/investigation/INV-2">Open B</Link>
        <Link to="/investigation/INV-1">Open A</Link>
        <Routes>
          <Route path="/investigation/:id" element={<InvestigationPage />} />
        </Routes>
      </MemoryRouter>,
    );

  it('holds the slot for the read of the write, and shows the campaign after a move away and back', async () => {
    let linked = false;
    vi.mocked(getInvestigation).mockReset();
    vi.mocked(getInvestigation).mockImplementation((id: string) =>
      Promise.resolve(id === 'INV-2' ? INV_B : linked ? { ...baseInv, campaign: LINK } : baseInv),
    );
    pages();
    await screen.findByTestId('investigation-report');
    linked = true;
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Read the investigation again' })); });
    // The read of the write holds the campaign. The slot keeps its presence.
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledTimes(2));
    expect(screen.queryByTestId('investigation-campaign')).toBeNull();
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: 'Open B' })); });
    await waitFor(() => expect(screen.getByTestId('investigation-report-id')).toHaveTextContent('INV-2'));
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: 'Open A' })); });
    expect(await screen.findByTestId('investigation-campaign')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: with no move the slot stays empty after the write', async () => {
    let linked = false;
    vi.mocked(getInvestigation).mockReset();
    vi.mocked(getInvestigation).mockImplementation(() => Promise.resolve(linked ? { ...baseInv, campaign: LINK } : baseInv));
    pages();
    await screen.findByTestId('investigation-report');
    linked = true;
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Read the investigation again' })); });
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledTimes(2));
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Read the investigation again' })); });
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledTimes(3));
    expect(screen.queryByTestId('investigation-campaign')).toBeNull();
  });
});

// F11 (dogfood 2026-12-15): the record page under the chat did not read again
// after a press or an undo from a card. The lists listened to the event of a
// card, and the record pages did not, so the page showed the old state until a
// reload.
describe('InvestigationPage and a chat card', () => {
  it('reads the investigation again after a press of a card', async () => {
    vi.mocked(getInvestigation).mockClear();
    at('/investigation/INV-1');
    expect(await screen.findByTestId('investigation-page-title')).toHaveTextContent('Beaconing to rare external IP');
    vi.mocked(getInvestigation).mockResolvedValue({ ...baseInv, name: 'Archived from the chat' });
    act(() => emitChatActionDone());
    await waitFor(() =>
      expect(screen.getByTestId('investigation-page-title')).toHaveTextContent('Archived from the chat'),
    );
  });
});
