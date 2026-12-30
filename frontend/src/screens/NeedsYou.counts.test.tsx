// The counts line of Needs you and the list of what soc-ai did by itself (plan
// 1.7.0-rc2, P-01 to P-04).
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';
import { ALERT_COUNTS_CAPPED, ALERT_COUNTS_FAILED, BY_ITSELF_FAILED, WORK_WAIT_MS } from '../components/queue/NeedsYouCounts';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn(), getByItself: vi.fn() };
});
import { getByItself, getNeedsYouCount, getNeedsYouItems, type ByItself, type NeedsYouAlertCounts, type NeedsYouItems } from '../lib/api';

const DAY = 86_400_000;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

const alerts = (over: Partial<NeedsYouAlertCounts> = {}): NeedsYouAlertCounts => ({
  range: '7d',
  label: 'Last 7 days',
  since: ago(7 * DAY),
  until: ago(0),
  href: '/alerts?range=7d',
  capped: false,
  floor: false,
  incomplete: null,
  groups: 20,
  events: 59,
  verdicts: { true_positive: 6, needs_more_info: 3, inconclusive: 0, false_positive: 9, untriaged: 2 },
  ...over,
});
const WORK: ByItself = {
  investigated: 23,
  closed: 9,
  campaigns: 1,
  hunts: 2,
  leadsOpened: 0,
  leadsClosed: 0,
  rows: [
    {
      type: 'acknowledge',
      at: ago(60_000),
      count: 9,
      subjects: ['ET INFO Example A', 'ET INFO Example B'],
      subjectsTotal: 6,
      endings: {},
      href: '/investigations?verdict=false_positive&range=7d',
    },
    { type: 'hunt_lead', at: ago(120_000), count: 2, subjects: ['Read ws-13 again.'], subjectsTotal: 1, endings: { no_threat: 1, not_read: 1 }, href: '/hunts?kind=lead' },
    { type: 'new_work', at: ago(180_000), count: 1, subjects: [], subjectsTotal: 0, endings: {}, href: '/operate' },
  ],
  unknown: ['alerts_checked', 'some_new_code'],
};

function show(read: Partial<NeedsYouItems>, path = '/needs-you') {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0, unknown: [], ...read });
  render(
    <MemoryRouter initialEntries={[path]}>
      <NeedsYou />
    </MemoryRouter>,
  );
}
const line = () => screen.findByTestId('counts-line');

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getByItself).mockReset().mockResolvedValue(WORK);
});
afterEach(cleanup);

describe('the counts line of Needs you', () => {
  it('states the counts of the server, and each number opens the list that gives it', async () => {
    show({ alerts: alerts() });
    const all = await screen.findByRole('link', { name: '20 alert groups, 59 events' });
    expect(all).toHaveAttribute('href', '/alerts?range=7d');
    expect(await line()).toHaveTextContent('Last 7 days');
    const verdicts = within(screen.getByRole('list', { name: 'Alert groups by verdict' })).getAllByRole('link');
    expect(verdicts.map((a) => [a.textContent, a.getAttribute('href')])).toEqual([
      ['6 true positive', '/alerts?range=7d&verdict=true_positive'],
      ['3 needs more info', '/alerts?range=7d&verdict=needs_more_info'],
      ['9 false positive', '/alerts?range=7d&verdict=false_positive'],
      ['2 no verdict', '/alerts?range=7d&verdict=untriaged'],
    ]);
    // The numbers add up to the alert groups.
    expect(verdicts.reduce((sum, a) => sum + parseInt(a.textContent!, 10), 0)).toBe(20);
  });

  it('marks a minimum, and says why', async () => {
    show({ alerts: alerts({ incomplete: 'sensor-b did not answer', capped: true }) });
    expect(await screen.findByRole('link', { name: 'At least 20 alert groups, at least 59 events' })).toBeInTheDocument();
    expect(screen.getByTestId('counts-line-error')).toHaveTextContent(
      `${ALERT_COUNTS_CAPPED} This read is incomplete: sensor-b did not answer.`,
    );
  });

  it('says that the read failed, and states no count', async () => {
    show({ alerts: null }, '/needs-you?range=24h');
    expect(await screen.findByTestId('counts-line-error')).toHaveTextContent(ALERT_COUNTS_FAILED);
    expect(await line()).toHaveTextContent('Last 24 hours');
    expect(screen.queryByRole('link', { name: /alert groups?,/ })).toBeNull();
  });

  it('holds its place while the list loads, with the range of the page', async () => {
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise(() => {}));
    render(
      <MemoryRouter>
        <NeedsYou />
      </MemoryRouter>,
    );
    expect(await line()).toHaveAttribute('aria-busy', 'true');
    // At all time the counts hold 7 days, as the server counts them.
    expect(await line()).toHaveTextContent('Last 7 days');
    expect(getByItself).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: an older server with no counts shows no line', async () => {
    show({});
    await screen.findByTestId('needs-you-total');
    await waitFor(() => expect(screen.queryByTestId('counts-line')).toBeNull());
    expect(getByItself).not.toHaveBeenCalled();
  });
});

describe('what soc-ai did by itself', () => {
  it('opens under the line with the range of the counts, and is mounted only while open', async () => {
    const counts = alerts();
    show({ alerts: counts });
    const button = await screen.findByRole('button', { name: 'By itself, soc-ai investigated 23 alerts and closed 9' });
    expect(getByItself).toHaveBeenCalledWith({ since: counts.since, until: undefined });
    expect(screen.queryByTestId('by-itself-list')).toBeNull();
    await userEvent.click(button);
    const list = screen.getByTestId('by-itself-list');
    expect(list).toHaveTextContent(
      'Last 7 days. soc-ai investigated 23 alerts, closed 9, formed 1 campaign, and started 2 hunts.',
    );
    const rows = within(list).getAllByTestId('by-itself-row');
    expect(rows[0]).toHaveTextContent(
      'Closed 9 alerts in Security Onion as false positive: ET INFO Example A; ET INFO Example B; and 4 more rules.',
    );
    expect(within(rows[0]).getByRole('link', { name: 'Review the 9' })).toHaveAttribute('href', WORK.rows[0].href);
    expect(rows[1]).toHaveTextContent('Started 2 hunts: Read ws-13 again. Results: No threat found (1) and Not read (1).');
    // A type of a newer server keeps its own words.
    expect(rows[2]).toHaveTextContent('New work');
    // The time of a row is a start or an end, so no column says "Finished".
    expect(within(list).queryByText('Finished')).toBeNull();
    const limit = within(list).getByTestId('by-itself-limit');
    expect(limit).toHaveTextContent('soc-ai does not store how many alerts a sweep checked.');
    expect(limit).toHaveTextContent('The list leaves out one more fact: some new code.');
    await userEvent.click(button);
    expect(screen.queryByTestId('by-itself-list')).toBeNull();
  });

  it('sends both ends of a custom range', async () => {
    const counts = alerts({ range: 'custom', since: ago(3 * DAY), until: ago(DAY) });
    show({ alerts: counts });
    await waitFor(() => expect(getByItself).toHaveBeenCalledWith({ since: counts.since, until: counts.until }));
  });

  // The words of the work can take a line of their own, so a late answer moved
  // each row (tests/browser/test_rows_keep_place.py).
  it('holds the rows for the read of the work, and shows them after a short limit', async () => {
    let answer: (w: ByItself) => void = () => {};
    vi.mocked(getByItself).mockImplementation(() => new Promise((res) => (answer = res)));
    show({ alerts: alerts(), items: [], total: 0 });
    await waitFor(() => expect(getByItself).toHaveBeenCalled());
    expect(screen.queryByTestId('needs-you-total')).toBeNull();
    // The limit passed: the page shows, and the part of the work still waits.
    await screen.findByTestId('needs-you-total', {}, { timeout: WORK_WAIT_MS * 3 });
    expect(screen.getByTestId('counts-line-by-itself-loading')).toBeInTheDocument();
    answer(WORK);
    expect(await screen.findByRole('button', { name: /^By itself, soc-ai investigated 23/ })).toBeInTheDocument();
  });

  it('says that the read failed inside the list', async () => {
    vi.mocked(getByItself).mockRejectedValue(new Error('down'));
    show({ alerts: alerts() });
    await userEvent.click(await screen.findByRole('button', { name: 'What soc-ai did by itself' }));
    expect(screen.getByTestId('by-itself-error')).toHaveTextContent(BY_ITSELF_FAILED);
  });

  it('states in words each type of work that the server leaves out', async () => {
    const unknown = ['acknowledges_in_person_investigations', 'catalog_hunts', 'hunt_opened_investigations'];
    vi.mocked(getByItself).mockResolvedValue({ ...WORK, unknown });
    show({ alerts: alerts() });
    await userEvent.click(await screen.findByRole('button', { name: /^By itself, soc-ai/ }));
    expect(
      await screen.findByText(
        'The list leaves out the alerts that soc-ai closed in an investigation that a person started. ' +
          'The list leaves out the hunts of the catalog. ' +
          'The list leaves out the investigations that a hunt opened.',
      ),
    ).toBeInTheDocument();
  });

  it('states how many items of a row are in the archive', async () => {
    const row = { ...WORK.rows[0], count: 9 };
    vi.mocked(getByItself).mockResolvedValue({
      ...WORK,
      rows: [
        { ...row, type: 'acknowledge', archived: 2 },
        { ...row, type: 'investigation', archived: 1 },
        { ...row, type: 'campaign', archived: 9 },
        { ...row, type: 'lead_opened', count: 1, archived: 1 },
        { ...row, type: 'lead_closed', archived: 0 },
        row,
      ],
    });
    show({ alerts: alerts() });
    await userEvent.click(await screen.findByRole('button', { name: /^By itself, soc-ai/ }));
    const rows = await screen.findAllByTestId('by-itself-row');
    expect(rows[0]).toHaveTextContent('2 of them are in the archive now, and the page of the link leaves them out.');
    expect(rows[1]).toHaveTextContent('1 of them is in the archive now, and the page of the link leaves it out.');
    // The link opens the Archived view, so the page leaves nothing out.
    expect(rows[2]).toHaveTextContent('All 9 are in the archive now.');
    expect(rows[3]).toHaveTextContent('It is in the archive now.');
    // NEGATIVE CONTROL: no item in the archive, and an older server.
    expect(rows[4]).not.toHaveTextContent('archive');
    expect(rows[5]).not.toHaveTextContent('archive');
  });

  it('says that there was no work', async () => {
    const none = { investigated: 0, closed: 0, campaigns: 0, hunts: 0, leadsOpened: 0, leadsClosed: 0, rows: [], unknown: [] };
    vi.mocked(getByItself).mockResolvedValue(none);
    show({ alerts: alerts() });
    expect(await screen.findByRole('button', { name: 'soc-ai did no work by itself' })).toBeInTheDocument();
    cleanup();
    vi.mocked(getByItself).mockResolvedValue({ ...none, closed: 1, campaigns: 2 });
    show({ alerts: alerts() });
    expect(await screen.findByRole('button', { name: 'By itself, soc-ai closed 1 alert and formed 2 campaigns' })).toBeInTheDocument();
  });
});
