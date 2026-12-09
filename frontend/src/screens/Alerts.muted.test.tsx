// A muted rule on the Alerts page (range walk 2026-11-22, w9). The feed hides
// the groups of a muted rule. The header states the count of the hidden rules,
// and its button shows them, each with the chip Muted.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertsEmptyReason: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getInvestigation: vi.fn(() => new Promise(() => {})),
  startAutoTriage: vi.fn(),
  getAutoTriageStatus: vi.fn(() => new Promise(() => {})),
}));

import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';
import { getAlerts } from '../lib/api';

const REAL: AlertGroup = {
  id: 'g-real',
  name: 'ET POLICY Example Rule',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'untriaged',
  conf: null,
  latest: '2m ago',
  inherited: false,
  events: [],
};
const NOISE: AlertGroup = { ...REAL, id: 'g-noise', name: 'ET INFO Example Noise', count: 40, muted: true };

const mount = (url = '/alerts') =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[url]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );

beforeEach(() => {
  vi.mocked(getAlerts).mockReset();
  vi.mocked(getAlerts).mockImplementation((q) =>
    Promise.resolve(
      q?.includeMuted
        ? queueOf([REAL, NOISE], { mutedHidden: 0 })
        : queueOf([REAL], { mutedHidden: 1, mutedGroups: [NOISE] }),
    ),
  );
});

/** The feed of a window: the rows of the list, and the rows of the muted
 *  rules that the server holds back. */
function feed(rows: AlertGroup[], muted: AlertGroup[]) {
  vi.mocked(getAlerts).mockImplementation((q) =>
    Promise.resolve(
      q?.includeMuted
        ? queueOf([...rows, ...muted], { mutedHidden: 0 })
        : queueOf(rows, { mutedHidden: muted.length, mutedGroups: muted }),
    ),
  );
}

describe('a muted rule on the Alerts page', () => {
  it('states the count of the hidden muted rules and shows them on request', async () => {
    mount();
    const scope = await screen.findByTestId('alerts-muted-scope');
    expect(scope).toHaveTextContent('1 muted rule hidden. Show the muted rules');
    expect(screen.queryByText('ET INFO Example Noise')).toBeNull();
    fireEvent.click(within(scope).getByRole('button', { name: 'Show the muted rules' }));
    expect(await screen.findByText('ET INFO Example Noise')).toBeInTheDocument();
    expect(vi.mocked(getAlerts).mock.calls.some(([q]) => q?.includeMuted === true)).toBe(true);
    // The row of the muted rule wears the chip. NEGATIVE CONTROL: the other row wears none.
    await waitFor(() => expect(screen.getAllByTestId('alert-muted')).toHaveLength(1));
    expect(screen.getByTestId('alerts-muted-scope')).toHaveTextContent('muted rules included Hide the muted rules');
  });

  it('states nothing when no muted rule is hidden', async () => {
    // NEGATIVE CONTROL: a window with no muted rule has no line.
    vi.mocked(getAlerts).mockResolvedValue(queueOf([REAL], { mutedHidden: 0 }));
    mount();
    expect(await screen.findByText('ET POLICY Example Rule')).toBeInTheDocument();
    expect(screen.queryByTestId('alerts-muted-scope')).toBeNull();
  });
});

// The count obeys the severity facet, the verdict facet and the tab, as the
// other counts of the header do (review of the lane, X10). The server counts
// the muted rules of the whole window, and the browser applies the facets and
// the tab. The header named a rule that the view did not show with or without
// the mute, and "Show the muted rules" then showed no row.
describe('the count of the hidden muted rules obeys the view', () => {
  const CRITICAL: AlertGroup = { ...REAL, id: 'g-crit', name: 'ET EXPLOIT Example Critical', sev: 'critical' };
  const POSITIVE: AlertGroup = {
    ...REAL,
    id: 'g-tp',
    name: 'ET MALWARE Example Positive',
    verdict: 'true_positive',
    conf: 0.9,
  };
  const MUTED_LOW: AlertGroup = { ...NOISE, id: 'g-low', name: 'ET INFO Example Low Noise', sev: 'low' };
  const MUTED_CRITICAL: AlertGroup = {
    ...NOISE,
    id: 'g-mcrit',
    name: 'ET SCAN Example Muted Critical',
    sev: 'critical',
  };

  it('counts no muted rule that the tab hides', async () => {
    feed([REAL, CRITICAL], [MUTED_LOW]);
    mount('/alerts?view=critical');
    expect(await screen.findByText('ET EXPLOIT Example Critical')).toBeInTheDocument();
    expect(screen.queryByTestId('alerts-muted-scope')).toBeNull();
  });

  it('counts no muted rule that the severity facet hides', async () => {
    feed([REAL], [MUTED_LOW]);
    mount('/alerts?sev=high');
    expect(await screen.findByText('ET POLICY Example Rule')).toBeInTheDocument();
    expect(screen.queryByTestId('alerts-muted-scope')).toBeNull();
  });

  it('counts no muted rule that the verdict facet hides', async () => {
    feed([REAL, POSITIVE], [MUTED_LOW]);
    mount('/alerts?verdict=true_positive');
    expect(await screen.findByText('ET MALWARE Example Positive')).toBeInTheDocument();
    expect(screen.queryByTestId('alerts-muted-scope')).toBeNull();
  });

  it('counts the muted rules that the view shows, and the press shows each of them', async () => {
    // NEGATIVE CONTROL: the view keeps the count of a muted rule that it shows.
    feed([REAL, CRITICAL], [MUTED_LOW, MUTED_CRITICAL]);
    mount('/alerts?view=critical');
    const scope = await screen.findByTestId('alerts-muted-scope');
    expect(scope).toHaveTextContent('1 muted rule hidden. Show the muted rules');
    fireEvent.click(within(scope).getByRole('button', { name: 'Show the muted rules' }));
    expect(await screen.findByText('ET SCAN Example Muted Critical')).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByTestId('alert-muted')).toHaveLength(1));
    expect(screen.queryByText('ET INFO Example Low Noise')).toBeNull();
  });

  it('counts each muted rule of the window with no facet and no tab', async () => {
    // NEGATIVE CONTROL: the tab All with no facet counts as the server counts.
    feed([REAL, CRITICAL], [MUTED_LOW, MUTED_CRITICAL]);
    mount();
    expect(await screen.findByTestId('alerts-muted-scope')).toHaveTextContent(
      '2 muted rules hidden. Show the muted rules',
    );
  });
});
