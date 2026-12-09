// The hunt page has one name in three places: the top bar, the breadcrumb and
// the tab (browser walk of the merged console, 2026-11-23, O13). The top bar
// read "Hunts / 01M83JSAK8P96R38S372ZBVTQN", the breadcrumb "Hunt Console /
// Hunt detail", and the tab "Hunt: Internal hosts that expose or reach a new
// external service this week. The host must never...".
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { HuntDetailData } from '../lib/types';
import { TAB_TITLE_SUFFIX } from '../lib/useTabTitle';

const getHunt = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt,
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
}));

import { ShellProvider, useShell } from '../shell/ShellContext';
import { HuntDetail, huntPageName } from './HuntDetail';

const ID = '01M83JSAK8P96R38S372ZBVTQN';
const OBJECTIVE =
  'Internal hosts that expose or reach a new external service this week. The host must never have used that ' +
  'service before. Compare the recent destinations of each host with its baseline of 30 days.';

const HUNT = {
  id: ID,
  objective: OBJECTIVE,
  kind: 'manual',
  status: 'complete',
  narrative: 'No threat found.',
  findings: [],
  affectedHosts: [],
  mitreTechniques: [],
  recommendedActions: [],
  charts: [],
  confidence: 0.25,
  startedBy: 'anonymous',
  elapsedLabel: '4m 7s',
  elapsedSec: 247,
  ts: new Date(Date.now() - 3_600_000).toISOString(),
  timeline: [],
  diff: null,
  outcome: 'no_threat',
  outcome_label: 'No threat found',
} as unknown as HuntDetailData;

/** The name that the top bar reads from the shell. */
function CrumbProbe() {
  const { crumbName } = useShell();
  return (
    <div data-testid="crumb-probe">
      {crumbName ? `${crumbName.key}|${crumbName.name}|${crumbName.title ?? ''}` : ''}
    </div>
  );
}

function mount() {
  return render(
    <MemoryRouter initialEntries={[`/hunts/${ID}`]}>
      <ShellProvider>
        <Routes>
          <Route path="/hunts/:id" element={<HuntDetail />} />
        </Routes>
        <CrumbProbe />
      </ShellProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  getHunt.mockReset().mockResolvedValue(HUNT);
});

describe('the name of the hunt page', () => {
  it('names the page by the first sentence of the title, whole and with no dots', () => {
    const name = huntPageName(OBJECTIVE);
    expect(name).toBe('Internal hosts that expose or reach a new external service this week');
    // The owner forbids a cut label with dots anywhere in the console.
    expect(name).not.toContain('...');
    expect(name).not.toContain('…');
  });

  it('keeps a title of one sentence whole, and a dot inside an address ends no sentence', () => {
    // NEGATIVE CONTROL: no sentence end, so the name is the whole title.
    const long = 'Internal hosts that expose or reach a new external service in the week before the patch window of the plant';
    expect(huntPageName(long)).toBe(long);
    expect(huntPageName('Beacons from 192.0.2.10 to 198.51.100.7. Compare with the baseline.')).toBe(
      'Beacons from 192.0.2.10 to 198.51.100.7',
    );
    expect(huntPageName('Beacons from 192.0.2.10')).toBe('Beacons from 192.0.2.10');
  });

  it('puts one name on the top bar, the breadcrumb and the tab', async () => {
    mount();
    const name = huntPageName(OBJECTIVE);
    await waitFor(() => expect(screen.getByTestId('hunt-page-name')).toHaveTextContent(name));
    expect(screen.queryByText('Hunt detail')).toBeNull();
    await waitFor(() => expect(screen.getByTestId('crumb-probe')).toHaveTextContent(`${ID}|${name}|${OBJECTIVE}`));
    // The hover text holds the whole objective.
    expect(screen.getByTestId('hunt-page-name')).toHaveAttribute('title', OBJECTIVE);
    await waitFor(() => expect(document.title).toBe(`${name} · ${TAB_TITLE_SUFFIX}`));
    // NEGATIVE CONTROL: the header of the page keeps the whole title.
    expect(screen.getByTestId('hunt-title')).toHaveTextContent(OBJECTIVE.split('.')[0]);
  });
  // Review 2026-12-07, hunt-y9: the top bar read the raw id of a manual hunt
  // with a long objective. It names the type and the start of the hunt.
  it('names the type and the start on the top bar when the name is longer than two lines of the bar', async () => {
    // NEGATIVE CONTROL of the name on the top bar: no cut, and no name that leaves the bar.
    const long =
      'Internal hosts that expose or reach a new external service in the week before the patch window of the plant network';
    getHunt.mockResolvedValue({ ...HUNT, title: long, objective: long });
    mount();
    await waitFor(() => expect(screen.getByTestId('hunt-page-name')).toHaveTextContent(long));
    // The h1 states the name, so the breadcrumb row names it for a screen
    // reader only (review 2026-12-06, hunt-w5).
    expect(screen.getByTestId('hunt-page-name')).toHaveClass('sr-only');
    // The tab takes the name in an effect, which runs in a later task under load.
    await waitFor(() => expect(document.title).toBe(`${long} · ${TAB_TITLE_SUFFIX}`));
    const at = new Date(HUNT.ts as string);
    const pad = (n: number) => String(n).padStart(2, '0');
    const stamp = `${at.getUTCFullYear()}-${pad(at.getUTCMonth() + 1)}-${pad(at.getUTCDate())} ${pad(at.getUTCHours())}:${pad(at.getUTCMinutes())} UTC`;
    await waitFor(() =>
      expect(screen.getByTestId('crumb-probe')).toHaveTextContent(`${ID}|Manual hunt ${stamp}|${long}`),
    );
    // NEGATIVE CONTROL: no raw id stands as the name.
    expect(screen.getByTestId('crumb-probe').textContent?.split('|')[1]).not.toContain(ID);
  });
});
