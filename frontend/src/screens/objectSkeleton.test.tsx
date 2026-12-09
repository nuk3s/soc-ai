// An object page reserves its frame while its first read is in flight
// (review 2026-12-06, shell-w2). The page showed a line with a spinner and
// no frame, and the brief jumped in when the read landed. Each object page
// now shows the skeleton of its brief under its back row, so the h1 stands
// at the y of the skeleton title. A missing record keeps the page gutter:
// the missing-rule state ran its panel edge to edge (decide-w13).
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const pending = vi.hoisted(() => () => new Promise<never>(() => {}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(pending),
  getHunt: vi.fn(pending),
  getHuntChat: vi.fn(pending),
  getCampaign: vi.fn(pending),
  getLead: vi.fn(pending),
  getNeedsYou: vi.fn(pending),
  getRuleDecision: vi.fn(pending),
  getAbout: vi.fn(pending),
}));

import { ApiError, getCampaign, getLead, getRuleDecision } from '../lib/api';
import { CampaignDetail } from './CampaignDetail';
import { HuntDetail } from './HuntDetail';
import { InvestigationPage } from './InvestigationPage';
import { LeadDetail } from './LeadDetail';
import { RuleDecision } from './RuleDecision';

const at = (path: string, route: string, element: JSX.Element) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path={route} element={element} />
      </Routes>
    </MemoryRouter>,
  );

const PAGES: [string, string, string, () => JSX.Element][] = [
  ['/investigation/INV-1', '/investigation/:id', 'Loading investigation', () => <InvestigationPage />],
  ['/hunts/HUNT-1', '/hunts/:id', 'Loading hunt', () => <HuntDetail />],
  ['/campaigns/7', '/campaigns/:id', 'Reading the campaign', () => <CampaignDetail />],
  ['/leads/12', '/leads/:id', 'Reading the lead', () => <LeadDetail />],
  ['/needs-you/rule/ET%20SCAN', '/needs-you/rule/:ruleKey', 'Reading the rule', () => <RuleDecision />],
];

beforeEach(() => {
  vi.mocked(getCampaign).mockImplementation(pending);
  vi.mocked(getLead).mockImplementation(pending);
  vi.mocked(getRuleDecision).mockImplementation(pending);
});

describe('an object page while its first read is in flight', () => {
  it.each(PAGES)('%s shows the skeleton of its brief in the page frame', (path, route, label, page) => {
    const { container } = at(path, route, page());
    const skeleton = screen.getByTestId('object-skeleton');
    expect(screen.getByText(label)).toBeInTheDocument();
    // The skeleton sits in the gutter of the page.
    expect(skeleton.closest('.px-6.pt-5')).not.toBeNull();
    // One back row above the frame: the page row or the place of it.
    expect(container.querySelector('section[data-tone="neutral"]')).not.toBeNull();
    // The page states no title and no spinner line while it reads.
    expect(screen.queryByRole('heading', { level: 1 })).toBeNull();
    expect(screen.queryByRole('status', { name: 'loading' })).toBeNull();
  });
});

const missing = () => Promise.reject(new ApiError('404 Not Found', 404));

describe('an object page with no record', () => {
  it.each([
    ['/campaigns/7', '/campaigns/:id', () => <CampaignDetail />, () => vi.mocked(getCampaign).mockImplementation(missing)],
    ['/leads/12', '/leads/:id', () => <LeadDetail />, () => vi.mocked(getLead).mockImplementation(missing)],
    ['/needs-you/rule/ET%20SCAN', '/needs-you/rule/:ruleKey', () => <RuleDecision />, () => vi.mocked(getRuleDecision).mockImplementation(missing)],
  ] as const)('%s keeps the page gutter around the not-found card', async (path, route, page, miss) => {
    miss();
    at(path, route, page());
    const card = (await screen.findByText(/Nothing here has the id/)).closest('.rounded-panel');
    expect(card?.parentElement?.className).toContain('px-6');
    expect(screen.queryByTestId('object-skeleton')).toBeNull();
  });

  it('NEGATIVE CONTROL: a failed read that is no 404 keeps the gutter and the error card', async () => {
    vi.mocked(getRuleDecision).mockImplementation(() => Promise.reject(new ApiError('down', 503)));
    at('/needs-you/rule/ET%20SCAN', '/needs-you/rule/:ruleKey', <RuleDecision />);
    const card = (await screen.findByText('Could not load this rule')).closest('.rounded-panel');
    expect(card?.parentElement?.className).toContain('px-6');
  });
});
