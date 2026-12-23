// Review 2, E2: the story of a campaign leads its page. A short list under
// the bottom line states what happened, in order, between which machines.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return { ...actual, getCampaignCloseScope: vi.fn(), acknowledgeCampaign: vi.fn() };
});
import { getCampaignCloseScope, type CampaignDetail } from '../../lib/api';
import { DemoProvider } from '../../lib/demo';
import { CAMPAIGN } from '../../test/campaign';
import { CampaignHeader } from './CampaignHeader';

const mount = (c: CampaignDetail) =>
  render(
    <DemoProvider demo={false}>
      <MemoryRouter>
        <CampaignHeader campaign={c} />
      </MemoryRouter>
    </DemoProvider>,
  );

beforeEach(() => {
  vi.mocked(getCampaignCloseScope).mockReset().mockResolvedValue({ alerts: 0, rules: 0, capped: false });
});

describe('the story of a campaign', () => {
  it('lists the reached stages in order under the bottom line, above the decision', () => {
    mount(CAMPAIGN);
    const story = screen.getByTestId('campaign-story');
    const steps = within(story).getAllByTestId('campaign-story-step');
    expect(steps).toHaveLength(3);
    expect(steps[0].textContent).toMatch(/^2026-10-24 00:40 UTC: Reconnaissance/);
    const decision = screen.getByTestId('campaign-row-decision');
    // The story comes first in the order of the document.
    expect(story.compareDocumentPosition(decision) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a campaign with one reached stage shows no story, because the bottom line states it', () => {
    const ladder = CAMPAIGN.ladder.map((s, i) => (i === 0 ? s : { ...s, reached: false, firstAt: null }));
    mount({ ...CAMPAIGN, ladder });
    expect(screen.queryByTestId('campaign-story')).toBeNull();
  });
});

// The owner question of E2: may the page quote the model headlines of the
// proof investigations, marked as such? The default quotes them in their own
// line, with a link to the investigation that wrote them.
describe('the words of the proof investigation in the story', () => {
  it('quotes the headline under its step, marked and linked', () => {
    mount(CAMPAIGN);
    const quotes = screen.getAllByTestId('campaign-story-quote');
    expect(quotes[0].textContent).toBe('The investigation states: actor-a scanned web-1 for open ports.');
    expect(within(quotes[0]).getByRole('link', { name: 'The investigation states' })).toHaveAttribute(
      'href',
      '/investigation/run-actor',
    );
  });

  it('NEGATIVE CONTROL: an earlier server with no headline shows the code line alone', () => {
    const ladder = CAMPAIGN.ladder.map((s) => ({ ...s, headline: null }));
    mount({ ...CAMPAIGN, ladder });
    expect(screen.getAllByTestId('campaign-story-step')).toHaveLength(3);
    expect(screen.queryByTestId('campaign-story-quote')).toBeNull();
  });
});
