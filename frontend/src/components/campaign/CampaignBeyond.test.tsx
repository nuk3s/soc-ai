// "Activity beyond the authorization" is the one alarm of an authorized
// campaign: a danger banner under the decision bar with the count, and a fold
// that lists each investigation with its reason in words.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { CampaignBeyondRun } from '../../lib/api';
import { beyondBlockSentence } from '../../lib/campaignWords';
import { forbiddenWords } from '../../test/analystWords';
import { ACTOR, BEYOND_RUN, CAMPAIGN_AUTHORIZED, CAMPAIGN_WAITS, PARTIES, TARGET } from '../../test/campaign';
import { BeyondBanner, BeyondSummary, CampaignBeyond } from './CampaignBeyond';
import { CampaignView } from './CampaignView';

const EXPIRED: CampaignBeyondRun = {
  runId: 'run-late',
  label: 'ET WEB PHP shell request',
  eventAt: '2026-11-30T08:00:00Z',
  sourceKey: ACTOR.machineKey,
  targetKey: TARGET.machineKey,
  why: 'expired',
};

const view = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>);

describe('the investigations beyond the authorization', () => {
  it('states the count in the banner, in the danger tone', () => {
    view(<BeyondBanner beyond={[BEYOND_RUN, EXPIRED]} onShow={() => {}} />);
    const banner = screen.getByTestId('campaign-beyond-banner');
    expect(within(banner).getByTestId('campaign-beyond-count')).toHaveTextContent(
      'Activity beyond the authorization: 2 investigations.',
    );
    expect(within(banner).getByTestId('campaign-beyond-count').className).toContain('text-danger');
    expect(banner).toHaveTextContent('Each one keeps normal handling. Its actions wait on you');
    expect(forbiddenWords(banner)).toEqual([]);
  });

  it('shows no banner with no investigation outside', () => {
    // NEGATIVE CONTROL: no alarm for an authorization that covers everything.
    view(<BeyondBanner beyond={[]} onShow={() => {}} />);
    expect(screen.queryByTestId('campaign-beyond-banner')).toBeNull();
    view(<BeyondBanner beyond={undefined} />);
    expect(screen.queryByTestId('campaign-beyond-banner')).toBeNull();
  });

  it('lists each investigation with its machines and the reason in words, oldest first', () => {
    view(<CampaignBeyond beyond={[EXPIRED, BEYOND_RUN]} parties={PARTIES} />);
    const rows = screen.getAllByRole('listitem');
    expect(rows.map((r) => r.getAttribute('data-why'))).toEqual(['target', 'expired']);
    expect(rows[0]).toHaveTextContent('ET EXPLOIT SMB probe');
    expect(rows[0]).toHaveTextContent('web-1 to 192.0.2.30');
    expect(within(rows[0]).getByTestId('beyond-why')).toHaveTextContent('The target is not a listed machine.');
    expect(within(rows[1]).getByTestId('beyond-why')).toHaveTextContent(
      'The event is after the expiry of the authorization.',
    );
    expect(within(rows[0]).getByRole('link', { name: 'ET EXPLOIT SMB probe' })).toHaveAttribute(
      'href',
      '/investigation/run-beyond',
    );
  });

  it('names the machine behind the reason, with a link to its page', () => {
    const named: CampaignBeyondRun = {
      ...BEYOND_RUN,
      runId: 'run-named',
      sourceKey: ACTOR.machineKey,
      targetKey: TARGET.machineKey,
      why: 'machine',
      machine: { place: 'report', found: 'mainsrv', key: 'agent:m9', name: 'mainsrv', address: '10.20.30.5', carriers: 1 },
    };
    view(<CampaignBeyond beyond={[named]} parties={PARTIES} />);
    const row = screen.getByTestId('beyond-run-named');
    expect(within(row).getByTestId('beyond-why')).toHaveTextContent(
      'The report names mainsrv. mainsrv is 10.20.30.5. The authorization does not list this machine.',
    );
    expect(within(row).getByTestId('beyond-machine')).toHaveAttribute('href', '/hosts/agent%3Am9');
    expect(within(row).getByTestId('beyond-machine')).toHaveTextContent('Open the machine');
    expect(forbiddenWords(row)).toEqual([]);
  });

  it('keeps the label of the reason and shows no machine link with no machine', () => {
    // NEGATIVE CONTROL: an earlier server, a reason with no machine and a
    // word that no machine carries each get no link to a machine.
    const unknown: CampaignBeyondRun = {
      ...BEYOND_RUN,
      runId: 'run-unknown',
      why: 'machine',
      machine: { place: 'report', found: '203.0.113.77', key: null, name: null, address: '203.0.113.77', carriers: 0 },
    };
    view(<CampaignBeyond beyond={[BEYOND_RUN, EXPIRED, unknown]} parties={PARTIES} />);
    expect(screen.queryByTestId('beyond-machine')).toBeNull();
    expect(within(screen.getByTestId('beyond-run-beyond')).getByTestId('beyond-why')).toHaveTextContent(
      'The target is not a listed machine.',
    );
    expect(within(screen.getByTestId('beyond-run-unknown')).getByTestId('beyond-why')).toHaveTextContent(
      'The report names 203.0.113.77. No machine of the Hosts data has this address. The authorization does not list this address.',
    );
  });

  it('puts the banner under the decision bar and the open fold first on the campaign page', () => {
    view(<CampaignView campaign={CAMPAIGN_AUTHORIZED} />);
    const header = screen.getByTestId('campaign-header');
    const bar = within(header).getByTestId('campaign-decision');
    const banner = within(header).getByTestId('campaign-beyond-banner');
    expect(bar.compareDocumentPosition(banner) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const folds = screen.getAllByTestId(/^fold-[a-z]+$/);
    expect(folds[0]).toHaveAttribute('data-testid', 'fold-beyond');
    expect(folds[0]).toHaveAttribute('data-open', 'true');
    expect(folds[0]).toHaveAttribute('data-tone', 'danger');
    // A collapse, then the button of the banner opens the fold again.
    fireEvent.click(within(folds[0]).getByRole('button', { name: /Collapse Activity beyond the authorization/ }));
    expect(screen.getByTestId('fold-beyond')).toHaveAttribute('data-open', 'false');
    fireEvent.click(screen.getByRole('button', { name: 'Show the investigations' }));
    expect(screen.getByTestId('fold-beyond')).toHaveAttribute('data-open', 'true');
  });

  // C11 (dogfood 2026-11-22): the header stated that an investigation beyond
  // the authorization waits, and the action was only on its page.
  it('states the action that waits on each row, as its Needs you row does', () => {
    const waits: CampaignBeyondRun = {
      ...BEYOND_RUN,
      waits: true,
      actions: 1,
      action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
    };
    const handled: CampaignBeyondRun = { ...EXPIRED, waits: false, actions: 0, action: null };
    view(<CampaignBeyond beyond={[waits, handled]} parties={PARTIES} />);
    const action = within(screen.getByTestId('beyond-run-beyond')).getByTestId('beyond-action');
    expect(action).toHaveTextContent('Waits on you: Escalate to case. Opens a case in Security Onion.');
    expect(within(action).getByRole('link', { name: 'Escalate to case' })).toHaveAttribute(
      'href',
      '/investigation/run-beyond',
    );
    // NEGATIVE CONTROL: a row that the analyst handled offers no action.
    const done = within(screen.getByTestId('beyond-run-late')).getByTestId('beyond-action');
    expect(done).toHaveTextContent('Nothing waits on you for this investigation.');
    expect(within(done).queryByRole('link')).toBeNull();
    expect(forbiddenWords(screen.getByTestId('campaign-beyond'))).toEqual([]);
  });

  it('states the count of the block and how many wait', () => {
    const waits = { ...BEYOND_RUN, waits: true };
    view(<BeyondSummary beyond={[waits, { ...EXPIRED, waits: false }]} />);
    expect(screen.getByTestId('campaign-beyond-summary')).toHaveTextContent(
      '2 investigations are beyond the authorization. 1 of them waits on you.',
    );
    expect(beyondBlockSentence([waits])).toBe('1 investigation is beyond the authorization. It waits on you.');
    expect(beyondBlockSentence([{ ...EXPIRED, waits: false }])).toBe(
      '1 investigation is beyond the authorization. It waits on nothing.',
    );
    // NEGATIVE CONTROL: an earlier server states no wait, and the line states the count alone.
    expect(beyondBlockSentence([BEYOND_RUN, EXPIRED])).toBe('2 investigations are beyond the authorization.');
  });

  it('shows the count line in the open fold that the button scrolls to', () => {
    view(<CampaignView campaign={CAMPAIGN_AUTHORIZED} />);
    const fold = screen.getByTestId('fold-beyond');
    expect(within(fold).getByTestId('campaign-beyond-summary')).toHaveTextContent(
      '1 investigation is beyond the authorization.',
    );
  });

  it('shows no fold and no banner on a campaign with no authorization', () => {
    // NEGATIVE CONTROL.
    view(<CampaignView campaign={CAMPAIGN_WAITS} />);
    expect(screen.queryByTestId('fold-beyond')).toBeNull();
    expect(screen.queryByTestId('campaign-beyond-banner')).toBeNull();
  });
});
