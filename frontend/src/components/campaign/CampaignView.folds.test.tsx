// The folds of the campaign page (review 2026-12-05, objects-5 and objects-8).
//
// The analyst opened the Investigations fold, opened an investigation and
// pressed Back: every fold came back closed. Seven folds of equal weight said
// nothing about where the open work is.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { FINDINGS_FOLD_DETAIL, FOLD_WAITS_DECISION } from '../../lib/campaignWords';
import {
  CAMPAIGN,
  CAMPAIGN_AUTHORIZED,
  CAMPAIGN_CASE,
  CAMPAIGN_CLOSED,
  CAMPAIGN_HUNTED,
  CAMPAIGN_HUNTS,
  CAMPAIGN_LEADS,
  CAMPAIGN_ONE_ALERT,
  CAMPAIGN_WAITS,
  EXCLUDED_RUN,
  MEMBER,
} from '../../test/campaign';
import type { CampaignDetail } from '../../lib/api';
import { CampaignView, openFromSearch, openToSearch } from './CampaignView';

function Probe() {
  const { search } = useLocation();
  return <output data-testid="search">{search}</output>;
}

function mount(c: CampaignDetail, entry = '/campaigns/7') {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route
          path="/campaigns/:id"
          element={
            <>
              <CampaignView campaign={c} />
              <Probe />
            </>
          }
        />
      </Routes>
    </MemoryRouter>,
  );
}

describe('the open folds in the address', () => {
  it('reads and writes the list of open folds', () => {
    expect(openFromSearch(null)).toBeNull();
    const open = openFromSearch('investigations,changes,nonsense');
    expect(open?.investigations).toBe(true);
    expect(open?.changes).toBe(true);
    expect(open?.beyond).toBe(false);
    expect(openToSearch(open!)).toBe('investigations,changes');
  });

  it('writes a toggle to the address and opens the folds the address names', () => {
    const first = mount(CAMPAIGN);
    fireEvent.click(screen.getByRole('button', { name: 'Investigations', expanded: false }));
    expect(screen.getByTestId('search')).toHaveTextContent('?open=beyond%2Cinvestigations');
    first.unmount();
    // A Back to the address gives the same folds.
    mount(CAMPAIGN, '/campaigns/7?open=beyond%2Cinvestigations');
    expect(screen.getByTestId('fold-investigations')).toHaveAttribute('data-open', 'true');
    expect(screen.getByTestId('campaign-members')).toBeInTheDocument();
    // NEGATIVE CONTROL: a fold the address does not name stays closed.
    expect(screen.getByTestId('fold-machines')).toHaveAttribute('data-open', 'false');
  });
});

describe('the folds as one panel', () => {
  it('draws every fold in one panel', () => {
    mount(CAMPAIGN);
    const panel = screen.getByTestId('campaign-folds');
    for (const id of ['fold-alerts', 'fold-machines', 'fold-investigations']) {
      expect(panel).toContainElement(screen.getByTestId(id));
    }
  });

  it('marks the investigations of a campaign that waits on a decision', () => {
    mount({ ...CAMPAIGN_WAITS });
    const f = screen.getByTestId('fold-investigations');
    expect(within(f).getByTestId('fold-investigations-waits')).toHaveTextContent(FOLD_WAITS_DECISION);
    // Walk 3, objects-x15: a state, not an order.
    expect(FOLD_WAITS_DECISION).toBe('Waits on your decision');
    expect(f).toHaveAttribute('data-waits', 'true');
  });

  it('marks nothing on a closed campaign', () => {
    // NEGATIVE CONTROL: a decided campaign holds no decision that waits.
    mount(CAMPAIGN_CLOSED);
    expect(screen.queryByTestId('fold-investigations-waits')).toBeNull();
  });

  it('opens the fold of a campaign that waits on a decision', () => {
    mount({ ...CAMPAIGN_WAITS });
    expect(screen.getByTestId('fold-investigations')).toHaveAttribute('data-open', 'true');
  });

  it('keeps the fold of a closed campaign closed', () => {
    // NEGATIVE CONTROL: no decision waits, so no fold opens by itself.
    mount(CAMPAIGN_CLOSED);
    expect(screen.getByTestId('fold-investigations')).toHaveAttribute('data-open', 'false');
  });

  it('names what the count of the findings counts', () => {
    mount(CAMPAIGN);
    const f = screen.getByTestId('fold-findings');
    expect(within(f).getByTestId('fold-findings-detail')).toHaveTextContent(FINDINGS_FOLD_DETAIL);
  });
});

// Panel of 1.6.2, F6: an override of an investigation of the campaign left no
// line under Changes.
describe('the acts of people in the fold Changes', () => {
  const override = {
    runId: 'run-1',
    label: 'ET EXPLOIT SMB probe',
    action: 'verdict',
    at: '2026-11-14T22:00:00Z',
    by: 'analyst-2',
    verdict: 'false_positive',
  };

  it('counts the acts with the changes, and lists them', () => {
    const changes = CAMPAIGN_CLOSED.changes ?? [];
    mount({ ...CAMPAIGN_CLOSED, memberActions: [override] }, '/campaigns/7?open=changes');
    expect(screen.getByTestId('fold-changes')).toHaveTextContent(`Changes${changes.length + 1}`);
    expect(screen.getAllByTestId('campaign-change')).toHaveLength(changes.length + 1);
    expect(screen.getByText(/analyst-2 set the verdict of the investigation/)).toBeInTheDocument();
  });

  it('shows the fold for an act alone', () => {
    mount({ ...CAMPAIGN_WAITS, changes: [], memberActions: [override] });
    expect(screen.getByTestId('fold-changes')).toBeInTheDocument();
  });
});

// Panel of 1.6.2, L10: "Nothing of this campaign waits on you" stood over
// "1 open lead waits".
describe('the open leads of a decided campaign', () => {
  const work = { leads: CAMPAIGN_LEADS, hunts: CAMPAIGN_HUNTS };

  it('mark nothing that waits, and state that the decision covers them', () => {
    mount({ ...CAMPAIGN_CASE, ...work }, '/campaigns/7?open=leadsHunts');
    expect(screen.getByTestId('campaign-nothing-waits')).toBeInTheDocument();
    expect(screen.queryByTestId('fold-leads-hunts-waits')).toBeNull();
    const lead = screen.getByTestId('campaign-lead-13');
    expect(lead).toHaveTextContent('The decision on the campaign covers this lead.');
    // The lead is still open, and the row says so.
    expect(lead).toHaveTextContent('New');
  });

  it('NEGATIVE CONTROL: with no decision, the fold names the party that the lead waits on', () => {
    mount(CAMPAIGN_HUNTED, '/campaigns/7?open=leadsHunts');
    expect(screen.getByTestId('fold-leads-hunts-waits')).toHaveTextContent('1 open lead waits on your decision');
    expect(screen.getByTestId('campaign-lead-13')).toHaveTextContent('The hunts of the campaign cover this lead.');
  });

  it('counts two open leads in the plural', () => {
    const leads = CAMPAIGN_LEADS.map((l) => ({ ...l, state: 'open' as const }));
    mount({ ...CAMPAIGN_HUNTED, leads });
    expect(screen.getByTestId('fold-leads-hunts-waits')).toHaveTextContent('2 open leads wait on your decision');
  });
});

/** The test ids of the folds, in the order of the page. */
function foldOrder(): string[] {
  return [...screen.getByTestId('campaign-folds').querySelectorAll<HTMLElement>('[data-open]')].map(
    (f) => f.dataset.testid ?? '',
  );
}

const GRAPHICS = ['campaign-timeline', 'attack-graph', 'stage-ladder'];
const graphics = () => GRAPHICS.filter((id) => screen.queryByTestId(id) !== null);

// Panel of 1.6.2, item O8: the timeline, the graph and the ladder stated one
// alert three times.
describe('the graphics of a campaign of one alert', () => {
  const one = CAMPAIGN_ONE_ALERT;

  it('are the attack graph alone', () => {
    mount(one);
    expect(graphics()).toEqual(['attack-graph']);
    expect(screen.getAllByTestId('graph-node')).toHaveLength(2);
    // The time and the stage of the alert stay in the brief.
    expect(screen.getByTestId('campaign-bottom-line')).toHaveTextContent('2026-10-24. Stage reached: Attempt.');
    expect(screen.getByTestId('campaign-stage')).toHaveTextContent('Attempt');
  });

  // The ladder held the only visible link to the evidence.
  it.each([
    ['closed', { ...one, status: 'ended', decision: CAMPAIGN_CLOSED.decision, state: CAMPAIGN_CLOSED.state }],
    ['in a case', { ...one, decision: CAMPAIGN_CASE.decision, case: CAMPAIGN_CASE.case, state: CAMPAIGN_CASE.state }],
    ['waiting', one],
  ] as [string, CampaignDetail][])('keep the link to the investigation in view on a campaign that is %s', (_state, c) => {
    mount(c);
    expect(graphics()).toEqual(['attack-graph']);
    const f = screen.getByTestId('fold-investigations');
    expect(f).toHaveAttribute('data-open', 'true');
    expect(within(f).getByRole('link', { name: MEMBER.label })).toHaveAttribute('href', '/investigation/run-seed');
  });

  it('leave a fold closed that the address does not name', () => {
    mount(one, '/campaigns/7?open=machines');
    expect(screen.getByTestId('fold-investigations')).toHaveAttribute('data-open', 'false');
  });

  it.each([
    ['two alert events', { events: { ...one.events!, alerts: 2 } }],
    ['one finding', { members: [{ ...MEMBER, kind: 'finding' }] }],
    ['an investigation beyond the authorization', { beyond: CAMPAIGN_AUTHORIZED.beyond }],
    [
      'a stage that a later stage holds',
      { ladder: one.ladder.map((s) => (s.stage === 'access' ? { ...s, heldBy: { at: '2026-10-24T01:11:05Z', stage: 'action' } } : s)) },
    ],
    ['a count that is not from the grid', { events: { ...one.events!, source: 'stored' } }],
  ] as [string, Partial<CampaignDetail>][])('NEGATIVE CONTROL: are all three with %s', (_name, over) => {
    mount({ ...one, ...over });
    expect(graphics()).toEqual(GRAPHICS);
  });

  it('NEGATIVE CONTROL: with no events, the ladder stays', () => {
    // The timeline draws nothing without events.
    mount({ ...one, events: undefined });
    expect(graphics()).toEqual(['attack-graph', 'stage-ladder']);
  });
});

// Panel of 1.6.2, item O8: the machines stood sixth and the changes last.
describe('the order of the folds', () => {
  it('puts the alerts, the machines and the changes first', () => {
    mount({ ...CAMPAIGN_HUNTED, beyond: CAMPAIGN_AUTHORIZED.beyond, excluded: [EXCLUDED_RUN] });
    expect(foldOrder()).toEqual([
      'fold-beyond',
      'fold-alerts',
      'fold-machines',
      'fold-changes',
      'fold-activity',
      'fold-findings',
      'fold-leads-hunts',
      'fold-related',
      'fold-differ',
      'fold-detection',
      'fold-investigations',
      'fold-excluded',
    ]);
  });

  it('keeps the record of a withdrawn campaign', () => {
    mount({ ...CAMPAIGN_CLOSED, status: 'withdrawn', members: [], excluded: [EXCLUDED_RUN] });
    expect(foldOrder()).toEqual(['fold-changes', 'fold-activity', 'fold-excluded']);
  });

  it('shows no fold on a merged campaign', () => {
    mount({ ...CAMPAIGN_CLOSED, status: 'merged', mergedInto: 8, excluded: [EXCLUDED_RUN] });
    expect(foldOrder()).toEqual([]);
  });
});
